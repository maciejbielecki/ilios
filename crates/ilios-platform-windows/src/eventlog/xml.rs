//! Parsing of rendered event XML (`EvtRender(EvtRenderEventXml)`).

use chrono::{DateTime, Utc};

/// The parts of a Windows event record that normalization needs.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct ParsedEvent {
    pub provider: String,
    pub provider_guid: Option<String>,
    pub event_id: u32,
    pub version: u32,
    pub level: u8,
    pub task: u32,
    pub opcode: u32,
    pub keywords: Option<String>,
    pub time_created: Option<DateTime<Utc>>,
    pub record_id: Option<u64>,
    pub channel: String,
    pub computer: String,
    pub process_id: Option<u32>,
    pub thread_id: Option<u32>,
    pub user_sid: Option<String>,
    /// `<EventData><Data [Name=..]>` items in document order.
    pub data: Vec<(Option<String>, String)>,
    /// Leaf elements of `<UserData>` flattened to `name → text`.
    pub user_data: Vec<(String, String)>,
    /// `<Binary>` payload (hex), when present.
    pub binary: Option<String>,
}

impl ParsedEvent {
    /// Named EventData value, falling back to UserData leaves.
    pub(crate) fn get(&self, name: &str) -> Option<&str> {
        self.data
            .iter()
            .find(|(n, _)| n.as_deref().is_some_and(|n| n.eq_ignore_ascii_case(name)))
            .map(|(_, v)| v.as_str())
            .or_else(|| self.user_data.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()))
    }

    /// Named value with "-" and empty strings treated as absent.
    pub(crate) fn val(&self, name: &str) -> Option<String> {
        self.get(name).map(str::trim).filter(|v| !v.is_empty() && *v != "-").map(str::to_string)
    }

    /// Positional (unnamed or named) EventData value.
    pub(crate) fn idx(&self, i: usize) -> Option<String> {
        self.data.get(i).map(|(_, v)| v.trim().to_string()).filter(|v| !v.is_empty())
    }

    pub(crate) fn is_channel(&self, ch: &str) -> bool {
        self.channel.eq_ignore_ascii_case(ch)
    }
}

/// Parse one rendered event.
pub(crate) fn parse_event_xml(xml: &str) -> Result<ParsedEvent, String> {
    let doc = roxmltree::Document::parse(xml).map_err(|e| format!("invalid event XML: {e}"))?;
    let root = doc.root_element();
    if root.tag_name().name() != "Event" {
        return Err(format!("unexpected root element <{}>", root.tag_name().name()));
    }
    let mut ev = ParsedEvent::default();
    for section in root.children().filter(|n| n.is_element()) {
        match section.tag_name().name() {
            "System" => parse_system(section, &mut ev),
            "EventData" => {
                for d in section.children().filter(|n| n.is_element()) {
                    match d.tag_name().name() {
                        "Data" => ev.data.push((d.attribute("Name").map(str::to_string), text_of(d))),
                        "Binary" => ev.binary = Some(text_of(d)),
                        _ => {}
                    }
                }
            }
            "UserData" => {
                for n in section.descendants().filter(|n| n.is_element() && n != &section) {
                    if !n.children().any(|c| c.is_element()) {
                        ev.user_data.push((n.tag_name().name().to_string(), text_of(n)));
                    }
                }
            }
            _ => {}
        }
    }
    Ok(ev)
}

fn text_of(n: roxmltree::Node<'_, '_>) -> String {
    n.descendants().filter(|c| c.is_text()).filter_map(|c| c.text()).collect::<String>()
}

fn parse_system(sys: roxmltree::Node<'_, '_>, ev: &mut ParsedEvent) {
    for n in sys.children().filter(|n| n.is_element()) {
        let t = text_of(n);
        match n.tag_name().name() {
            "Provider" => {
                ev.provider = n.attribute("Name").or(n.attribute("EventSourceName")).unwrap_or_default().to_string();
                ev.provider_guid = n.attribute("Guid").map(str::to_string);
            }
            "EventID" => ev.event_id = t.trim().parse().unwrap_or(0),
            "Version" => ev.version = t.trim().parse().unwrap_or(0),
            "Level" => ev.level = t.trim().parse().unwrap_or(0),
            "Task" => ev.task = t.trim().parse().unwrap_or(0),
            "Opcode" => ev.opcode = t.trim().parse().unwrap_or(0),
            "Keywords" => ev.keywords = Some(t.trim().to_string()),
            "TimeCreated" => {
                ev.time_created =
                    n.attribute("SystemTime").and_then(|s| DateTime::parse_from_rfc3339(s).ok()).map(|d| d.with_timezone(&Utc));
            }
            "EventRecordID" => ev.record_id = t.trim().parse().ok(),
            "Channel" => ev.channel = t.trim().to_string(),
            "Computer" => ev.computer = t.trim().to_string(),
            "Execution" => {
                ev.process_id = n.attribute("ProcessID").and_then(|v| v.parse().ok());
                ev.thread_id = n.attribute("ThreadID").and_then(|v| v.parse().ok());
            }
            "Security" => ev.user_sid = n.attribute("UserID").map(str::to_string),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_named_eventdata() {
        let ev = parse_event_xml(include_str!("../../tests/fixtures/eventlog/system_7045.xml")).unwrap();
        assert_eq!(ev.provider, "Service Control Manager");
        assert_eq!(ev.event_id, 7045);
        assert_eq!(ev.channel, "System");
        assert_eq!(ev.record_id, Some(13999));
        assert_eq!(ev.level, 4);
        assert_eq!(ev.user_sid.as_deref(), Some("S-1-5-18"));
        assert_eq!(ev.get("servicename"), Some("Claude"));
        assert_eq!(ev.val("AccountName").as_deref(), Some("LocalSystem"));
        assert_eq!(ev.time_created.unwrap().to_rfc3339(), "2026-12-16T11:59:25.838451600+00:00");
    }

    #[test]
    fn parses_userdata_and_unnamed_data() {
        let ev = parse_event_xml(include_str!("../../tests/fixtures/eventlog/lsm_21.xml")).unwrap();
        assert_eq!(ev.get("User"), Some(r"WIN-TEST01\alice"));
        assert_eq!(ev.get("SessionID"), Some("1"));
        let ev = parse_event_xml(include_str!("../../tests/fixtures/eventlog/application_1000.xml")).unwrap();
        assert_eq!(ev.idx(0).as_deref(), Some("crashpad_handler.exe"));
        assert!(ev.data.iter().all(|(n, _)| n.is_none()));
        let ev = parse_event_xml(include_str!("../../tests/fixtures/eventlog/system_6005.xml")).unwrap();
        assert!(ev.binary.is_some());
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_event_xml("<nope/>").is_err());
        assert!(parse_event_xml("not xml").is_err());
    }
}
