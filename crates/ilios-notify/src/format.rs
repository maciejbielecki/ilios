//! Rendering helpers shared by the providers: severity styling, escaping for
//! each markup dialect, length-safe truncation and plain-text rendering.

use ilios_core::Severity;

use crate::model::Notification;

/// Emoji used as a severity marker in chat media.
pub const fn severity_emoji(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "\u{1F534}", // red circle
        Severity::High => "\u{1F7E0}",     // orange circle
        Severity::Medium => "\u{1F7E1}",   // yellow circle
        Severity::Low => "\u{1F535}",      // blue circle
        Severity::Info => "\u{26AA}",      // white circle
    }
}

/// Severity colour as 0xRRGGBB (Discord embeds, Slack attachments, e-mail).
pub const fn severity_color(s: Severity) -> u32 {
    match s {
        Severity::Critical => 0xB9_1C_1C,
        Severity::High => 0xEA_58_0C,
        Severity::Medium => 0xCA_8A_04,
        Severity::Low => 0x25_63_EB,
        Severity::Info => 0x6B_72_80,
    }
}

/// `#rrggbb` form of [`severity_color`].
pub fn severity_hex(s: Severity) -> String {
    format!("#{:06x}", severity_color(s))
}

/// Truncate to at most `max` characters (Unicode scalar values), appending
/// `…` when something was cut. Never splits a character.
pub fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    if max == 0 {
        return String::new();
    }
    let mut out: String = s.chars().take(max - 1).collect();
    out.push('\u{2026}');
    out
}

/// Escape for HTML text and attribute values (`& < > " '`).
pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Escape for Telegram's HTML parse mode, which only knows `&lt; &gt; &amp; &quot;`.
pub fn escape_telegram_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(c),
        }
    }
    out
}

/// Escape for Slack `mrkdwn`: `&`, `<`, `>` are the control characters (they
/// form links and `<!channel>`-style mentions). Slack has no backslash escape
/// for `*_~`; those are left as-is and can at worst toggle bold/italic.
pub fn escape_slack(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(c),
        }
    }
    out
}

/// Escape Discord / CommonMark-like markdown with backslashes so untrusted text
/// renders literally (no formatting, no masked links, no mentions syntax).
pub fn escape_markdown(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if matches!(c, '\\' | '*' | '_' | '~' | '`' | '|' | '>' | '#' | '[' | ']' | '(' | ')' | '-' | '+' | '!' | '<' | '@' | ':') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// RFC 2047 "B" encoded-word(s) for a header value when it is not plain
/// printable ASCII; ASCII values are returned unchanged. CR/LF are removed.
pub fn rfc2047_encode(value: &str) -> String {
    use base64::Engine as _;
    let clean: String = value.chars().filter(|c| *c != '\r' && *c != '\n').collect();
    if clean.chars().all(|c| (' '..='~').contains(&c)) {
        return clean;
    }
    // Each encoded-word may be at most 75 chars: "=?UTF-8?B?" + data + "?=" -> 63 base64 chars
    // -> 45 input bytes. Split on character boundaries.
    let mut words = Vec::new();
    let mut chunk = String::new();
    for c in clean.chars() {
        if chunk.len() + c.len_utf8() > 45 {
            words.push(std::mem::take(&mut chunk));
        }
        chunk.push(c);
    }
    if !chunk.is_empty() {
        words.push(chunk);
    }
    words
        .iter()
        .map(|w| format!("=?UTF-8?B?{}?=", base64::engine::general_purpose::STANDARD.encode(w.as_bytes())))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Plain-text rendering used by e-mail, ntfy, Gotify and Matrix `body`.
pub fn render_plain(n: &Notification) -> String {
    let mut out = String::new();
    out.push_str(&format!("{} {}\n", severity_emoji(n.severity), n.subject()));
    out.push_str(&format!("{} · {}\n", n.trigger.label(), n.ts.format("%Y-%m-%d %H:%M:%S UTC")));
    if !n.body.trim().is_empty() {
        out.push('\n');
        out.push_str(n.body.trim_end());
        out.push('\n');
    }
    let fields = n.display_fields();
    if !fields.is_empty() {
        out.push('\n');
        for f in &fields {
            out.push_str(&format!("{}: {}\n", f.label, f.value));
        }
    }
    if let Some(u) = &n.url {
        out.push_str(&format!("\nOpen in ILIOS: {u}\n"));
    }
    out
}

/// Shared HTML rendering (Matrix `formatted_body`, e-mail HTML part).
/// `full_document` wraps it in a minimal e-mail-safe HTML document.
pub fn render_html(n: &Notification, full_document: bool) -> String {
    let color = severity_hex(n.severity);
    let mut b = String::new();
    b.push_str(&format!("<h3><font color=\"{color}\">{} {}</font></h3>\n", severity_emoji(n.severity), escape_html(&n.subject())));
    b.push_str(&format!("<p><em>{} · {}</em></p>\n", escape_html(n.trigger.label()), n.ts.format("%Y-%m-%d %H:%M:%S UTC")));
    if !n.body.trim().is_empty() {
        b.push_str(&format!("<p>{}</p>\n", escape_html(n.body.trim_end()).replace('\n', "<br>\n")));
    }
    let fields = n.display_fields();
    if !fields.is_empty() {
        b.push_str("<table>\n");
        for f in &fields {
            b.push_str(&format!("<tr><td><strong>{}</strong></td><td>{}</td></tr>\n", escape_html(&f.label), escape_html(&f.value)));
        }
        b.push_str("</table>\n");
    }
    if let Some(u) = link_url(n) {
        b.push_str(&format!("<p><a href=\"{}\">Open in ILIOS</a></p>\n", escape_html(&u)));
    }
    if full_document {
        format!(
            "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>{}</title></head>\n\
             <body style=\"font-family:sans-serif\">\n<div style=\"border-left:4px solid {color};padding-left:12px\">\n{b}</div>\n\
             <p style=\"color:#6b7280;font-size:12px\">Sent by ILIOS</p>\n</body></html>\n",
            escape_html(&n.subject())
        )
    } else {
        b
    }
}

/// True for absolute `http://` / `https://` URLs (links we are willing to render).
pub fn is_http_url(u: &str) -> bool {
    url::Url::parse(u).is_ok_and(|p| matches!(p.scheme(), "http" | "https"))
}

/// The notification's deep link, normalised by the URL parser (so `<`, `>`,
/// `"` and spaces are percent-encoded), or `None` when it is absent or not
/// an absolute http(s) URL. Providers only ever render this form.
pub fn link_url(n: &Notification) -> Option<String> {
    let u = url::Url::parse(n.url.as_deref()?).ok()?;
    matches!(u.scheme(), "http" | "https").then(|| u.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Trigger;

    #[test]
    fn truncation_is_char_safe() {
        assert_eq!(truncate_chars("abc", 3), "abc");
        assert_eq!(truncate_chars("ąęółś", 3), "ąę…");
        assert_eq!(truncate_chars("abc", 0), "");
    }

    #[test]
    fn escapes() {
        assert_eq!(escape_html("<a href=\"x\">&'"), "&lt;a href=&quot;x&quot;&gt;&amp;&#39;");
        assert_eq!(escape_telegram_html("a<b>&\"'"), "a&lt;b&gt;&amp;&quot;'");
        assert_eq!(escape_slack("<!here> & *b*"), "&lt;!here&gt; &amp; *b*");
        assert_eq!(escape_markdown("**x** [l](u) @everyone"), "\\*\\*x\\*\\* \\[l\\]\\(u\\) \\@everyone");
    }

    #[test]
    fn rfc2047() {
        assert_eq!(rfc2047_encode("plain\r\n text"), "plain text");
        let e = rfc2047_encode("Zażółć gęślą jaźń");
        assert!(e.starts_with("=?UTF-8?B?") && e.ends_with("?="));
        let long = rfc2047_encode(&"ż".repeat(60));
        assert!(long.split(' ').all(|w| w.len() <= 75));
    }

    #[test]
    fn html_rendering_escapes_untrusted_text() {
        let mut n = Notification::new(Trigger::IncidentCreated, Severity::High, "<script>", "x & y");
        n.url = Some("javascript:alert(1)".into());
        let h = render_html(&n, true);
        assert!(!h.contains("<script>"));
        assert!(h.contains("&lt;script&gt;"));
        assert!(!h.contains("javascript:"));
    }
}
