//! Thin safe wrappers over the Windows Event Log (`Evt*`) API.

use std::collections::HashMap;

use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::EventLog::{
    EVT_HANDLE, EVT_VARIANT, EvtChannelConfigEnabled, EvtClose, EvtCreateBookmark, EvtFormatMessage, EvtFormatMessageEvent,
    EvtGetChannelConfigProperty, EvtNext, EvtOpenChannelConfig, EvtOpenPublisherMetadata, EvtQuery, EvtQueryChannelPath,
    EvtQueryReverseDirection, EvtRender, EvtRenderBookmark, EvtRenderEventXml, EvtSubscribe, EvtUpdateBookmark,
};
use windows::core::PCWSTR;

use crate::util::{from_wide, wide, win32_code};

pub(crate) const ERROR_NO_MORE_ITEMS: u32 = 259;
pub(crate) const ERROR_TIMEOUT: u32 = 1460;
pub(crate) const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
pub(crate) const ERROR_EVT_CHANNEL_NOT_FOUND: u32 = 15007;
pub(crate) const ERROR_EVT_QUERY_RESULT_STALE: u32 = 15011;
pub(crate) const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_INVALID_OPERATION: u32 = 4317;

fn code(e: &windows::core::Error) -> u32 {
    win32_code(e).unwrap_or(e.code().0 as u32)
}

/// Owned `EVT_HANDLE`, closed on drop.
#[derive(Debug)]
pub(crate) struct EvtHandle(EVT_HANDLE);

// SAFETY: EVT handles may be used from any thread (not concurrently; each
// handle is owned by exactly one worker thread).
unsafe impl Send for EvtHandle {}

impl Drop for EvtHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: we own the handle and close it once.
            unsafe {
                let _ = EvtClose(self.0);
            }
        }
    }
}

fn render(h: EVT_HANDLE, flag: u32) -> Result<String, u32> {
    let mut used = 0u32;
    let mut count = 0u32;
    // SAFETY: size query with no buffer.
    match unsafe { EvtRender(None, h, flag, 0, None, &mut used, &mut count) } {
        Ok(()) => return Ok(String::new()),
        Err(e) if code(&e) == ERROR_INSUFFICIENT_BUFFER => {}
        Err(e) => return Err(code(&e)),
    }
    let mut buf = vec![0u16; (used as usize).div_ceil(2) + 1];
    // SAFETY: buffer is valid for `buf.len() * 2` bytes.
    unsafe { EvtRender(None, h, flag, (buf.len() * 2) as u32, Some(buf.as_mut_ptr() as *mut _), &mut used, &mut count) }
        .map_err(|e| code(&e))?;
    Ok(from_wide(&buf))
}

/// Render an event as XML.
pub(crate) fn render_xml(ev: &EvtHandle) -> Result<String, u32> {
    render(ev.0, EvtRenderEventXml.0)
}

/// Serialize a bookmark to XML.
pub(crate) fn render_bookmark(bm: &EvtHandle) -> Result<String, u32> {
    render(bm.0, EvtRenderBookmark.0)
}

/// New bookmark, optionally restored from XML.
pub(crate) fn create_bookmark(xml: Option<&str>) -> Result<EvtHandle, u32> {
    let w = xml.map(wide);
    let p = w.as_ref().map(|w| PCWSTR(w.as_ptr())).unwrap_or(PCWSTR::null());
    // SAFETY: `p` is null or a NUL-terminated string that outlives the call.
    unsafe { EvtCreateBookmark(p) }.map(EvtHandle).map_err(|e| code(&e))
}

pub(crate) fn update_bookmark(bm: &EvtHandle, ev: &EvtHandle) -> Result<(), u32> {
    // SAFETY: both handles are valid and owned by the caller.
    unsafe { EvtUpdateBookmark(bm.0, ev.0) }.map_err(|e| code(&e))
}

/// Where a new subscription starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Start {
    Future,
    Oldest,
    AfterBookmark,
}

/// Pull-model subscription: `signal` is set whenever new events are available.
pub(crate) fn subscribe(channel: &str, query: &str, signal: HANDLE, bookmark: Option<&EvtHandle>, start: Start) -> Result<EvtHandle, u32> {
    let ch = wide(channel);
    let q = wide(query);
    let flags = match start {
        Start::Future => 1,        // EvtSubscribeToFutureEvents
        Start::Oldest => 2,        // EvtSubscribeStartAtOldestRecord
        Start::AfterBookmark => 3, // EvtSubscribeStartAfterBookmark (non-strict: falls back to oldest)
    };
    // SAFETY: strings are NUL-terminated and outlive the call; no callback
    // (pull model), `signal` is a valid event handle.
    unsafe { EvtSubscribe(None, Some(signal), PCWSTR(ch.as_ptr()), PCWSTR(q.as_ptr()), bookmark.map(|b| b.0), None, None, flags) }
        .map(EvtHandle)
        .map_err(|e| code(&e))
}

/// Fetch up to `max` events. `Ok(vec![])` when nothing is pending.
pub(crate) fn next(rs: &EvtHandle, max: usize, timeout_ms: u32) -> Result<Vec<EvtHandle>, u32> {
    let mut raw = vec![0isize; max];
    let mut returned = 0u32;
    // SAFETY: `raw` has room for `max` handles; returned handles become owned by us.
    match unsafe { EvtNext(rs.0, &mut raw, timeout_ms, 0, &mut returned) } {
        Ok(()) => Ok(raw[..returned as usize].iter().map(|&h| EvtHandle(EVT_HANDLE(h))).collect()),
        Err(e) => match code(&e) {
            // 4317 (ERROR_INVALID_OPERATION): an idle subscription has nothing to return.
            ERROR_NO_MORE_ITEMS | ERROR_TIMEOUT | ERROR_INVALID_OPERATION => Ok(Vec::new()),
            c => Err(c),
        },
    }
}

/// Result of inspecting one channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ChannelProbe {
    pub exists: bool,
    pub enabled: Option<bool>,
    /// `Err(win32 code)` when the channel cannot be read by this process.
    pub readable: Result<(), u32>,
}

/// Check existence, enabled state and read access of a channel.
pub(crate) fn probe_channel(channel: &str) -> ChannelProbe {
    let w = wide(channel);
    // SAFETY: NUL-terminated channel path.
    let cfg = match unsafe { EvtOpenChannelConfig(None, PCWSTR(w.as_ptr()), 0) } {
        Ok(h) => Some(EvtHandle(h)),
        Err(e) if code(&e) == ERROR_EVT_CHANNEL_NOT_FOUND => {
            return ChannelProbe { exists: false, enabled: None, readable: Err(ERROR_EVT_CHANNEL_NOT_FOUND) };
        }
        Err(_) => None,
    };
    let enabled = cfg.as_ref().and_then(|c| {
        let mut v = EVT_VARIANT::default();
        let mut used = 0u32;
        // SAFETY: `v` is a valid EVT_VARIANT-sized buffer.
        unsafe {
            EvtGetChannelConfigProperty(c.0, EvtChannelConfigEnabled, 0, std::mem::size_of::<EVT_VARIANT>() as u32, Some(&mut v), &mut used)
        }
        .ok()?;
        // SAFETY: EvtChannelConfigEnabled is returned as EvtVarTypeBoolean.
        Some(unsafe { v.Anonymous.BooleanVal }.as_bool())
    });
    // SAFETY: NUL-terminated strings; the result set is closed on drop.
    let q = wide("*");
    let readable =
        match unsafe { EvtQuery(None, PCWSTR(w.as_ptr()), PCWSTR(q.as_ptr()), EvtQueryChannelPath.0 | EvtQueryReverseDirection.0) } {
            Ok(h) => {
                let rs = EvtHandle(h);
                next(&rs, 1, 0).map(|_| ())
            }
            Err(e) => Err(code(&e)),
        };
    ChannelProbe { exists: true, enabled, readable }
}

/// Bookmark of the newest record of a channel, `None` when it is empty.
pub(crate) fn newest_bookmark(channel: &str) -> Result<Option<EvtHandle>, u32> {
    let (w, q) = (wide(channel), wide("*"));
    // SAFETY: NUL-terminated strings; the result set is closed on drop.
    let rs = unsafe { EvtQuery(None, PCWSTR(w.as_ptr()), PCWSTR(q.as_ptr()), EvtQueryChannelPath.0 | EvtQueryReverseDirection.0) }
        .map(EvtHandle)
        .map_err(|e| code(&e))?;
    let Some(newest) = next(&rs, 1, 1000)?.pop() else { return Ok(None) };
    let bm = create_bookmark(None)?;
    update_bookmark(&bm, &newest)?;
    Ok(Some(bm))
}

/// Cache of publisher metadata handles for `EvtFormatMessage`.
#[derive(Default)]
pub(crate) struct Publishers {
    map: HashMap<String, Option<EvtHandle>>,
}

impl Publishers {
    /// Localized event message, when the publisher provides one.
    pub(crate) fn format(&mut self, provider: &str, ev: &EvtHandle) -> Option<String> {
        let pm = self
            .map
            .entry(provider.to_string())
            .or_insert_with(|| {
                let w = wide(provider);
                // SAFETY: NUL-terminated publisher name; no log file path.
                unsafe { EvtOpenPublisherMetadata(None, PCWSTR(w.as_ptr()), PCWSTR::null(), 0, 0) }.ok().map(EvtHandle)
            })
            .as_ref()?;
        let mut used = 0u32;
        // SAFETY: size query without buffer.
        let first = unsafe { EvtFormatMessage(Some(pm.0), Some(ev.0), 0, None, EvtFormatMessageEvent.0, None, &mut used) };
        if let Err(e) = first
            && code(&e) != ERROR_INSUFFICIENT_BUFFER
        {
            return None;
        }
        let mut buf = vec![0u16; used as usize + 1];
        // SAFETY: buffer valid for its length in u16 units.
        unsafe { EvtFormatMessage(Some(pm.0), Some(ev.0), 0, None, EvtFormatMessageEvent.0, Some(&mut buf), &mut used) }.ok()?;
        Some(from_wide(&buf))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probes_real_channels() {
        let sys = probe_channel("System");
        assert!(sys.exists);
        assert_eq!(sys.enabled, Some(true));
        assert_eq!(sys.readable, Ok(()));
        let missing = probe_channel("Ilios-Does-Not-Exist/Operational");
        assert!(!missing.exists);
        assert_eq!(missing.readable, Err(ERROR_EVT_CHANNEL_NOT_FOUND));
        let sec = probe_channel("Security");
        assert!(sec.exists);
        if !crate::host::privileges().can_read_security_log() {
            assert_eq!(sec.readable, Err(ERROR_ACCESS_DENIED));
        }
    }

    #[test]
    fn query_render_and_bookmark_roundtrip() {
        let w = wide("System");
        let q = wide("*");
        // SAFETY: test-only direct query.
        let rs = EvtHandle(
            unsafe { EvtQuery(None, PCWSTR(w.as_ptr()), PCWSTR(q.as_ptr()), EvtQueryChannelPath.0 | EvtQueryReverseDirection.0) }.unwrap(),
        );
        let evs = next(&rs, 2, 1000).unwrap();
        assert!(!evs.is_empty());
        let xml = render_xml(&evs[0]).unwrap();
        let pe = crate::eventlog::xml::parse_event_xml(&xml).unwrap();
        assert_eq!(pe.channel, "System");
        let bm = create_bookmark(None).unwrap();
        update_bookmark(&bm, &evs[0]).unwrap();
        let bxml = render_bookmark(&bm).unwrap();
        assert!(bxml.contains("BookmarkList"), "{bxml}");
        assert!(create_bookmark(Some(&bxml)).is_ok());
        let mut pubs = Publishers::default();
        // Most System providers have message tables; not all, so only check it does not crash.
        let _ = pubs.format(&pe.provider, &evs[0]);
    }
}
