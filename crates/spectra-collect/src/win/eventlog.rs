//! Event log queries (DESIGN §9.6, §9.7): `EvtQuery` with an XPath over the
//! window, newest first, rendered as XML and summarized by `crate::eventlog`.
//! The Security log needs elevation.

use spectra_protocol::report::{CheckStatus, Coverage, EventLogEntry};
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_EVT_CHANNEL_NOT_FOUND};
use windows::Win32::System::EventLog::{
    EVT_HANDLE, EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryForwardDirection,
    EvtQueryReverseDirection, EvtRender, EvtRenderEventXml,
};
use windows::core::PCWSTR;

use super::{from_wide, wide};
use crate::Collected;
use crate::eventlog::{self, Event, MAX_EVENTS_PER_QUERY, Query};
use crate::ntpath::Roots;

/// Closes an event log handle once.
struct Handle(EVT_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle came from EvtQuery/EvtNext and is closed exactly once here.
        let _ = unsafe { EvtClose(self.0) };
    }
}

fn is(e: &windows::core::Error, code: windows::Win32::Foundation::WIN32_ERROR) -> bool {
    e.code() == code.to_hresult()
}

fn query(channel: &str, xpath: &str, flags: u32) -> windows::core::Result<Handle> {
    let channel = wide(channel);
    let xpath = wide(xpath);
    // SAFETY: both strings are NUL-terminated and outlive the call.
    let handle = unsafe {
        EvtQuery(
            None,
            PCWSTR(channel.as_ptr()),
            PCWSTR(xpath.as_ptr()),
            flags,
        )
    }?;
    Ok(Handle(handle))
}

/// The event as XML text.
fn render(event: &Handle) -> Option<String> {
    let mut used = 0u32;
    let mut properties = 0u32;
    // SAFETY: size query without a buffer; it fails with "insufficient buffer"
    // and sets `used`, which is all we read.
    let _ = unsafe {
        EvtRender(
            None,
            event.0,
            EvtRenderEventXml.0,
            0,
            None,
            &mut used,
            &mut properties,
        )
    };
    if used == 0 || used > 1024 * 1024 {
        return None;
    }
    let mut buffer = vec![0u16; (used as usize).div_ceil(2)];
    let size = u32::try_from(buffer.len() * 2).ok()?;
    // SAFETY: `buffer` is writable for `size` bytes.
    unsafe {
        EvtRender(
            None,
            event.0,
            EvtRenderEventXml.0,
            size,
            Some(buffer.as_mut_ptr().cast()),
            &mut used,
            &mut properties,
        )
    }
    .ok()?;
    Some(from_wide(&buffer))
}

/// Up to `max` events of a result set, parsed; `true` if more were left.
/// `EvtNext` ends with `ERROR_NO_MORE_ITEMS`; any error ends the read.
fn events(results: &Handle, max: usize) -> (Vec<Event>, bool) {
    let mut out = Vec::new();
    loop {
        let mut batch = [0isize; 64];
        let mut returned = 0u32;
        // SAFETY: valid result set; `batch` receives at most its length of handles.
        let next = unsafe { EvtNext(results.0, &mut batch, 1000, 0, &mut returned) };
        if next.is_err() {
            return (out, false);
        }
        let handles: Vec<Handle> = batch[..returned as usize]
            .iter()
            .map(|&h| Handle(EVT_HANDLE(h)))
            .collect();
        for handle in &handles {
            if out.len() >= max {
                return (out, true);
            }
            if let Some(event) = render(handle).as_deref().and_then(eventlog::parse) {
                out.push(event);
            }
        }
    }
}

/// Time of the oldest event still in the channel.
fn oldest(channel: &str) -> Option<String> {
    let results = query(
        channel,
        "*",
        EvtQueryChannelPath.0 | EvtQueryForwardDirection.0,
    )
    .ok()?;
    events(&results, 1).0.into_iter().next().map(|e| e.time)
}

fn short_name(channel: &str) -> String {
    match channel {
        "Microsoft-Windows-CodeIntegrity/Operational" => "code_integrity".into(),
        other => other.to_ascii_lowercase(),
    }
}

/// Events of `queries` within the last `window_days`, newest first per query.
pub fn collect(
    queries: &[Query],
    window_days: u16,
    window_since: i64,
    roots: &Roots,
) -> Collected<Vec<EventLogEntry>> {
    let mut collected = Collected::completed(Vec::new());
    let window_ms = u64::from(window_days) * 86_400_000;
    let since = crate::rfc3339(window_since).unwrap_or_default();
    let mut covered_from: Option<String> = None;
    let mut failed = 0;
    let to_dos = |p: &str| roots.to_dos(p);
    for q in queries {
        let name = short_name(q.channel);
        let results = match query(
            q.channel,
            &eventlog::xpath(q.ids, window_ms),
            EvtQueryChannelPath.0 | EvtQueryReverseDirection.0,
        ) {
            Ok(results) => results,
            Err(e) if is(&e, ERROR_ACCESS_DENIED) => {
                failed += 1;
                collected
                    .limitations
                    .push(format!("{name}_log_requires_administrator"));
                continue;
            }
            Err(e) if is(&e, ERROR_EVT_CHANNEL_NOT_FOUND) => {
                failed += 1;
                collected.limitations.push(format!("{name}_log_not_found"));
                continue;
            }
            Err(e) => {
                failed += 1;
                collected.note("event_log", format!("{}: {e}", q.channel));
                continue;
            }
        };
        let (events, truncated) = events(&results, MAX_EVENTS_PER_QUERY);
        if truncated {
            collected.mark_truncated();
        }
        collected
            .value
            .extend(events.into_iter().map(|e| EventLogEntry {
                channel: q.channel.into(),
                event_id: e.event_id,
                summary: eventlog::summary(&e, &to_dos),
                provider: e.provider,
                time: e.time,
            }));
        // Logs roll over by size: the Security log often holds days, not weeks.
        if let Some(first) = oldest(q.channel) {
            if first > since {
                collected
                    .limitations
                    .push(format!("{name}_log_shorter_than_window"));
            }
            if covered_from.as_ref().is_none_or(|c| first > *c) {
                covered_from = Some(first);
            }
        }
    }
    if failed == queries.len() {
        collected.status = CheckStatus::Unavailable;
    } else if failed > 0 && collected.status == CheckStatus::Completed {
        collected.status = CheckStatus::Partial;
    }
    collected.coverage = Some(Coverage {
        from: covered_from.map(|first| first.max(since)),
        to: crate::rfc3339(crate::unix_now()),
        requested_days: window_days,
    });
    collected
}
