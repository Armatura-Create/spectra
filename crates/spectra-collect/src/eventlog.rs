//! `history.eventlog` and `codeintegrity` (DESIGN §9.6, §9.7): which events, how
//! their XML is read and summarized. Querying the logs is in `win::eventlog`.
//!
//! Summaries are written by the client in English from the event's own fields,
//! not Windows' localized message text; user names are left out.

use crate::xml::Tags;

/// A query: channel and the event ids wanted from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Query {
    pub channel: &'static str,
    pub ids: &'static [u32],
}

/// `history.eventlog`: log cleared (Security 1102, any log 104 in System) and
/// services/drivers installed (7045).
pub const HISTORY: [Query; 2] = [
    Query {
        channel: "Security",
        ids: &[1102],
    },
    Query {
        channel: "System",
        ids: &[104, 7045],
    },
];

/// `codeintegrity`: images that failed or were blocked by Code Integrity.
pub const CODE_INTEGRITY: [Query; 1] = [Query {
    channel: "Microsoft-Windows-CodeIntegrity/Operational",
    ids: &[3004, 3033, 3077],
}];

/// Events kept per query (the newest).
pub const MAX_EVENTS_PER_QUERY: usize = 500;

/// XPath for `ids` within the last `window_ms` milliseconds.
pub fn xpath(ids: &[u32], window_ms: u64) -> String {
    let ids = ids
        .iter()
        .map(|id| format!("EventID={id}"))
        .collect::<Vec<_>>()
        .join(" or ");
    format!("*[System[({ids}) and TimeCreated[timediff(@SystemTime) <= {window_ms}]]]")
}

/// The fields of one event that summaries use.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Event {
    pub provider: String,
    pub event_id: u32,
    /// RFC 3339, whole seconds.
    pub time: String,
    pub channel: String,
    /// `EventData/Data[@Name]` and leaf elements of `UserData`.
    pub data: Vec<(String, String)>,
}

impl Event {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.data
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// `2026-12-19T10:42:35.1234567Z` → `2026-12-19T10:42:35Z`.
fn whole_seconds(time: &str) -> Option<String> {
    let (head, _) = time
        .split_once('.')
        .unwrap_or((time.trim_end_matches('Z'), ""));
    (head.len() == 19 && head.as_bytes()[10] == b'T').then(|| format!("{head}Z"))
}

/// Parses an event rendered as XML (`EvtRenderEventXml`).
pub fn parse(xml: &str) -> Option<Event> {
    let mut event = Event::default();
    let mut tags = Tags::new(xml);
    let mut in_system = false;
    let mut in_user_data = false;
    while let Some(tag) = tags.next() {
        match tag.name {
            "System" => in_system = true,
            "/System" => in_system = false,
            "UserData" => in_user_data = true,
            "/UserData" => in_user_data = false,
            "Provider" if in_system => event.provider = tag.attr("Name").unwrap_or_default(),
            "EventID" if in_system => event.event_id = tags.text()?.trim().parse().ok()?,
            "TimeCreated" if in_system => event.time = whole_seconds(&tag.attr("SystemTime")?)?,
            "Channel" if in_system => event.channel = tags.text().unwrap_or_default(),
            "Data" if !tag.self_closing => {
                if let Some(name) = tag.attr("Name") {
                    event.data.push((name, tags.text().unwrap_or_default()));
                }
            }
            name if in_user_data && !name.starts_with('/') && !tag.self_closing => {
                let text = tags.text().unwrap_or_default();
                if !text.trim().is_empty() {
                    event.data.push((name.to_owned(), text));
                }
            }
            _ => {}
        }
    }
    (!event.time.is_empty() && event.event_id != 0).then_some(event)
}

/// One line describing the event; `path` converts kernel paths (`\Device\…`).
pub fn summary(event: &Event, path: &dyn Fn(&str) -> String) -> String {
    let field = |name| event.get(name).unwrap_or("?");
    match event.event_id {
        1102 => "Security log cleared".into(),
        104 => format!("Event log cleared: {}", field("Channel")),
        7045 => format!(
            "Service installed: {} ({}, {}): {}",
            field("ServiceName"),
            field("ServiceType"),
            field("StartType"),
            crate::redact::arguments(&path(field("ImagePath")))
        ),
        3004 => format!("Invalid image hash: {}", path(field("FileName"))),
        3033 => format!(
            "Image did not meet the required signing level: {} (loaded by {})",
            path(field("FileNameBuffer")),
            path(field("ProcessNameBuffer"))
        ),
        3077 => format!(
            "Image blocked by a Code Integrity policy: {} (loaded by {})",
            path(field("FileNameBuffer")),
            path(field("ProcessNameBuffer"))
        ),
        id => format!("Event {id}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INSTALL: &str = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Service Control Manager' Guid='{555908d1-a6d7-4695-8e1e-26931d2012f4}' EventSourceName='Service Control Manager'/><EventID Qualifiers='16384'>7045</EventID><Version>0</Version><Level>4</Level><TimeCreated SystemTime='2026-12-18T21:04:05.6427360Z'/><EventRecordID>9</EventRecordID><Channel>System</Channel><Computer>PC</Computer><Security UserID='S-1-5-21-1-2-3-1001'/></System><EventData><Data Name='ServiceName'>gdrv &amp; co</Data><Data Name='ImagePath'>\\??\\C:\\Users\\p\\AppData\\Local\\Temp\\gdrv.sys</Data><Data Name='ServiceType'>kernel mode driver</Data><Data Name='StartType'>demand start</Data><Data Name='AccountName'></Data></EventData></Event>";

    const CLEARED: &str = "<Event xmlns='x'><System><Provider Name='Microsoft-Windows-Eventlog' Guid='{fc65ddd8}'/><EventID>104</EventID><TimeCreated SystemTime='2026-12-18T21:00:00.1Z'/><Channel>System</Channel></System><UserData><LogFileCleared xmlns='y'><SubjectUserName>player</SubjectUserName><SubjectDomainName>PC</SubjectDomainName><Channel>Application</Channel><BackupPath></BackupPath></LogFileCleared></UserData></Event>";

    fn dos(p: &str) -> String {
        p.trim_start_matches(r"\??\").to_owned()
    }

    #[test]
    fn service_install_event() {
        let event = parse(INSTALL).unwrap();
        assert_eq!(event.provider, "Service Control Manager");
        assert_eq!(event.event_id, 7045);
        assert_eq!(event.time, "2026-12-18T21:04:05Z");
        assert_eq!(event.channel, "System");
        assert_eq!(event.get("ServiceName"), Some("gdrv & co"));
        assert_eq!(
            summary(&event, &dos),
            r"Service installed: gdrv & co (kernel mode driver, demand start): C:\Users\p\AppData\Local\Temp\gdrv.sys"
        );
    }

    #[test]
    fn log_cleared_names_the_log_not_the_user() {
        let event = parse(CLEARED).unwrap();
        assert_eq!(
            event.channel, "System",
            "the System element, not UserData's"
        );
        let text = summary(&event, &dos);
        assert_eq!(text, "Event log cleared: Application");
        assert!(!text.contains("player"));
    }

    #[test]
    fn xpath_and_malformed_input() {
        assert_eq!(
            xpath(&[104, 7045], 2_592_000_000),
            "*[System[(EventID=104 or EventID=7045) and TimeCreated[timediff(@SystemTime) <= 2592000000]]]"
        );
        assert_eq!(
            parse("<Event><System><EventID>x</EventID></System></Event>"),
            None
        );
        assert_eq!(parse(""), None);
        for len in 0..INSTALL.len() {
            if INSTALL.is_char_boundary(len) {
                let _ = parse(&INSTALL[..len]);
            }
        }
    }
}
