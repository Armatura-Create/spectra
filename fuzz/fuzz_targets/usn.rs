#![no_main]
//! USN change journal buffers (`FSCTL_READ_USN_JOURNAL`): records are read from a
//! buffer the file system filled, but names and lengths are not trusted.

use libfuzzer_sys::fuzz_target;
use spectra_collect::usn;

fuzz_target!(|data: &[u8]| {
    if let Some((_next, records, _skipped)) = usn::parse_records(data) {
        for record in &records {
            let _ = record.is_interesting();
            let _ = usn::reason_names(record.reason);
        }
    }
});
