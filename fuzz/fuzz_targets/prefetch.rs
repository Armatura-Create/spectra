#![no_main]
//! Prefetch files (SCCA v30/v31, inside a MAM container on Windows 10+). Any file in
//! `%SystemRoot%\Prefetch` can be crafted by a cheater with admin rights. The real
//! Xpress Huffman decompressor is a Windows call; here the "decompressed" bytes are
//! the payload itself, so the SCCA parser still sees every input.

use libfuzzer_sys::fuzz_target;
use spectra_collect::prefetch;

fuzz_target!(|data: &[u8]| {
    let passthrough =
        |payload: &[u8], size: usize| Some(payload[..payload.len().min(size)].to_vec());
    for parsed in [prefetch::parse(data), prefetch::read(data, &passthrough)] {
        let Ok(parsed) = parsed else {
            continue;
        };
        if let Some(entry) = prefetch::entry(parsed, 0) {
            assert!(entry.referenced_executables.len() <= prefetch::MAX_REFERENCED);
            assert!(!entry.last_runs.is_empty());
        }
    }
});
