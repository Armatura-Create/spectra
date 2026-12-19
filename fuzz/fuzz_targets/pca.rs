#![no_main]
//! The Program Compatibility Assistant launch log (`PcaAppLaunchDic.txt`, D40):
//! UTF-8 or UTF-16 text any process with admin rights can rewrite.

use libfuzzer_sys::fuzz_target;
use spectra_collect::pca;

fuzz_target!(|data: &[u8]| {
    let text = pca::decode(data);
    let (entries, _truncated) = pca::parse(&text, 0);
    assert!(entries.len() <= pca::MAX_PCA_ENTRIES);
});
