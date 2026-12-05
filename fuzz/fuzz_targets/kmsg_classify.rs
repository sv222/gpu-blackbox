#![no_main]

use std::io::Cursor;

use gpu_blackbox::classify::classify;
use gpu_blackbox::kmsg::{LineFramer, parse_record};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for line in LineFramer::new(Cursor::new(data)) {
        let Ok(raw) = line else { continue };
        if let Ok(record) = parse_record(&raw) {
            let _ = classify(&record);
        }
    }
});
