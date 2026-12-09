#![no_main]
use aip_gateway::Record;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    if let Ok(record) = Record::decode(bytes) {
        assert_eq!(record.canonical_bytes().unwrap(), bytes);
    }
});
