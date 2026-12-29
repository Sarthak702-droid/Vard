#![no_main]
use libfuzzer_sys::fuzz_target;
use vard::runtime::Value;

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let split = (data[0] as usize) % data.len();
    if let (Ok(pat), Ok(hay)) = (std::str::from_utf8(&data[1..split.max(1)]), std::str::from_utf8(&data[split.max(1)..])) {
        let _ = vard::stdlib::text_regex_mod::call_regex(
            "is_match",
            &[Value::Text(pat.to_string()), Value::Text(hay.to_string())],
        );
    }
});
