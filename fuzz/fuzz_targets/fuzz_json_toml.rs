#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(src) = std::str::from_utf8(data) {
        let _ = vard::security::validate_json_safety(src);
        let _ = vard::security::validate_toml_safety(src);
        let _ = vard::security::validate_safe_path(src);
    }
});
