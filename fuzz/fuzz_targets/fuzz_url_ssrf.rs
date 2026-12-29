#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(raw) = std::str::from_utf8(data) {
        let _ = vard::security::validate_http_url_static(raw);
        let _ = vard::security::validate_http_method(raw);
        let _ = vard::security::reject_crlf_and_null(raw, "fuzz");
        let _ = vard::security::reject_confusable_separators(raw, "fuzz");
        let _ = vard::security::is_obfuscated_ip(raw);
    }
});
