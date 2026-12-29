#![no_main]
use libfuzzer_sys::fuzz_target;
use vard::manifest::Manifest;

fuzz_target!(|data: &[u8]| {
    if let Ok(src) = std::str::from_utf8(data) {
        if let Ok(m) = toml::from_str::<Manifest>(src) {
            let _ = m.policy();
        }
    }
});
