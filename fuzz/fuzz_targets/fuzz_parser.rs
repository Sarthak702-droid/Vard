#![no_main]
use libfuzzer_sys::fuzz_target;
use vard::manifest::CapabilityPolicy;

fuzz_target!(|data: &[u8]| {
    if let Ok(src) = std::str::from_utf8(data) {
        let policy = CapabilityPolicy::from_rules(&[], &[]).unwrap();
        let _ = vard::parser::parse(src, "fuzz.vd");
        let _ = vard::cli::compile_source(src, "fuzz.vd", &policy);
    }
});
