# Vard `cargo-fuzz` Harness

Coverage-guided fuzz targets for Vard's security-critical surfaces.

## Prerequisites
```bash
rustup toolchain install nightly
cargo install cargo-fuzz
```

## Run Targets
```bash
cargo +nightly fuzz run fuzz_parser -- -max_total_time=60
cargo +nightly fuzz run fuzz_json_toml -- -max_total_time=60
cargo +nightly fuzz run fuzz_url_ssrf -- -max_total_time=60
cargo +nightly fuzz run fuzz_regex -- -max_total_time=60
cargo +nightly fuzz run fuzz_manifest -- -max_total_time=60
```

## Targets
- `fuzz_parser`: lexer + parser + checker + VIR lowering (`MAX_PARSE_DEPTH` guard)
- `fuzz_json_toml`: JSON/TOML nesting/size bomb guards and path sanitizer
- `fuzz_url_ssrf`: URL/SSRF validator, obfuscated IPs, HTTP method, CRLF & confusable checks
- `fuzz_regex`: ReDoS-proof Thompson NFA regex compiler & matcher
- `fuzz_manifest`: `vard.toml` deserialization & `CapabilityPolicy` (`allow`/`deny`) builder

For environments without `nightly`/`cargo-fuzz`, run the deterministic in-tree fuzz-stress test:
```bash
cargo test --test red_team_security red_team_deterministic_fuzz_smoke
```
