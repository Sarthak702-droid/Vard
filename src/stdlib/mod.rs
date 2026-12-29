pub mod collections_mod;
pub mod crypto_mod;
pub mod data_mod;
pub mod text_regex_mod;
pub mod time_mod;

use crate::checker::Ty;
use crate::runtime::{RuntimeError, Value};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct StdlibFnDoc {
    pub name: &'static str,
    pub signature: &'static str,
    pub capability: &'static str,
    pub summary: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct StdlibModuleDoc {
    pub name: &'static str,
    pub capability: &'static str,
    pub summary: &'static str,
    pub functions: &'static [StdlibFnDoc],
}

pub static STDLIB_MODULES: &[StdlibModuleDoc] = &[
    StdlibModuleDoc {
        name: "secret",
        capability: "pure (from_env needs env)",
        summary: "Zero-leak taint-tracked credentials with automatic [REDACTED] display & logging",
        functions: &[
            StdlibFnDoc { name: "wrap", signature: "secret.wrap(value) -> Secret", capability: "pure", summary: "Wrap any value in an auto-redacting Secret" },
            StdlibFnDoc { name: "from_env", signature: "secret.from_env(key: Text) -> Secret?", capability: "env", summary: "Read an environment variable directly into a Secret" },
            StdlibFnDoc { name: "bearer", signature: "secret.bearer(s: Secret) -> Secret", capability: "pure", summary: "Format 'Bearer <token>' while preserving Secret taint" },
            StdlibFnDoc { name: "prefix", signature: "secret.prefix(prefix: Text, s: Secret) -> Secret", capability: "pure", summary: "Prepend text to a Secret while keeping it tainted" },
            StdlibFnDoc { name: "is_secret", signature: "secret.is_secret(value) -> Bool", capability: "pure", summary: "Check whether a value is taint-tracked as Secret" },
            StdlibFnDoc { name: "reveal", signature: "secret.reveal(s: Secret) -> Text", capability: "pure (audited)", summary: "Explicitly unmask a Secret (flagged by `vard audit`)" },
        ],
    },
    StdlibModuleDoc {
        name: "crypto",
        capability: "pure",
        summary: "Pure-Rust FIPS 180-4 SHA-256, HMAC-SHA256, constant-time compare, CSPRNG tokens & UUIDs",
        functions: &[
            StdlibFnDoc { name: "sha256", signature: "crypto.sha256(data: Text) -> Text", capability: "pure", summary: "Hex-encoded SHA-256 digest" },
            StdlibFnDoc { name: "hmac_sha256", signature: "crypto.hmac_sha256(key, msg) -> Text", capability: "pure", summary: "Hex-encoded HMAC-SHA256 (accepts Secret keys)" },
            StdlibFnDoc { name: "constant_eq", signature: "crypto.constant_eq(a, b) -> Bool", capability: "pure", summary: "Constant-time comparison to prevent timing attacks" },
            StdlibFnDoc { name: "token", signature: "crypto.token(bytes: Int = 32) -> Secret", capability: "pure", summary: "Generate CSPRNG URL-safe token wrapped as Secret" },
            StdlibFnDoc { name: "uuid", signature: "crypto.uuid() -> Text", capability: "pure", summary: "Generate RFC 4122 UUID v4" },
            StdlibFnDoc { name: "hex_encode", signature: "crypto.hex_encode(data: Text) -> Text", capability: "pure", summary: "Lowercase hex encoding" },
            StdlibFnDoc { name: "hex_decode", signature: "crypto.hex_decode(hex: Text) -> Text", capability: "pure", summary: "Decode hex string to UTF-8 Text" },
        ],
    },
    StdlibModuleDoc {
        name: "base64",
        capability: "pure",
        summary: "RFC 4648 Base64 (standard & URL-safe) and hex codecs",
        functions: &[
            StdlibFnDoc { name: "encode", signature: "base64.encode(data: Text) -> Text", capability: "pure", summary: "Standard Base64 encode" },
            StdlibFnDoc { name: "decode", signature: "base64.decode(data: Text) -> Text", capability: "pure", summary: "Standard Base64 decode" },
            StdlibFnDoc { name: "encode_url", signature: "base64.encode_url(data: Text) -> Text", capability: "pure", summary: "URL-safe Base64 encode (no padding)" },
            StdlibFnDoc { name: "decode_url", signature: "base64.decode_url(data: Text) -> Text", capability: "pure", summary: "URL-safe Base64 decode" },
            StdlibFnDoc { name: "hex_encode", signature: "base64.hex_encode(data: Text) -> Text", capability: "pure", summary: "Hex encode" },
            StdlibFnDoc { name: "hex_decode", signature: "base64.hex_decode(data: Text) -> Text", capability: "pure", summary: "Hex decode" },
        ],
    },
    StdlibModuleDoc {
        name: "regex",
        capability: "pure",
        summary: "Linear-time ReDoS-proof Thompson NFA regular expression engine",
        functions: &[
            StdlibFnDoc { name: "is_match", signature: "regex.is_match(pattern: Text, text: Text) -> Bool", capability: "pure", summary: "Test if pattern matches anywhere in text" },
            StdlibFnDoc { name: "find", signature: "regex.find(pattern: Text, text: Text) -> Text?", capability: "pure", summary: "Find first match or none" },
            StdlibFnDoc { name: "find_all", signature: "regex.find_all(pattern: Text, text: Text) -> List[Text]", capability: "pure", summary: "Find all non-overlapping matches" },
            StdlibFnDoc { name: "replace", signature: "regex.replace(pattern: Text, text: Text, repl: Text) -> Text", capability: "pure", summary: "Replace all matches with replacement text" },
            StdlibFnDoc { name: "split", signature: "regex.split(pattern: Text, text: Text) -> List[Text]", capability: "pure", summary: "Split text by regex matches" },
        ],
    },
    StdlibModuleDoc {
        name: "csv",
        capability: "pure",
        summary: "RFC 4180 CSV parser and serializer",
        functions: &[
            StdlibFnDoc { name: "parse", signature: "csv.parse(input: Text, delim: Text = \",\") -> List[List[Text]]", capability: "pure", summary: "Parse CSV into list of rows" },
            StdlibFnDoc { name: "parse_maps", signature: "csv.parse_maps(input: Text, delim: Text = \",\") -> List[Map[Text, Text]]", capability: "pure", summary: "Parse CSV with header row into list of maps" },
            StdlibFnDoc { name: "stringify", signature: "csv.stringify(rows: List, delim: Text = \",\") -> Text", capability: "pure", summary: "Encode list of rows to CSV" },
            StdlibFnDoc { name: "stringify_maps", signature: "csv.stringify_maps(rows: List) -> Text", capability: "pure", summary: "Encode list of maps with header row to CSV" },
        ],
    },
    StdlibModuleDoc {
        name: "json",
        capability: "pure",
        summary: "JSON parsing, path querying, validation, and secret-redacting serialization",
        functions: &[
            StdlibFnDoc { name: "parse", signature: "json.parse(raw: Text) -> Json", capability: "pure", summary: "Parse JSON text into a Json object" },
            StdlibFnDoc { name: "stringify", signature: "json.stringify(value) -> Text", capability: "pure", summary: "Serialize value to compact JSON (redacts Secrets)" },
            StdlibFnDoc { name: "pretty", signature: "json.pretty(value) -> Text", capability: "pure", summary: "Serialize value to pretty JSON (redacts Secrets)" },
            StdlibFnDoc { name: "valid", signature: "json.valid(raw: Text) -> Bool", capability: "pure", summary: "Check whether text is valid JSON" },
            StdlibFnDoc { name: "get_path", signature: "json.get_path(obj, dotted_path: Text) -> Unknown", capability: "pure", summary: "Safely traverse nested JSON keys/indices (e.g. 'user.roles.0')" },
            StdlibFnDoc { name: "keys", signature: "json.keys(obj: Json) -> List[Text]", capability: "pure", summary: "Sorted keys of a JSON object" },
            StdlibFnDoc { name: "to_value", signature: "json.to_value(obj: Json) -> Unknown", capability: "pure", summary: "Convert Json into native Map/List/scalar values" },
        ],
    },
    StdlibModuleDoc {
        name: "toml",
        capability: "pure",
        summary: "TOML configuration parsing & serialization",
        functions: &[
            StdlibFnDoc { name: "parse", signature: "toml.parse(raw: Text) -> Map", capability: "pure", summary: "Parse TOML into native Maps/Lists/scalars" },
            StdlibFnDoc { name: "stringify", signature: "toml.stringify(value) -> Text", capability: "pure", summary: "Serialize value as TOML" },
            StdlibFnDoc { name: "valid", signature: "toml.valid(raw: Text) -> Bool", capability: "pure", summary: "Validate TOML syntax" },
        ],
    },
    StdlibModuleDoc {
        name: "url",
        capability: "pure",
        summary: "URL parser, percent encoder/decoder, and query string builder",
        functions: &[
            StdlibFnDoc { name: "parse", signature: "url.parse(raw: Text) -> Map", capability: "pure", summary: "Parse scheme, host, port, path, query, fragment" },
            StdlibFnDoc { name: "encode", signature: "url.encode(s: Text) -> Text", capability: "pure", summary: "RFC 3986 percent-encode" },
            StdlibFnDoc { name: "decode", signature: "url.decode(s: Text) -> Text", capability: "pure", summary: "Percent-decode" },
            StdlibFnDoc { name: "host", signature: "url.host(raw: Text) -> Text", capability: "pure", summary: "Extract hostname from URL" },
            StdlibFnDoc { name: "path", signature: "url.path(raw: Text) -> Text", capability: "pure", summary: "Extract path component from URL" },
            StdlibFnDoc { name: "scheme", signature: "url.scheme(raw: Text) -> Text", capability: "pure", summary: "Extract URL scheme" },
            StdlibFnDoc { name: "query", signature: "url.query(raw: Text) -> Map", capability: "pure", summary: "Parse query string into Map" },
            StdlibFnDoc { name: "build_query", signature: "url.build_query(params: Map) -> Text", capability: "pure", summary: "Encode Map as query string" },
        ],
    },
    StdlibModuleDoc {
        name: "path",
        capability: "pure",
        summary: "Cross-platform path manipulation (zero filesystem capability required)",
        functions: &[
            StdlibFnDoc { name: "join", signature: "path.join(parts...) -> Text", capability: "pure", summary: "Join path segments cleanly" },
            StdlibFnDoc { name: "dir", signature: "path.dir(p: Text) -> Text", capability: "pure", summary: "Parent directory" },
            StdlibFnDoc { name: "base", signature: "path.base(p: Text) -> Text", capability: "pure", summary: "Base filename" },
            StdlibFnDoc { name: "ext", signature: "path.ext(p: Text) -> Text", capability: "pure", summary: "File extension without dot" },
            StdlibFnDoc { name: "stem", signature: "path.stem(p: Text) -> Text", capability: "pure", summary: "Filename without extension" },
            StdlibFnDoc { name: "normalize", signature: "path.normalize(p: Text) -> Text", capability: "pure", summary: "Lexically collapse . and .. segments" },
            StdlibFnDoc { name: "is_abs", signature: "path.is_abs(p: Text) -> Bool", capability: "pure", summary: "Check if path is absolute" },
            StdlibFnDoc { name: "split", signature: "path.split(p: Text) -> List[Text]", capability: "pure", summary: "Split path into components" },
        ],
    },
    StdlibModuleDoc {
        name: "text",
        capability: "pure",
        summary: "Rich string helpers: title case, slugify, padding, templates, line/word splitting",
        functions: &[
            StdlibFnDoc { name: "title", signature: "text.title(s: Text) -> Text", capability: "pure", summary: "Title-case words" },
            StdlibFnDoc { name: "slug", signature: "text.slug(s: Text) -> Text", capability: "pure", summary: "URL-safe lowercase hyphen slug" },
            StdlibFnDoc { name: "lines", signature: "text.lines(s: Text) -> List[Text]", capability: "pure", summary: "Split into lines" },
            StdlibFnDoc { name: "words", signature: "text.words(s: Text) -> List[Text]", capability: "pure", summary: "Split on whitespace" },
            StdlibFnDoc { name: "repeat", signature: "text.repeat(s: Text, n: Int) -> Text", capability: "pure", summary: "Repeat text n times" },
            StdlibFnDoc { name: "pad_left", signature: "text.pad_left(s: Text, w: Int, fill: Text = \" \") -> Text", capability: "pure", summary: "Left-pad to width" },
            StdlibFnDoc { name: "pad_right", signature: "text.pad_right(s: Text, w: Int, fill: Text = \" \") -> Text", capability: "pure", summary: "Right-pad to width" },
            StdlibFnDoc { name: "truncate", signature: "text.truncate(s: Text, max: Int, suffix: Text = \"...\") -> Text", capability: "pure", summary: "Truncate text cleanly" },
            StdlibFnDoc { name: "template", signature: "text.template(tpl: Text, vars: Map) -> Text", capability: "pure", summary: "Replace {{key}} safely (redacts Secrets)" },
            StdlibFnDoc { name: "count", signature: "text.count(s: Text, sub: Text) -> Int", capability: "pure", summary: "Count non-overlapping occurrences" },
            StdlibFnDoc { name: "is_empty", signature: "text.is_empty(s: Text) -> Bool", capability: "pure", summary: "True if blank/whitespace" },
            StdlibFnDoc { name: "is_digit", signature: "text.is_digit(s: Text) -> Bool", capability: "pure", summary: "True if all ASCII digits" },
            StdlibFnDoc { name: "is_alpha", signature: "text.is_alpha(s: Text) -> Bool", capability: "pure", summary: "True if all alphabetic" },
            StdlibFnDoc { name: "strip_prefix", signature: "text.strip_prefix(s: Text, p: Text) -> Text", capability: "pure", summary: "Remove leading prefix if present" },
            StdlibFnDoc { name: "strip_suffix", signature: "text.strip_suffix(s: Text, p: Text) -> Text", capability: "pure", summary: "Remove trailing suffix if present" },
        ],
    },
    StdlibModuleDoc {
        name: "collections",
        capability: "pure",
        summary: "Python-inspired Counter, unique, sort, zip, chunk, flatten, group_by_key & stats",
        functions: &[
            StdlibFnDoc { name: "counter", signature: "collections.counter(list) -> Map[Text, Int]", capability: "pure", summary: "Frequency map like Python collections.Counter" },
            StdlibFnDoc { name: "unique", signature: "collections.unique(list) -> List", capability: "pure", summary: "Order-preserving deduplication" },
            StdlibFnDoc { name: "sort", signature: "collections.sort(list) -> List", capability: "pure", summary: "Return sorted copy" },
            StdlibFnDoc { name: "reverse", signature: "collections.reverse(list) -> List", capability: "pure", summary: "Return reversed copy" },
            StdlibFnDoc { name: "zip", signature: "collections.zip(a, b) -> List", capability: "pure", summary: "Pair elements from two lists" },
            StdlibFnDoc { name: "chunk", signature: "collections.chunk(list, size: Int) -> List", capability: "pure", summary: "Split list into fixed-size chunks" },
            StdlibFnDoc { name: "flatten", signature: "collections.flatten(list) -> List", capability: "pure", summary: "Flatten one level of nested lists" },
            StdlibFnDoc { name: "group_by_key", signature: "collections.group_by_key(list, key: Text) -> Map", capability: "pure", summary: "Group list of maps/records by field value" },
            StdlibFnDoc { name: "enumerate", signature: "collections.enumerate(list) -> List[Map]", capability: "pure", summary: "Attach {index, value} maps" },
            StdlibFnDoc { name: "sum", signature: "collections.sum(list) -> Int|Float", capability: "pure", summary: "Checked sum of numbers" },
            StdlibFnDoc { name: "avg", signature: "collections.avg(list) -> Float", capability: "pure", summary: "Arithmetic mean" },
            StdlibFnDoc { name: "median", signature: "collections.median(list) -> Float", capability: "pure", summary: "Median value" },
            StdlibFnDoc { name: "merge", signature: "collections.merge(a: Map, b: Map) -> Map", capability: "pure", summary: "Merge two maps (b wins)" },
            StdlibFnDoc { name: "take", signature: "collections.take(list, n: Int) -> List", capability: "pure", summary: "First n elements" },
            StdlibFnDoc { name: "drop", signature: "collections.drop(list, n: Int) -> List", capability: "pure", summary: "Skip first n elements" },
            StdlibFnDoc { name: "keys", signature: "collections.keys(map) -> List[Text]", capability: "pure", summary: "Sorted map keys" },
            StdlibFnDoc { name: "values", signature: "collections.values(map) -> List", capability: "pure", summary: "Map values in key order" },
            StdlibFnDoc { name: "range_step", signature: "collections.range_step(start, end, step) -> List[Int]", capability: "pure", summary: "Numeric range with custom step" },
        ],
    },
    StdlibModuleDoc {
        name: "time",
        capability: "pure",
        summary: "UTC timestamps, exact ISO-8601 formatting/parsing, and duration arithmetic",
        functions: &[
            StdlibFnDoc { name: "now_ms", signature: "time.now_ms() -> Int", capability: "pure", summary: "Current Unix epoch in milliseconds" },
            StdlibFnDoc { name: "now_s", signature: "time.now_s() -> Int", capability: "pure", summary: "Current Unix epoch in seconds" },
            StdlibFnDoc { name: "iso_now", signature: "time.iso_now() -> Text", capability: "pure", summary: "Current UTC timestamp as ISO-8601" },
            StdlibFnDoc { name: "format_iso", signature: "time.format_iso(epoch_s: Int) -> Text", capability: "pure", summary: "Format epoch seconds to ISO-8601 UTC" },
            StdlibFnDoc { name: "parse_iso", signature: "time.parse_iso(iso: Text) -> Int", capability: "pure", summary: "Parse ISO-8601 date/datetime to epoch seconds" },
            StdlibFnDoc { name: "diff_s", signature: "time.diff_s(start_s: Int, end_s: Int) -> Int", capability: "pure", summary: "Difference in seconds" },
            StdlibFnDoc { name: "add_seconds", signature: "time.add_seconds(ts: Int, delta: Int) -> Int", capability: "pure", summary: "Add seconds to epoch timestamp" },
            StdlibFnDoc { name: "sleep_ms", signature: "time.sleep_ms(ms: Int) -> Unit", capability: "pure", summary: "Sleep for milliseconds" },
        ],
    },
    StdlibModuleDoc {
        name: "math",
        capability: "pure",
        summary: "Arithmetic, trigonometry, number theory, constants & statistics",
        functions: &[
            StdlibFnDoc { name: "abs", signature: "math.abs(x)", capability: "pure", summary: "Absolute value" },
            StdlibFnDoc { name: "floor", signature: "math.floor(x) -> Int", capability: "pure", summary: "Floor to Int" },
            StdlibFnDoc { name: "ceil", signature: "math.ceil(x) -> Int", capability: "pure", summary: "Ceil to Int" },
            StdlibFnDoc { name: "round", signature: "math.round(x) -> Int", capability: "pure", summary: "Round to nearest Int" },
            StdlibFnDoc { name: "sqrt", signature: "math.sqrt(x) -> Float", capability: "pure", summary: "Square root" },
            StdlibFnDoc { name: "pow", signature: "math.pow(base, exp) -> Float", capability: "pure", summary: "Exponentiation" },
            StdlibFnDoc { name: "log", signature: "math.log(x) -> Float", capability: "pure", summary: "Natural logarithm" },
            StdlibFnDoc { name: "log10", signature: "math.log10(x) -> Float", capability: "pure", summary: "Base-10 logarithm" },
            StdlibFnDoc { name: "exp", signature: "math.exp(x) -> Float", capability: "pure", summary: "e^x" },
            StdlibFnDoc { name: "sin", signature: "math.sin(x) -> Float", capability: "pure", summary: "Sine (radians)" },
            StdlibFnDoc { name: "cos", signature: "math.cos(x) -> Float", capability: "pure", summary: "Cosine (radians)" },
            StdlibFnDoc { name: "tan", signature: "math.tan(x) -> Float", capability: "pure", summary: "Tangent (radians)" },
            StdlibFnDoc { name: "clamp", signature: "math.clamp(x, lo, hi)", capability: "pure", summary: "Clamp x into [lo, hi]" },
            StdlibFnDoc { name: "sign", signature: "math.sign(x) -> Int", capability: "pure", summary: "Sign (-1, 0, 1)" },
            StdlibFnDoc { name: "gcd", signature: "math.gcd(a: Int, b: Int) -> Int", capability: "pure", summary: "Greatest common divisor" },
            StdlibFnDoc { name: "lcm", signature: "math.lcm(a: Int, b: Int) -> Int", capability: "pure", summary: "Least common multiple" },
            StdlibFnDoc { name: "pi", signature: "math.pi() -> Float", capability: "pure", summary: "Pi constant" },
            StdlibFnDoc { name: "e", signature: "math.e() -> Float", capability: "pure", summary: "Euler's number" },
            StdlibFnDoc { name: "mean", signature: "math.mean(list) -> Float", capability: "pure", summary: "Arithmetic mean" },
            StdlibFnDoc { name: "median", signature: "math.median(list) -> Float", capability: "pure", summary: "Median" },
            StdlibFnDoc { name: "std_dev", signature: "math.std_dev(list) -> Float", capability: "pure", summary: "Population standard deviation" },
        ],
    },
    StdlibModuleDoc {
        name: "rand",
        capability: "pure",
        summary: "Random integers, floats, booleans, list sampling & shuffling (OS CSPRNG on Unix)",
        functions: &[
            StdlibFnDoc { name: "int", signature: "rand.int(min: Int, max: Int) -> Int", capability: "pure", summary: "Inclusive random integer" },
            StdlibFnDoc { name: "float", signature: "rand.float() -> Float", capability: "pure", summary: "Uniform float in [0.0, 1.0)" },
            StdlibFnDoc { name: "bool", signature: "rand.bool() -> Bool", capability: "pure", summary: "Random boolean" },
            StdlibFnDoc { name: "choice", signature: "rand.choice(list)", capability: "pure", summary: "Pick random element" },
            StdlibFnDoc { name: "shuffle", signature: "rand.shuffle(list) -> List", capability: "pure", summary: "Return Fisher-Yates shuffled copy" },
            StdlibFnDoc { name: "uuid", signature: "rand.uuid() -> Text", capability: "pure", summary: "Generate UUID v4" },
        ],
    },
    StdlibModuleDoc {
        name: "uuid",
        capability: "pure",
        summary: "RFC 4122 UUID v4 generation & validation",
        functions: &[
            StdlibFnDoc { name: "v4", signature: "uuid.v4() -> Text", capability: "pure", summary: "Generate UUID v4" },
            StdlibFnDoc { name: "is_valid", signature: "uuid.is_valid(s: Text) -> Bool", capability: "pure", summary: "Validate canonical UUID format" },
        ],
    },
    StdlibModuleDoc {
        name: "log",
        capability: "pure",
        summary: "Structured JSON logger with ISO timestamps & automatic Secret redaction",
        functions: &[
            StdlibFnDoc { name: "debug", signature: "log.debug(msg: Text, fields: Map?)", capability: "pure", summary: "Emit structured debug log line" },
            StdlibFnDoc { name: "info", signature: "log.info(msg: Text, fields: Map?)", capability: "pure", summary: "Emit structured info log line" },
            StdlibFnDoc { name: "warn", signature: "log.warn(msg: Text, fields: Map?)", capability: "pure", summary: "Emit structured warn log line" },
            StdlibFnDoc { name: "error", signature: "log.error(msg: Text, fields: Map?)", capability: "pure", summary: "Emit structured error log line" },
        ],
    },
    StdlibModuleDoc {
        name: "assert",
        capability: "pure",
        summary: "Built-in test assertions for `vard test` and isolated cells",
        functions: &[
            StdlibFnDoc { name: "ok", signature: "assert.ok(cond: Bool, msg: Text = \"\")", capability: "pure", summary: "Fail if condition is false" },
            StdlibFnDoc { name: "is_false", signature: "assert.is_false(cond: Bool, msg: Text = \"\")", capability: "pure", summary: "Fail if condition is true" },
            StdlibFnDoc { name: "eq", signature: "assert.eq(actual, expected, msg: Text = \"\")", capability: "pure", summary: "Fail if actual != expected" },
            StdlibFnDoc { name: "neq", signature: "assert.neq(actual, expected, msg: Text = \"\")", capability: "pure", summary: "Fail if actual == expected" },
            StdlibFnDoc { name: "contains", signature: "assert.contains(haystack, needle, msg: Text = \"\")", capability: "pure", summary: "Fail if needle not contained" },
            StdlibFnDoc { name: "approx", signature: "assert.approx(a, b, tol: Float = 0.0001)", capability: "pure", summary: "Fail if floats differ beyond tolerance" },
            StdlibFnDoc { name: "is_ok", signature: "assert.is_ok(res, msg: Text = \"\")", capability: "pure", summary: "Fail if Cell result is Broken" },
            StdlibFnDoc { name: "is_broken", signature: "assert.is_broken(res, msg: Text = \"\")", capability: "pure", summary: "Fail if Cell result is Ok" },
            StdlibFnDoc { name: "fail", signature: "assert.fail(msg: Text)", capability: "pure", summary: "Unconditionally fail assertion" },
        ],
    },
    StdlibModuleDoc {
        name: "http",
        capability: "net",
        summary: "SSRF-safe HTTP client with custom headers & transparent Secret header injection",
        functions: &[
            StdlibFnDoc { name: "get", signature: "http.get(url: Text, headers: Map?) -> Response", capability: "net", summary: "HTTP GET with optional headers (Secrets unwrapped on wire only)" },
            StdlibFnDoc { name: "post", signature: "http.post(url: Text, body: Text, headers: Map?) -> Response", capability: "net", summary: "HTTP POST with optional headers" },
            StdlibFnDoc { name: "put", signature: "http.put(url: Text, body: Text, headers: Map?) -> Response", capability: "net", summary: "HTTP PUT with optional headers" },
            StdlibFnDoc { name: "delete", signature: "http.delete(url: Text, headers: Map?) -> Response", capability: "net", summary: "HTTP DELETE with optional headers" },
            StdlibFnDoc { name: "request", signature: "http.request(method, url, body: Text = \"\", headers: Map?) -> Response", capability: "net", summary: "Generic HTTP request with redirect SSRF protection" },
        ],
    },
    StdlibModuleDoc {
        name: "files",
        capability: "files.read / files.write",
        summary: "Path-scoped filesystem I/O (also aliased as `fs`)",
        functions: &[
            StdlibFnDoc { name: "read", signature: "files.read(path: Text) -> Text", capability: "files.read", summary: "Read UTF-8 file contents" },
            StdlibFnDoc { name: "read_lines", signature: "files.read_lines(path: Text) -> List[Text]", capability: "files.read", summary: "Read file as list of lines" },
            StdlibFnDoc { name: "read_json", signature: "files.read_json(path: Text) -> Json", capability: "files.read", summary: "Read and parse JSON file" },
            StdlibFnDoc { name: "exists", signature: "files.exists(path: Text) -> Bool", capability: "files.read", summary: "Check if path exists" },
            StdlibFnDoc { name: "is_file", signature: "files.is_file(path: Text) -> Bool", capability: "files.read", summary: "Check if path is a regular file" },
            StdlibFnDoc { name: "is_dir", signature: "files.is_dir(path: Text) -> Bool", capability: "files.read", summary: "Check if path is a directory" },
            StdlibFnDoc { name: "size", signature: "files.size(path: Text) -> Int", capability: "files.read", summary: "File size in bytes" },
            StdlibFnDoc { name: "list", signature: "files.list(dir: Text) -> List[Text]", capability: "files.read", summary: "List directory entries" },
            StdlibFnDoc { name: "write", signature: "files.write(path: Text, content: Text)", capability: "files.write", summary: "Write UTF-8 file" },
            StdlibFnDoc { name: "write_json", signature: "files.write_json(path: Text, value)", capability: "files.write", summary: "Write pretty JSON (redacts Secrets)" },
            StdlibFnDoc { name: "append", signature: "files.append(path: Text, content: Text)", capability: "files.write", summary: "Append text to file" },
            StdlibFnDoc { name: "delete", signature: "files.delete(path: Text)", capability: "files.write", summary: "Delete file" },
            StdlibFnDoc { name: "mkdir", signature: "files.mkdir(path: Text)", capability: "files.write", summary: "Create directory and parents" },
            StdlibFnDoc { name: "copy", signature: "files.copy(src: Text, dst: Text)", capability: "files.read + files.write", summary: "Copy file within scoped paths" },
        ],
    },
    StdlibModuleDoc {
        name: "env",
        capability: "env",
        summary: "Capability-gated environment variable access (with Secret support)",
        functions: &[
            StdlibFnDoc { name: "get", signature: "env.get(key: Text) -> Text?", capability: "env", summary: "Get optional env var" },
            StdlibFnDoc { name: "get_secret", signature: "env.get_secret(key: Text) -> Secret?", capability: "env", summary: "Get env var wrapped as auto-redacting Secret" },
            StdlibFnDoc { name: "require", signature: "env.require(key: Text) -> Text", capability: "env", summary: "Get env var or error if missing" },
            StdlibFnDoc { name: "has", signature: "env.has(key: Text) -> Bool", capability: "env", summary: "Check if env var exists" },
            StdlibFnDoc { name: "keys", signature: "env.keys() -> List[Text]", capability: "env", summary: "Sorted list of env var keys" },
        ],
    },
];

/// Strip optional `std.` prefix so both `import crypto` and `import std.crypto` resolve cleanly.
pub fn normalize_module_name(name: &str) -> &str {
    name.strip_prefix("std.").unwrap_or(name)
}

pub fn is_stdlib_module(name: &str) -> bool {
    let norm = normalize_module_name(name);
    matches!(
        norm,
        "net"
            | "http"
            | "files"
            | "fs"
            | "env"
            | "terminal"
            | "sys"
            | "secret"
            | "crypto"
            | "base64"
            | "regex"
            | "csv"
            | "json"
            | "toml"
            | "url"
            | "path"
            | "text"
            | "collections"
            | "time"
            | "math"
            | "rand"
            | "uuid"
            | "log"
            | "assert"
    )
}

pub fn find_module_doc(name: &str) -> Option<&'static StdlibModuleDoc> {
    let raw = normalize_module_name(name);
    let norm = if raw == "fs" { "files" } else { raw };
    STDLIB_MODULES.iter().find(|m| m.name == norm)
}

/// Type-checker lookup for pure stdlib module calls.
pub fn check_pure_stdlib_call(ns: &str, field: &str, arg_tys: &[Ty]) -> Option<Ty> {
    let norm = normalize_module_name(ns);
    let ty = match (norm, field) {
        // secret (pure operations; secret.from_env handled in checker with env cap)
        ("secret", "wrap") | ("secret", "bearer") | ("secret", "prefix") => Ty::Secret,
        ("secret", "is_secret") => Ty::Bool,
        ("secret", "reveal") => Ty::Text,

        // crypto
        ("crypto", "sha256")
        | ("crypto", "hmac_sha256")
        | ("crypto", "uuid")
        | ("crypto", "hex_encode")
        | ("crypto", "hex_decode") => Ty::Text,
        ("crypto", "token") => Ty::Secret,
        ("crypto", "constant_eq") => Ty::Bool,

        // base64
        ("base64", "encode")
        | ("base64", "decode")
        | ("base64", "encode_url")
        | ("base64", "decode_url")
        | ("base64", "hex_encode")
        | ("base64", "hex_decode") => Ty::Text,

        // uuid
        ("uuid", "v4") => Ty::Text,
        ("uuid", "is_valid") => Ty::Bool,

        // rand
        ("rand", "int") => Ty::Int,
        ("rand", "float") => Ty::Float,
        ("rand", "bool") => Ty::Bool,
        ("rand", "choice") => match arg_tys.first() {
            Some(Ty::List(inner)) => *inner.clone(),
            _ => Ty::Unknown,
        },
        ("rand", "shuffle") => arg_tys.first().cloned().unwrap_or(Ty::List(Box::new(Ty::Unknown))),
        ("rand", "uuid") => Ty::Text,

        // json
        ("json", "parse") => Ty::Json,
        ("json", "stringify") | ("json", "pretty") => Ty::Text,
        ("json", "valid") => Ty::Bool,
        ("json", "keys") => Ty::List(Box::new(Ty::Text)),
        ("json", "get_path") | ("json", "to_value") => Ty::Unknown,

        // toml
        ("toml", "parse") => Ty::Map(Box::new(Ty::Text), Box::new(Ty::Unknown)),
        ("toml", "stringify") => Ty::Text,
        ("toml", "valid") => Ty::Bool,

        // csv
        ("csv", "parse") => Ty::List(Box::new(Ty::List(Box::new(Ty::Text)))),
        ("csv", "parse_maps") => {
            Ty::List(Box::new(Ty::Map(Box::new(Ty::Text), Box::new(Ty::Text))))
        }
        ("csv", "stringify") | ("csv", "stringify_maps") => Ty::Text,

        // url
        ("url", "parse") => Ty::Map(Box::new(Ty::Text), Box::new(Ty::Unknown)),
        ("url", "query") => Ty::Map(Box::new(Ty::Text), Box::new(Ty::Text)),
        ("url", "encode")
        | ("url", "decode")
        | ("url", "host")
        | ("url", "path")
        | ("url", "scheme")
        | ("url", "build_query") => Ty::Text,

        // path
        ("path", "join")
        | ("path", "dir")
        | ("path", "base")
        | ("path", "ext")
        | ("path", "stem")
        | ("path", "normalize") => Ty::Text,
        ("path", "is_abs") => Ty::Bool,
        ("path", "split") => Ty::List(Box::new(Ty::Text)),

        // regex
        ("regex", "is_match") => Ty::Bool,
        ("regex", "find") => Ty::Optional(Box::new(Ty::Text)),
        ("regex", "find_all") | ("regex", "split") => Ty::List(Box::new(Ty::Text)),
        ("regex", "replace") => Ty::Text,

        // text
        ("text", "upper")
        | ("text", "lower")
        | ("text", "trim")
        | ("text", "title")
        | ("text", "slug")
        | ("text", "repeat")
        | ("text", "pad_left")
        | ("text", "pad_right")
        | ("text", "truncate")
        | ("text", "strip_prefix")
        | ("text", "strip_suffix")
        | ("text", "template") => Ty::Text,
        ("text", "lines") | ("text", "words") => Ty::List(Box::new(Ty::Text)),
        ("text", "count") => Ty::Int,
        ("text", "is_empty") | ("text", "is_digit") | ("text", "is_alpha") => Ty::Bool,

        // collections
        ("collections", "counter") => Ty::Map(Box::new(Ty::Text), Box::new(Ty::Int)),
        ("collections", "unique")
        | ("collections", "sort")
        | ("collections", "reverse")
        | ("collections", "take")
        | ("collections", "drop") => arg_tys.first().cloned().unwrap_or(Ty::List(Box::new(Ty::Unknown))),
        ("collections", "zip")
        | ("collections", "chunk")
        | ("collections", "flatten")
        | ("collections", "enumerate")
        | ("collections", "values") => Ty::List(Box::new(Ty::Unknown)),
        ("collections", "keys") => Ty::List(Box::new(Ty::Text)),
        ("collections", "range_step") => Ty::List(Box::new(Ty::Int)),
        ("collections", "group_by_key") | ("collections", "merge") => {
            Ty::Map(Box::new(Ty::Text), Box::new(Ty::Unknown))
        }
        ("collections", "sum") => Ty::Unknown,
        ("collections", "avg") | ("collections", "mean") | ("collections", "median") => Ty::Float,

        // time
        ("time", "now_ms") | ("time", "now_s") | ("time", "parse_iso") | ("time", "diff_s") | ("time", "add_seconds") => Ty::Int,
        ("time", "iso_now") | ("time", "format_iso") => Ty::Text,
        ("time", "sleep_ms") => Ty::Unit,

        // math extras
        ("math", "pow")
        | ("math", "log")
        | ("math", "log10")
        | ("math", "exp")
        | ("math", "sin")
        | ("math", "cos")
        | ("math", "tan")
        | ("math", "atan2")
        | ("math", "pi")
        | ("math", "e")
        | ("math", "mean")
        | ("math", "median")
        | ("math", "std_dev") => Ty::Float,
        ("math", "round") | ("math", "sign") | ("math", "gcd") | ("math", "lcm") => Ty::Int,
        ("math", "clamp") => arg_tys.first().cloned().unwrap_or(Ty::Float),
        ("math", "is_nan") | ("math", "is_inf") => Ty::Bool,
        ("math", "sum") => Ty::Unknown,

        // log
        ("log", "debug") | ("log", "info") | ("log", "warn") | ("log", "error") => Ty::Unit,

        // assert
        ("assert", "ok")
        | ("assert", "is_false")
        | ("assert", "eq")
        | ("assert", "neq")
        | ("assert", "contains")
        | ("assert", "approx")
        | ("assert", "is_ok")
        | ("assert", "is_broken")
        | ("assert", "fail") => Ty::Unit,

        _ => return None,
    };
    Some(ty)
}

/// Dispatch pure stdlib calls at runtime. Returns `Ok(None)` if not handled here.
pub fn call_pure_stdlib(ns: &str, field: &str, args: &[Value]) -> Result<Option<Value>, RuntimeError> {
    let norm = normalize_module_name(ns);
    let res = match norm {
        "crypto" => crypto_mod::call_crypto(field, args)?,
        "base64" => crypto_mod::call_base64(field, args)?,
        "uuid" => crypto_mod::call_uuid(field, args)?,
        "rand" => crypto_mod::call_rand(field, args)?,
        "json" => data_mod::call_json(field, args)?,
        "toml" => data_mod::call_toml(field, args)?,
        "csv" => data_mod::call_csv(field, args)?,
        "url" => data_mod::call_url(field, args)?,
        "path" => data_mod::call_path(field, args)?,
        "regex" => text_regex_mod::call_regex(field, args)?,
        "text" => text_regex_mod::call_text(field, args)?,
        "collections" => collections_mod::call_collections(field, args)?,
        "time" => time_mod::call_time(field, args)?,
        "math" => return collections_mod::call_math_extra(field, args),
        "assert" => return call_assert(field, args).map(Some),
        _ => return Ok(None),
    };
    Ok(Some(res))
}

fn call_assert(field: &str, args: &[Value]) -> Result<Value, RuntimeError> {
    let msg_at = |idx: usize, default: &str| {
        args.get(idx)
            .map(|v| v.display())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| default.to_string())
    };
    match field {
        "ok" => {
            let cond = args.first().map(|v| v.is_truthy()).unwrap_or(false);
            if cond {
                Ok(Value::Unit)
            } else {
                Err(RuntimeError::err("assertion_failed", msg_at(1, "Assertion failed: expected true")))
            }
        }
        "is_false" => {
            let cond = args.first().map(|v| v.is_truthy()).unwrap_or(false);
            if !cond {
                Ok(Value::Unit)
            } else {
                Err(RuntimeError::err("assertion_failed", msg_at(1, "Assertion failed: expected false")))
            }
        }
        "eq" => {
            let a = args.first().unwrap_or(&Value::None);
            let b = args.get(1).unwrap_or(&Value::None);
            if a.equals(b) {
                Ok(Value::Unit)
            } else {
                let d = format!("Assertion failed: {} != {}", a.repr(), b.repr());
                Err(RuntimeError::err("assertion_failed", msg_at(2, &d)))
            }
        }
        "neq" => {
            let a = args.first().unwrap_or(&Value::None);
            let b = args.get(1).unwrap_or(&Value::None);
            if !a.equals(b) {
                Ok(Value::Unit)
            } else {
                let d = format!("Assertion failed: {} == {} (expected not equal)", a.repr(), b.repr());
                Err(RuntimeError::err("assertion_failed", msg_at(2, &d)))
            }
        }
        "contains" => {
            let hay = args.first().unwrap_or(&Value::None);
            let needle = args.get(1).unwrap_or(&Value::None);
            let hit = match hay {
                Value::Text(s) => s.contains(&needle.display()),
                Value::List(items) => items.iter().any(|x| x.equals(needle)),
                Value::Map(m) => m.contains_key(&needle.display()),
                _ => false,
            };
            if hit {
                Ok(Value::Unit)
            } else {
                let d = format!("Assertion failed: {} does not contain {}", hay.repr(), needle.repr());
                Err(RuntimeError::err("assertion_failed", msg_at(2, &d)))
            }
        }
        "approx" => {
            let to_f = |v: &Value| match v {
                Value::Int(n) => Ok(*n as f64),
                Value::Float(f) => Ok(*f),
                _ => Err(RuntimeError::err("type_error", "`assert.approx` expects numeric values")),
            };
            let a = to_f(args.first().unwrap_or(&Value::Float(0.0)))?;
            let b = to_f(args.get(1).unwrap_or(&Value::Float(0.0)))?;
            let tol = args.get(2).map(to_f).transpose()?.unwrap_or(1e-4);
            if (a - b).abs() <= tol {
                Ok(Value::Unit)
            } else {
                Err(RuntimeError::err(
                    "assertion_failed",
                    format!("Assertion failed: |{a} - {b}| > {tol}"),
                ))
            }
        }
        "is_ok" => match args.first() {
            Some(Value::Ok(_)) => Ok(Value::Unit),
            other => {
                let d = format!("Assertion failed: expected Ok(...), got {}", other.map(|v| v.repr()).unwrap_or_else(|| "none".into()));
                Err(RuntimeError::err("assertion_failed", msg_at(1, &d)))
            }
        },
        "is_broken" => match args.first() {
            Some(Value::Broken { .. }) => Ok(Value::Unit),
            other => {
                let d = format!("Assertion failed: expected Broken(...), got {}", other.map(|v| v.repr()).unwrap_or_else(|| "none".into()));
                Err(RuntimeError::err("assertion_failed", msg_at(1, &d)))
            }
        },
        "fail" => Err(RuntimeError::err("assertion_failed", msg_at(0, "Explicit assertion failure"))),
        _ => Err(RuntimeError::err("undefined", format!("Unknown function 'assert.{field}'"))),
    }
}

pub fn render_stdlib_list(json: bool) -> String {
    if json {
        return serde_json::to_string_pretty(STDLIB_MODULES).unwrap_or_default();
    }
    let mut out = String::new();
    out.push_str("Vard Standard Library (v0.1) — zero external dependencies\n");
    out.push_str("Import with `import <module>` or `import std.<module>`.\n\n");
    out.push_str(&format!("  {:<13} {:<26} {}\n", "MODULE", "CAPABILITY", "DESCRIPTION"));
    out.push_str(&format!("  {:<13} {:<26} {}\n", "------", "----------", "-----------"));
    for m in STDLIB_MODULES {
        out.push_str(&format!("  {:<13} {:<26} {}\n", m.name, m.capability, m.summary));
    }
    out.push_str("\nRun `vard stdlib <module>` to inspect functions and signatures.\n");
    out
}

pub fn render_stdlib_module(name: &str, json: bool) -> Result<String, String> {
    let Some(m) = find_module_doc(name) else {
        return Err(format!("Unknown stdlib module '{name}'. Run `vard stdlib` to list modules."));
    };
    if json {
        return Ok(serde_json::to_string_pretty(m).unwrap_or_default());
    }
    let mut out = String::new();
    out.push_str(&format!("Module: {} (capability: {})\n", m.name, m.capability));
    out.push_str(&format!("{}\n\n", m.summary));
    for f in m.functions {
        out.push_str(&format!("  {:<58} [{}]\n", f.signature, f.capability));
        out.push_str(&format!("      {}\n", f.summary));
    }
    Ok(out)
}
