/// Opinionated Vard code formatter (`vard fmt`).
/// Normalizes tabs to 4 spaces, trims trailing whitespace, preserves comments
/// and blank lines (collapsing runs of >2 blank lines), and ensures a single
/// trailing newline.
pub fn format_source(source: &str) -> String {
    let mut out_lines: Vec<String> = Vec::new();
    let mut blank_run = 0usize;

    for raw in source.lines() {
        let trimmed_end = raw.trim_end();
        if trimmed_end.is_empty() {
            blank_run += 1;
            if blank_run <= 1 && !out_lines.is_empty() {
                out_lines.push(String::new());
            }
            continue;
        }
        blank_run = 0;

        // Convert leading tabs/spaces into clean 4-space indentation levels.
        let mut indent_cols = 0usize;
        let mut byte_idx = 0usize;
        for (i, ch) in trimmed_end.char_indices() {
            match ch {
                ' ' => {
                    indent_cols += 1;
                    byte_idx = i + 1;
                }
                '\t' => {
                    indent_cols += 4;
                    byte_idx = i + 1;
                }
                _ => {
                    byte_idx = i;
                    break;
                }
            }
        }
        let content = &trimmed_end[byte_idx..];
        let level = indent_cols.div_ceil(4).min(if indent_cols == 0 { 0 } else { indent_cols.div_ceil(4) });
        let normalized_indent = " ".repeat(level * 4);

        // Normalize arrow spacing `->` only outside string literals.
        let formatted_content = normalize_outside_strings(content);
        out_lines.push(format!("{normalized_indent}{formatted_content}"));
    }

    while out_lines.last().map(|l| l.is_empty()).unwrap_or(false) {
        out_lines.pop();
    }

    if out_lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", out_lines.join("\n"))
    }
}

fn normalize_outside_strings(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    let mut in_str = false;

    while i < chars.len() {
        let ch = chars[i];
        if in_str {
            out.push(ch);
            if ch == '\\' && i + 1 < chars.len() {
                i += 1;
                out.push(chars[i]);
            } else if ch == '"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if ch == '#' {
            // Preserve comment verbatim to EOL
            for &c in &chars[i..] {
                out.push(c);
            }
            break;
        }
        if ch == '"' {
            in_str = true;
            out.push(ch);
            i += 1;
            continue;
        }
        if ch == ',' {
            out.push(',');
            if i + 1 < chars.len() && chars[i + 1] != ' ' && chars[i + 1] != ')' && chars[i + 1] != ']' && chars[i + 1] != '}' {
                out.push(' ');
            }
            i += 1;
            continue;
        }
        out.push(ch);
        i += 1;
    }

    out
}
