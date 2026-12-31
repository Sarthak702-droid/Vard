/// Opinionated Vard code formatter (`vard fmt`).
/// Normalizes tabs and indentation levels to 4 spaces (preserving nesting
/// hierarchy with a lexer-compatible indent stack), trims trailing whitespace
/// outside multiline strings, preserves comments, multiline string contents
/// (including CRLF line endings), and blank lines (collapsing runs of >1 blank
/// line outside strings), and ensures a single trailing newline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FmtState {
    String,
    Interp { brace_depth: usize },
}

pub fn format_source(source: &str) -> String {
    let mut out_lines: Vec<(String, &str)> = Vec::new();
    let mut blank_run = 0usize;
    let mut indent_stack: Vec<usize> = vec![0];
    let mut states: Vec<FmtState> = Vec::new();
    let mut delim_stack: Vec<u8> = Vec::new();

    for (raw, raw_ending) in split_lines_preserving_endings(source) {
        let started_in_code = states.is_empty();

        if !started_in_code {
            blank_run = 0;
            let formatted = normalize_line(raw, &mut states, &mut delim_stack);
            let (final_line, line_end) = if states.is_empty() {
                (formatted.trim_end().to_string(), "\n")
            } else {
                (formatted, raw_ending)
            };
            out_lines.push((final_line, line_end));
            continue;
        }

        let trimmed_end = raw.trim_end();
        if trimmed_end.is_empty() {
            blank_run += 1;
            if blank_run <= 1 && !out_lines.is_empty() {
                out_lines.push((String::new(), "\n"));
            }
            continue;
        }
        blank_run = 0;

        // Convert leading tabs/spaces into column width matching lexer rules (4-column tab stops).
        let mut indent_cols = 0usize;
        let mut byte_idx = 0usize;
        for (i, ch) in trimmed_end.char_indices() {
            match ch {
                ' ' => {
                    indent_cols += 1;
                    byte_idx = i + 1;
                }
                '\t' => {
                    indent_cols += 4 - (indent_cols % 4);
                    byte_idx = i + 1;
                }
                _ => {
                    byte_idx = i;
                    break;
                }
            }
        }
        let content = &trimmed_end[byte_idx..];

        let normalized_indent = if !delim_stack.is_empty() {
            // Continuation line inside (), [], or {}: do not disturb indent_stack.
            let level = indent_stack.len().saturating_sub(1);
            let current_cols = *indent_stack.last().unwrap_or(&0);
            " ".repeat(level * 4 + indent_cols.saturating_sub(current_cols))
        } else if content.starts_with('#') {
            " ".repeat(comment_indent_level(&indent_stack, indent_cols) * 4)
        } else {
            match update_indent_stack(&mut indent_stack, indent_cols) {
                Some(level) => " ".repeat(level * 4),
                // Preserve original indentation on E0101 misalignment instead of silently re-scoping.
                None => raw[..byte_idx].to_string(),
            }
        };

        // Preserve trailing whitespace and original line ending if a multiline string remains open at EOL.
        let raw_content = &raw[byte_idx..];
        let formatted_content = normalize_line(raw_content, &mut states, &mut delim_stack);
        let (final_content, line_end) = if states.is_empty() {
            (formatted_content.trim_end().to_string(), "\n")
        } else {
            (formatted_content, raw_ending)
        };
        out_lines.push((format!("{normalized_indent}{final_content}"), line_end));
    }

    if states.is_empty() {
        while out_lines.last().map(|(l, _)| l.is_empty()).unwrap_or(false) {
            out_lines.pop();
        }
    }

    let mut out = String::with_capacity(source.len() + 1);
    for (line, ending) in out_lines {
        out.push_str(&line);
        out.push_str(ending);
    }
    out
}

fn split_lines_preserving_endings(source: &str) -> Vec<(&str, &str)> {
    let mut lines = Vec::new();
    let mut start = 0usize;
    let bytes = source.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            if i > start && bytes[i - 1] == b'\r' {
                lines.push((&source[start..i - 1], "\r\n"));
            } else {
                lines.push((&source[start..i], "\n"));
            }
            start = i + 1;
        }
    }
    if start < source.len() {
        lines.push((&source[start..], ""));
    }
    lines
}

fn update_indent_stack(indent_stack: &mut Vec<usize>, indent_cols: usize) -> Option<usize> {
    let current = *indent_stack.last().unwrap_or(&0);
    if indent_cols > current {
        indent_stack.push(indent_cols);
    } else if indent_cols < current {
        if !indent_stack.contains(&indent_cols) {
            return None;
        }
        while let Some(&top) = indent_stack.last() {
            if top > indent_cols {
                indent_stack.pop();
            } else {
                break;
            }
        }
        if indent_stack.is_empty() {
            indent_stack.push(0);
        }
    }
    Some(indent_stack.len().saturating_sub(1))
}

fn comment_indent_level(indent_stack: &[usize], indent_cols: usize) -> usize {
    if indent_cols == 0 {
        return 0;
    }
    if let Some(idx) = indent_stack.iter().position(|&c| c == indent_cols) {
        return idx;
    }
    indent_stack.iter().take_while(|&&c| c < indent_cols).count()
}

fn close_delim(delim_stack: &mut Vec<u8>, closing: u8) {
    if let Some(idx) = delim_stack.iter().rposition(|&c| c == closing) {
        delim_stack.truncate(idx);
    }
}

fn normalize_line(line: &str, states: &mut Vec<FmtState>, delim_stack: &mut Vec<u8>) -> String {
    let mut out = String::with_capacity(line.len());
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        match states.last().copied() {
            Some(FmtState::String) => {
                out.push(ch);
                if ch == '\\' {
                    if i + 1 < chars.len() {
                        i += 1;
                        out.push(chars[i]);
                    }
                    // A trailing backslash before '\n' escapes the newline in the
                    // lexer, so it does not escape the first character of the next line.
                } else if ch == '"' {
                    states.pop();
                } else if ch == '{' {
                    states.push(FmtState::Interp { brace_depth: 1 });
                }
                i += 1;
            }
            Some(FmtState::Interp { brace_depth }) => {
                // Consistent with lexer.rs: '#' inside interpolation starts a comment to EOL.
                if ch == '#' {
                    for &c in &chars[i..] {
                        out.push(c);
                    }
                    break;
                }
                if ch == '"' {
                    states.push(FmtState::String);
                    out.push(ch);
                    i += 1;
                    continue;
                }
                if ch == '{' {
                    if let Some(FmtState::Interp { brace_depth: d }) = states.last_mut() {
                        *d += 1;
                    }
                    out.push(ch);
                    i += 1;
                    continue;
                }
                if ch == '}' {
                    if brace_depth <= 1 {
                        states.pop();
                    } else if let Some(FmtState::Interp { brace_depth: d }) = states.last_mut() {
                        *d -= 1;
                    }
                    out.push(ch);
                    i += 1;
                    continue;
                }
                if ch == ',' {
                    out.push(',');
                    if i + 1 < chars.len()
                        && chars[i + 1] != ' '
                        && chars[i + 1] != ')'
                        && chars[i + 1] != ']'
                        && chars[i + 1] != '}'
                    {
                        out.push(' ');
                    }
                    i += 1;
                    continue;
                }
                out.push(ch);
                i += 1;
            }
            None => {
                if ch == '#' {
                    for &c in &chars[i..] {
                        out.push(c);
                    }
                    break;
                }
                if ch == '"' {
                    states.push(FmtState::String);
                    out.push(ch);
                    i += 1;
                    continue;
                }
                if ch == '(' {
                    delim_stack.push(b')');
                    out.push(ch);
                    i += 1;
                    continue;
                }
                if ch == '[' {
                    delim_stack.push(b']');
                    out.push(ch);
                    i += 1;
                    continue;
                }
                if ch == '{' {
                    delim_stack.push(b'}');
                    out.push(ch);
                    i += 1;
                    continue;
                }
                if ch == ')' || ch == ']' || ch == '}' {
                    close_delim(delim_stack, ch as u8);
                    out.push(ch);
                    i += 1;
                    continue;
                }
                if ch == ',' {
                    out.push(',');
                    if i + 1 < chars.len()
                        && chars[i + 1] != ' '
                        && chars[i + 1] != ')'
                        && chars[i + 1] != ']'
                        && chars[i + 1] != '}'
                    {
                        out.push(' ');
                    }
                    i += 1;
                    continue;
                }
                out.push(ch);
                i += 1;
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::format_source;

    #[test]
    fn preserves_two_space_nested_blocks() {
        let src = "\
fn outer(x: Int) -> Int:
  if x > 0:
    if x > 10:
      return x
    return x + 1
  return 0
";
        let expected = "\
fn outer(x: Int) -> Int:
    if x > 0:
        if x > 10:
            return x
        return x + 1
    return 0
";
        let got = format_source(src);
        assert_eq!(got, expected);
        assert_eq!(format_source(&got), expected);
    }

    #[test]
    fn preserves_comment_indentation_without_shifting_stack() {
        let src = "\
fn f():
  # inside f
  if true:
    # inside if
    return 1
  return 2
";
        let expected = "\
fn f():
    # inside f
    if true:
        # inside if
        return 1
    return 2
";
        assert_eq!(format_source(src), expected);
    }

    #[test]
    fn preserves_multiline_string_contents_verbatim() {
        let src = "\
fn msg() -> Text:
  return \"line1   
    a,b -> c # not a comment // still text

  end\"   
";
        let expected = "\
fn msg() -> Text:
    return \"line1   
    a,b -> c # not a comment // still text

  end\"
";
        let got = format_source(src);
        assert_eq!(got, expected);
        assert_eq!(format_source(&got), expected);
    }

    #[test]
    fn preserves_crlf_inside_multiline_strings() {
        let src = "var s = \"line1\r\n\r\nline2\"\r\nvar x = pair(1,2)\r\n";
        let expected = "var s = \"line1\r\n\r\nline2\"\nvar x = pair(1, 2)\n";
        let got = format_source(src);
        assert_eq!(got, expected);
        assert_eq!(format_source(&got), expected);
    }

    #[test]
    fn preserves_trailing_blank_lines_in_unterminated_string() {
        let src = "var s = \"abc\n\n";
        assert_eq!(format_source(src), src);

        let src_ws = "var s = \"abc\n\n  ";
        assert_eq!(format_source(src_ws), src_ws);
    }

    #[test]
    fn formats_code_after_multiline_string_closes_mid_line() {
        let src = "var s = \"a\nb\",c=1   \n";
        let expected = "var s = \"a\nb\", c=1\n";
        assert_eq!(format_source(src), expected);
    }

    #[test]
    fn handles_trailing_backslash_inside_multiline_string() {
        let src = "var s = \"line1\\\nline2\"\nvar x = pair(1,2)\n";
        let expected = "var s = \"line1\\\nline2\"\nvar x = pair(1, 2)\n";
        assert_eq!(format_source(src), expected);
    }

    #[test]
    fn handles_nested_quotes_and_braces_in_interpolation() {
        let src = "var s = \"val={ \"a,b}\" }\" + pair(1,2)\nvar t = \"ok={pair(1,2)}\"\n";
        let expected = "var s = \"val={ \"a,b}\" }\" + pair(1, 2)\nvar t = \"ok={pair(1, 2)}\"\n";
        let got = format_source(src);
        assert_eq!(got, expected);
        assert_eq!(format_source(&got), expected);
    }

    #[test]
    fn handles_recursive_nested_interpolation_strings() {
        let src = "var s = \"a {\"{\"x,y\"}\"} b\" + pair(1,2)\n";
        let expected = "var s = \"a {\"{\"x,y\"}\"} b\" + pair(1, 2)\n";
        let got = format_source(src);
        assert_eq!(got, expected);
        assert_eq!(format_source(&got), expected);
    }

    #[test]
    fn handles_tab_stops_and_invalid_dedent_without_rescoping() {
        let tab_src = "fn f():\n  \treturn 1\n";
        assert_eq!(format_source(tab_src), "fn f():\n    return 1\n");

        let bad_indent = "fn f():\n    x = 1\n  y = 2\n    z = 3\n";
        assert_eq!(format_source(bad_indent), bad_indent);
    }

    #[test]
    fn continuation_lines_do_not_distort_indent_stack() {
        let src = "\
fn f():
  x = [
    1,
    2,
  ]
  return x
";
        let expected = "\
fn f():
    x = [
      1,
      2,
    ]
    return x
";
        let got = format_source(src);
        assert_eq!(got, expected);
        assert_eq!(format_source(&got), expected);
    }

    #[test]
    fn handles_blank_lines_and_trailing_whitespace() {
        let src = "\n\nfn a():\n\tvar x=1   \n\n\n\n\treturn x\n\n";
        let expected = "fn a():\n    var x=1\n\n    return x\n";
        assert_eq!(format_source(src), expected);
        assert_eq!(format_source("   \n\t\n"), "");
    }
}
