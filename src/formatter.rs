/// Opinionated Vard code formatter (`vard fmt`).
/// Normalizes tabs and indentation levels to 4 spaces (preserving nesting
/// hierarchy with a lexer-compatible indent stack), trims trailing whitespace
/// outside multiline strings, preserves comments, multiline string contents,
/// and blank lines (collapsing runs of >1 blank line outside strings), and
/// ensures a single trailing newline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FmtState {
    String,
    Interp { brace_depth: usize },
    NestedString,
}

pub fn format_source(source: &str) -> String {
    let mut out_lines: Vec<String> = Vec::new();
    let mut blank_run = 0usize;
    let mut indent_stack: Vec<usize> = vec![0];
    let mut states: Vec<FmtState> = Vec::new();

    for raw in source.lines() {
        let started_in_code = states.is_empty();

        if !started_in_code {
            blank_run = 0;
            let formatted = normalize_line(raw, &mut states);
            let final_line = if states.is_empty() {
                formatted.trim_end().to_string()
            } else {
                formatted
            };
            out_lines.push(final_line);
            continue;
        }

        let trimmed_end = raw.trim_end();
        if trimmed_end.is_empty() {
            blank_run += 1;
            if blank_run <= 1 && !out_lines.is_empty() {
                out_lines.push(String::new());
            }
            continue;
        }
        blank_run = 0;

        // Convert leading tabs/spaces into column width matching lexer rules.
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

        let level = if content.starts_with('#') {
            comment_indent_level(&indent_stack, indent_cols)
        } else {
            update_indent_stack(&mut indent_stack, indent_cols)
        };
        let normalized_indent = " ".repeat(level * 4);

        // Preserve trailing whitespace if a multiline string remains open at EOL.
        let raw_content = &raw[byte_idx..];
        let formatted_content = normalize_line(raw_content, &mut states);
        let final_content = if states.is_empty() {
            formatted_content.trim_end().to_string()
        } else {
            formatted_content
        };
        out_lines.push(format!("{normalized_indent}{final_content}"));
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

fn update_indent_stack(indent_stack: &mut Vec<usize>, indent_cols: usize) -> usize {
    let current = *indent_stack.last().unwrap_or(&0);
    if indent_cols > current {
        indent_stack.push(indent_cols);
    } else if indent_cols < current {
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
    indent_stack.len().saturating_sub(1)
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

fn normalize_line(line: &str, states: &mut Vec<FmtState>) -> String {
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
            Some(FmtState::NestedString) => {
                out.push(ch);
                if ch == '\\' {
                    if i + 1 < chars.len() {
                        i += 1;
                        out.push(chars[i]);
                    }
                } else if ch == '"' {
                    states.pop();
                }
                i += 1;
            }
            Some(FmtState::Interp { brace_depth }) => {
                if ch == '#' {
                    for &c in &chars[i..] {
                        out.push(c);
                    }
                    break;
                }
                if ch == '"' {
                    states.push(FmtState::NestedString);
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
    fn handles_blank_lines_and_trailing_whitespace() {
        let src = "\n\nfn a():\n\tvar x=1   \n\n\n\n\treturn x\n\n";
        let expected = "fn a():\n    var x=1\n\n    return x\n";
        assert_eq!(format_source(src), expected);
        assert_eq!(format_source("   \n\t\n"), "");
    }
}
