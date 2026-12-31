use crate::diagnostics::{Diagnostic, Span};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum StrPart {
    Literal(String),
    Expr(String, usize), // (raw expression text, byte offset in source)
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum TokenKind {
    // Indentation & layout
    Indent,
    Dedent,
    Newline,
    Eof,

    // Literals
    Int(i64),
    Float(f64),
    Duration(u64), // milliseconds
    Str(String),
    FStr(Vec<StrPart>),
    Bool(bool),
    None,

    // Identifiers
    Ident(String),

    // Keywords
    Fn,
    Var,
    Record,
    Choice,
    If,
    Elif,
    Else,
    For,
    While,
    In,
    Is,
    And,
    Or,
    Not,
    When,
    Needs,
    Import,
    Allow,
    Cell,
    Timeout,
    Retry,
    Fuel,
    Return,
    Break,
    Continue,

    // Delimiters
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Colon,
    Comma,
    Dot,
    Arrow,
    Question,

    // Operators
    Assign,
    PlusAssign,
    MinusAssign,
    StarAssign,
    SlashAssign,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

pub fn tokenize(source: &str, file: &str) -> (Vec<Token>, Vec<Diagnostic>) {
    tokenize_with_offset(source, file, 0)
}

pub fn tokenize_with_offset(source: &str, file: &str, base_offset: usize) -> (Vec<Token>, Vec<Diagnostic>) {
    let mut lexer = Lexer {
        src: source,
        bytes: source.as_bytes(),
        file: file.to_string(),
        pos: 0,
        base_offset,
        indent_stack: vec![0],
        at_line_start: true,
        delim_stack: Vec::new(),
        tokens: Vec::new(),
        diagnostics: Vec::new(),
    };
    lexer.run();
    (lexer.tokens, lexer.diagnostics)
}

struct Lexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    file: String,
    pos: usize,
    base_offset: usize,
    indent_stack: Vec<usize>,
    at_line_start: bool,
    delim_stack: Vec<u8>,
    tokens: Vec<Token>,
    diagnostics: Vec<Diagnostic>,
}

impl<'a> Lexer<'a> {
    fn abs(&self, pos: usize) -> usize {
        self.base_offset + pos
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_at(&self, delta: usize) -> Option<u8> {
        self.bytes.get(self.pos + delta).copied()
    }

    fn advance_char(&mut self) -> Option<char> {
        let rest = &self.src[self.pos..];
        let ch = rest.chars().next()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }

    fn push(&mut self, kind: TokenKind, start: usize, end: usize) {
        self.tokens.push(Token {
            kind,
            span: Span::new(self.abs(start), self.abs(end)),
        });
    }

    fn close_delim(&mut self, closing: u8) {
        if let Some(idx) = self.delim_stack.iter().rposition(|&c| c == closing) {
            self.delim_stack.truncate(idx);
        }
    }

    fn run(&mut self) {
        while self.pos < self.bytes.len() {
            if self.at_line_start && self.delim_stack.is_empty() {
                if !self.handle_indentation() {
                    continue;
                }
                if self.pos >= self.bytes.len() {
                    break;
                }
            }

            let Some(b) = self.peek() else { break };

            match b {
                b' ' | b'\t' | b'\r' => {
                    self.pos += 1;
                }
                b'\n' => {
                    let start = self.pos;
                    self.pos += 1;
                    if self.delim_stack.is_empty() {
                        // Avoid emitting duplicate newlines
                        if let Some(last) = self.tokens.last() {
                            if !matches!(
                                last.kind,
                                TokenKind::Newline | TokenKind::Indent | TokenKind::Dedent
                            ) {
                                self.push(TokenKind::Newline, start, self.pos);
                            }
                        }
                        self.at_line_start = true;
                    }
                }
                b'#' => {
                    while let Some(c) = self.peek() {
                        if c == b'\n' {
                            break;
                        }
                        self.pos += 1;
                    }
                }
                b'"' => {
                    self.lex_string();
                }
                b'0'..=b'9' => {
                    self.lex_number();
                }
                b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                    self.lex_ident_or_keyword();
                }
                b'(' => {
                    self.delim_stack.push(b')');
                    self.push(TokenKind::LParen, self.pos, self.pos + 1);
                    self.pos += 1;
                }
                b')' => {
                    self.close_delim(b')');
                    self.push(TokenKind::RParen, self.pos, self.pos + 1);
                    self.pos += 1;
                }
                b'[' => {
                    self.delim_stack.push(b']');
                    self.push(TokenKind::LBracket, self.pos, self.pos + 1);
                    self.pos += 1;
                }
                b']' => {
                    self.close_delim(b']');
                    self.push(TokenKind::RBracket, self.pos, self.pos + 1);
                    self.pos += 1;
                }
                b'{' => {
                    self.delim_stack.push(b'}');
                    self.push(TokenKind::LBrace, self.pos, self.pos + 1);
                    self.pos += 1;
                }
                b'}' => {
                    self.close_delim(b'}');
                    self.push(TokenKind::RBrace, self.pos, self.pos + 1);
                    self.pos += 1;
                }
                b':' => {
                    self.push(TokenKind::Colon, self.pos, self.pos + 1);
                    self.pos += 1;
                }
                b',' => {
                    self.push(TokenKind::Comma, self.pos, self.pos + 1);
                    self.pos += 1;
                }
                b'.' => {
                    self.push(TokenKind::Dot, self.pos, self.pos + 1);
                    self.pos += 1;
                }
                b'?' => {
                    self.push(TokenKind::Question, self.pos, self.pos + 1);
                    self.pos += 1;
                }
                b'%' => {
                    self.push(TokenKind::Percent, self.pos, self.pos + 1);
                    self.pos += 1;
                }
                b'-' => {
                    let start = self.pos;
                    if self.peek_at(1) == Some(b'>') {
                        self.pos += 2;
                        self.push(TokenKind::Arrow, start, self.pos);
                    } else if self.peek_at(1) == Some(b'=') {
                        self.pos += 2;
                        self.push(TokenKind::MinusAssign, start, self.pos);
                    } else {
                        self.pos += 1;
                        self.push(TokenKind::Minus, start, self.pos);
                    }
                }
                b'+' => {
                    let start = self.pos;
                    if self.peek_at(1) == Some(b'=') {
                        self.pos += 2;
                        self.push(TokenKind::PlusAssign, start, self.pos);
                    } else {
                        self.pos += 1;
                        self.push(TokenKind::Plus, start, self.pos);
                    }
                }
                b'*' => {
                    let start = self.pos;
                    if self.peek_at(1) == Some(b'=') {
                        self.pos += 2;
                        self.push(TokenKind::StarAssign, start, self.pos);
                    } else {
                        self.pos += 1;
                        self.push(TokenKind::Star, start, self.pos);
                    }
                }
                b'/' => {
                    let start = self.pos;
                    if self.peek_at(1) == Some(b'=') {
                        self.pos += 2;
                        self.push(TokenKind::SlashAssign, start, self.pos);
                    } else {
                        self.pos += 1;
                        self.push(TokenKind::Slash, start, self.pos);
                    }
                }
                b'=' => {
                    let start = self.pos;
                    if self.peek_at(1) == Some(b'=') {
                        self.pos += 2;
                        self.push(TokenKind::Eq, start, self.pos);
                    } else {
                        self.pos += 1;
                        self.push(TokenKind::Assign, start, self.pos);
                    }
                }
                b'!' => {
                    let start = self.pos;
                    if self.peek_at(1) == Some(b'=') {
                        self.pos += 2;
                        self.push(TokenKind::Neq, start, self.pos);
                    } else {
                        self.pos += 1;
                        self.diagnostics.push(Diagnostic::error(
                            "E0103",
                            "Unexpected character '!'",
                            &self.file,
                            Span::new(self.abs(start), self.abs(self.pos)),
                            "Use the plain-English keyword 'not' instead of '!'.",
                            "Replace '!' with 'not' (or use '!=' for inequality).",
                        ));
                    }
                }
                b'<' => {
                    let start = self.pos;
                    if self.peek_at(1) == Some(b'=') {
                        self.pos += 2;
                        self.push(TokenKind::Le, start, self.pos);
                    } else {
                        self.pos += 1;
                        self.push(TokenKind::Lt, start, self.pos);
                    }
                }
                b'>' => {
                    let start = self.pos;
                    if self.peek_at(1) == Some(b'=') {
                        self.pos += 2;
                        self.push(TokenKind::Ge, start, self.pos);
                    } else {
                        self.pos += 1;
                        self.push(TokenKind::Gt, start, self.pos);
                    }
                }
                _ => {
                    let start = self.pos;
                    let ch = self.advance_char().unwrap_or('?');
                    self.diagnostics.push(Diagnostic::error(
                        "E0103",
                        format!("Unexpected character '{ch}'"),
                        &self.file,
                        Span::new(self.abs(start), self.abs(self.pos)),
                        format!("Character '{ch}' is not valid in Vard syntax."),
                        "Remove or replace the invalid character.",
                    ));
                }
            }
        }

        // Trailing newline before unwinding dedents
        if let Some(last) = self.tokens.last() {
            if !matches!(
                last.kind,
                TokenKind::Newline | TokenKind::Indent | TokenKind::Dedent
            ) {
                self.push(TokenKind::Newline, self.pos, self.pos);
            }
        }

        while self.indent_stack.len() > 1 {
            self.indent_stack.pop();
            self.push(TokenKind::Dedent, self.pos, self.pos);
        }

        self.push(TokenKind::Eof, self.pos, self.pos);
    }

    /// Returns true if a non-blank, non-comment line begins at `self.pos`.
    fn handle_indentation(&mut self) -> bool {
        let line_start = self.pos;
        let mut spaces = 0usize;
        let mut saw_tab = false;

        while let Some(b) = self.peek() {
            match b {
                b' ' => {
                    spaces += 1;
                    self.pos += 1;
                }
                b'\t' => {
                    saw_tab = true;
                    spaces += 4 - (spaces % 4);
                    self.pos += 1;
                }
                b'\r' => {
                    self.pos += 1;
                }
                _ => break,
            }
        }

        // Blank line or comment-only line: ignore indentation changes
        match self.peek() {
            None => {
                self.at_line_start = false;
                return false;
            }
            Some(b'\n') => {
                self.pos += 1;
                self.at_line_start = true;
                return false;
            }
            Some(b'#') => {
                while let Some(c) = self.peek() {
                    if c == b'\n' {
                        self.pos += 1;
                        break;
                    }
                    self.pos += 1;
                }
                self.at_line_start = true;
                return false;
            }
            _ => {}
        }

        if saw_tab {
            self.diagnostics.push(Diagnostic::warning(
                "W0101",
                "Tab character used for indentation",
                &self.file,
                Span::new(self.abs(line_start), self.abs(self.pos)),
                "Vard uses standard 4-space indentation.",
                "Run `vard fmt` to normalize indentation to 4 spaces.",
            ));
        }

        self.at_line_start = false;
        let current = *self.indent_stack.last().unwrap_or(&0);

        if spaces > current {
            self.indent_stack.push(spaces);
            self.push(TokenKind::Indent, line_start, self.pos);
        } else if spaces < current {
            while let Some(&top) = self.indent_stack.last() {
                if top > spaces {
                    self.indent_stack.pop();
                    self.push(TokenKind::Dedent, line_start, self.pos);
                } else {
                    break;
                }
            }
            if *self.indent_stack.last().unwrap_or(&0) != spaces {
                self.diagnostics.push(Diagnostic::error(
                    "E0101",
                    "Inconsistent indentation",
                    &self.file,
                    Span::new(self.abs(line_start), self.abs(self.pos)),
                    format!(
                        "Column {spaces} does not match any outer indentation level."
                    ),
                    "Align this line with an outer block (Vard uses 4-space indentation).",
                ));
            }
        }
        true
    }

    fn lex_string(&mut self) {
        let start = self.pos;
        self.pos += 1; // skip opening "

        let mut parts: Vec<StrPart> = Vec::new();
        let mut current = String::new();
        let mut has_interp = false;
        let mut closed = false;

        while self.pos < self.bytes.len() {
            let ch = self.advance_char().unwrap();
            match ch {
                '"' => {
                    closed = true;
                    break;
                }
                '\\' => {
                    if let Some(esc) = self.advance_char() {
                        match esc {
                            'n' => current.push('\n'),
                            'r' => current.push('\r'),
                            't' => current.push('\t'),
                            '"' => current.push('"'),
                            '\\' => current.push('\\'),
                            '{' => current.push('{'),
                            '}' => current.push('}'),
                            other => {
                                current.push('\\');
                                current.push(other);
                            }
                        }
                    } else {
                        break;
                    }
                }
                '{' => {
                    has_interp = true;
                    if !current.is_empty() {
                        parts.push(StrPart::Literal(std::mem::take(&mut current)));
                    }
                    enum InterpScan {
                        Interp { brace_depth: usize },
                        Str,
                    }
                    let expr_start = self.pos;
                    let mut stack = vec![InterpScan::Interp { brace_depth: 1 }];
                    while self.pos < self.bytes.len() && !stack.is_empty() {
                        let c = self.advance_char().unwrap();
                        match stack.last_mut() {
                            Some(InterpScan::Interp { brace_depth }) => match c {
                                '#' => {
                                    while let Some(b) = self.peek() {
                                        if b == b'\n' {
                                            break;
                                        }
                                        self.pos += 1;
                                    }
                                }
                                '"' => {
                                    stack.push(InterpScan::Str);
                                }
                                '{' => {
                                    *brace_depth += 1;
                                }
                                '}' => {
                                    if *brace_depth <= 1 {
                                        stack.pop();
                                    } else {
                                        *brace_depth -= 1;
                                    }
                                }
                                _ => {}
                            },
                            Some(InterpScan::Str) => match c {
                                '\\' => {
                                    let _ = self.advance_char();
                                }
                                '"' => {
                                    stack.pop();
                                }
                                '{' => {
                                    stack.push(InterpScan::Interp { brace_depth: 1 });
                                }
                                _ => {}
                            },
                            None => break,
                        }
                    }
                    if !stack.is_empty() {
                        self.diagnostics.push(Diagnostic::error(
                            "E0104",
                            "Unterminated string interpolation",
                            &self.file,
                            Span::new(self.abs(expr_start), self.abs(self.pos)),
                            "Expected closing '}' for string interpolation.",
                            "Close the interpolation expression with '}'.",
                        ));
                        break;
                    }
                    let expr_end = self.pos - 1;
                    let expr_src = self.src[expr_start..expr_end].to_string();
                    if expr_src.trim().is_empty() {
                        self.diagnostics.push(Diagnostic::error(
                            "E0104",
                            "Empty string interpolation",
                            &self.file,
                            Span::new(self.abs(expr_start - 1), self.abs(self.pos)),
                            "String interpolation '{}' must contain an expression.",
                            "Provide a variable or expression inside '{...}', or escape as '\\{\\}'.",
                        ));
                    } else {
                        parts.push(StrPart::Expr(expr_src, self.abs(expr_start)));
                    }
                }
                '\n' => {
                    current.push('\n');
                }
                other => {
                    current.push(other);
                }
            }
        }

        if !closed {
            self.diagnostics.push(Diagnostic::error(
                "E0102",
                "Unterminated string literal",
                &self.file,
                Span::new(self.abs(start), self.abs(self.pos)),
                "String literal started here was never closed.",
                "Add a closing '\"' quote.",
            ));
        }

        if has_interp {
            if !current.is_empty() {
                parts.push(StrPart::Literal(current));
            }
            self.push(TokenKind::FStr(parts), start, self.pos);
        } else {
            self.push(TokenKind::Str(current), start, self.pos);
        }
    }

    fn lex_number(&mut self) {
        let start = self.pos;
        let mut is_float = false;

        while let Some(b) = self.peek() {
            if b.is_ascii_digit() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }

        if self.peek() == Some(b'.') {
            let is_float_start = match self.peek_at(1) {
                Some(next) if next.is_ascii_digit() => true,
                Some(b'_') => self.peek_at(2).map(|b| b.is_ascii_digit()).unwrap_or(false),
                _ => false,
            };
            if is_float_start {
                is_float = true;
                self.pos += 1;
                while let Some(b) = self.peek() {
                    if b.is_ascii_digit() || b == b'_' {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
            }
        }

        let raw = &self.src[start..self.pos];
        let bad_underscores = has_invalid_underscores(raw);
        let clean = raw.replace('_', "");

        // Check for duration suffix on integer literals: ms, s, m
        if !is_float {
            let rem = &self.src[self.pos..];
            let suffix = if rem.starts_with("ms")
                && !rem
                    .as_bytes()
                    .get(2)
                    .map(|b| b.is_ascii_alphanumeric() || *b == b'_')
                    .unwrap_or(false)
            {
                Some(("ms", 1u64))
            } else if rem.starts_with('s')
                && !rem
                    .as_bytes()
                    .get(1)
                    .map(|b| b.is_ascii_alphanumeric() || *b == b'_')
                    .unwrap_or(false)
            {
                Some(("s", 1000u64))
            } else if rem.starts_with('m')
                && !rem
                    .as_bytes()
                    .get(1)
                    .map(|b| b.is_ascii_alphanumeric() || *b == b'_')
                    .unwrap_or(false)
            {
                Some(("m", 60_000u64))
            } else {
                None
            };

            if let Some((suf, mul)) = suffix {
                self.pos += suf.len();
                if bad_underscores {
                    self.diagnostics.push(Diagnostic::error(
                        "E0105",
                        format!("Invalid duration literal '{raw}{suf}'"),
                        &self.file,
                        Span::new(self.abs(start), self.abs(self.pos)),
                        "Underscores may only appear between digits.",
                        "Remove leading, trailing, or consecutive '_' separators.",
                    ));
                    return;
                }
                match clean.parse::<u64>().ok().and_then(|v| v.checked_mul(mul)) {
                    Some(ms) => {
                        self.push(TokenKind::Duration(ms), start, self.pos);
                    }
                    None => {
                        self.diagnostics.push(Diagnostic::error(
                            "E0105",
                            format!("Invalid duration literal '{raw}{suf}'"),
                            &self.file,
                            Span::new(self.abs(start), self.abs(self.pos)),
                            "Duration exceeds supported integer range.",
                            "Use a smaller duration value such as '2s' or '500ms'.",
                        ));
                    }
                }
                return;
            }
        }

        if bad_underscores {
            let kind_name = if is_float { "float" } else { "integer" };
            self.diagnostics.push(Diagnostic::error(
                "E0105",
                format!("Invalid {kind_name} literal '{raw}'"),
                &self.file,
                Span::new(self.abs(start), self.abs(self.pos)),
                "Underscores may only appear between digits.",
                "Remove leading, trailing, or consecutive '_' separators.",
            ));
            return;
        }

        if is_float {
            match clean.parse::<f64>() {
                Ok(v) => self.push(TokenKind::Float(v), start, self.pos),
                Err(_) => {
                    self.diagnostics.push(Diagnostic::error(
                        "E0105",
                        format!("Invalid float literal '{raw}'"),
                        &self.file,
                        Span::new(self.abs(start), self.abs(self.pos)),
                        "Could not parse floating-point number.",
                        "Verify the numeric literal format.",
                    ));
                }
            }
        } else {
            match clean.parse::<i64>() {
                Ok(v) => self.push(TokenKind::Int(v), start, self.pos),
                Err(_) => {
                    self.diagnostics.push(Diagnostic::error(
                        "E0105",
                        format!("Invalid integer literal '{raw}'"),
                        &self.file,
                        Span::new(self.abs(start), self.abs(self.pos)),
                        "Integer literal overflows signed 64-bit range.",
                        "Use a smaller integer or a Float literal.",
                    ));
                }
            }
        }
    }

    fn lex_ident_or_keyword(&mut self) {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let text = &self.src[start..self.pos];
        let kind = match text {
            "fn" => TokenKind::Fn,
            "var" => TokenKind::Var,
            "record" => TokenKind::Record,
            "choice" => TokenKind::Choice,
            "if" => TokenKind::If,
            "elif" => TokenKind::Elif,
            "else" => TokenKind::Else,
            "for" => TokenKind::For,
            "while" => TokenKind::While,
            "in" => TokenKind::In,
            "is" => TokenKind::Is,
            "and" => TokenKind::And,
            "or" => TokenKind::Or,
            "not" => TokenKind::Not,
            "when" => TokenKind::When,
            "needs" => TokenKind::Needs,
            "import" => TokenKind::Import,
            "allow" => TokenKind::Allow,
            "cell" => TokenKind::Cell,
            "timeout" => TokenKind::Timeout,
            "retry" => TokenKind::Retry,
            "fuel" => TokenKind::Fuel,
            "return" => TokenKind::Return,
            "break" => TokenKind::Break,
            "continue" => TokenKind::Continue,
            "true" => TokenKind::Bool(true),
            "false" => TokenKind::Bool(false),
            "none" => TokenKind::None,
            other => TokenKind::Ident(other.to_string()),
        };
        self.push(kind, start, self.pos);
    }
}

fn has_invalid_underscores(raw: &str) -> bool {
    raw.split('.').any(|part| {
        part.starts_with('_') || part.ends_with('_') || part.contains("__")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duration_overflow() {
        let (_, diags) = tokenize("x = 18446744073709551615s", "t.vd");
        assert!(diags.iter().any(|d| d.code == "E0105"), "got {diags:?}");

        let (_, diags2) = tokenize("x = 999999999999999999m", "t.vd");
        assert!(diags2.iter().any(|d| d.code == "E0105"), "got {diags2:?}");

        let (toks, ok_diags) = tokenize("x = 2s", "t.vd");
        assert!(ok_diags.is_empty(), "got {ok_diags:?}");
        assert!(toks.iter().any(|t| t.kind == TokenKind::Duration(2000)));
    }

    #[test]
    fn rejects_invalid_numeric_underscores() {
        for bad in ["1_", "1__2", "1._5", "1_.5", "1.5_", "1.5__0", "1_s"] {
            let (_, diags) = tokenize(bad, "t.vd");
            assert!(
                diags.iter().any(|d| d.code == "E0105"),
                "expected E0105 for '{bad}', got {diags:?}"
            );
        }
        let (toks, diags) = tokenize("1_000 + 2_0.5_0", "t.vd");
        assert!(diags.is_empty(), "got {diags:?}");
        assert!(toks.iter().any(|t| t.kind == TokenKind::Int(1000)));
        assert!(toks.iter().any(|t| t.kind == TokenKind::Float(20.5)));
    }

    #[test]
    fn handles_nested_interpolations_and_comments() {
        let src = r#"s = "{ "a { "b" }" }""#;
        let (toks, diags) = tokenize(src, "t.vd");
        assert!(diags.is_empty(), "got {diags:?}");
        assert!(toks.iter().any(|t| matches!(t.kind, TokenKind::FStr(_))));

        let comment_src = "s = \"{\n    1 # } ignored\n}\"";
        let (toks2, diags2) = tokenize(comment_src, "t.vd");
        assert!(diags2.is_empty(), "got {diags2:?}");
        assert!(toks2.iter().any(|t| matches!(t.kind, TokenKind::FStr(_))));
    }

    #[test]
    fn tab_stop_width_matches_4_columns() {
        let src = "fn f():\n  \tvar x = 1\n    return x\n";
        let (_, diags) = tokenize(src, "t.vd");
        assert!(!diags.iter().any(|d| d.code == "E0101"), "unexpected E0101: {diags:?}");
    }

    #[test]
    fn delim_stack_recovers_from_mismatched_closers() {
        let src = "x = (1 + [2\n)\ny = 3\n";
        let (toks, _) = tokenize(src, "t.vd");
        assert!(toks.iter().any(|t| t.kind == TokenKind::Newline));
    }
}
