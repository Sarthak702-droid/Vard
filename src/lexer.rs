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
        paren_depth: 0,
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
    paren_depth: usize,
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

    fn run(&mut self) {
        while self.pos < self.bytes.len() {
            if self.at_line_start && self.paren_depth == 0 {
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
                    if self.paren_depth == 0 {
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
                    self.paren_depth += 1;
                    self.push(TokenKind::LParen, self.pos, self.pos + 1);
                    self.pos += 1;
                }
                b')' => {
                    self.paren_depth = self.paren_depth.saturating_sub(1);
                    self.push(TokenKind::RParen, self.pos, self.pos + 1);
                    self.pos += 1;
                }
                b'[' => {
                    self.paren_depth += 1;
                    self.push(TokenKind::LBracket, self.pos, self.pos + 1);
                    self.pos += 1;
                }
                b']' => {
                    self.paren_depth = self.paren_depth.saturating_sub(1);
                    self.push(TokenKind::RBracket, self.pos, self.pos + 1);
                    self.pos += 1;
                }
                b'{' => {
                    self.paren_depth += 1;
                    self.push(TokenKind::LBrace, self.pos, self.pos + 1);
                    self.pos += 1;
                }
                b'}' => {
                    self.paren_depth = self.paren_depth.saturating_sub(1);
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
                    spaces += 4;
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
                    let expr_start = self.pos;
                    let mut depth = 1usize;
                    while self.pos < self.bytes.len() && depth > 0 {
                        let c = self.advance_char().unwrap();
                        if c == '{' {
                            depth += 1;
                        } else if c == '}' {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        } else if c == '"' {
                            // skip nested string inside interpolation
                            while self.pos < self.bytes.len() {
                                let sc = self.advance_char().unwrap();
                                if sc == '\\' {
                                    let _ = self.advance_char();
                                } else if sc == '"' {
                                    break;
                                }
                            }
                        }
                    }
                    if depth != 0 {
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
            if let Some(next) = self.peek_at(1) {
                if next.is_ascii_digit() {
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
        }

        let raw = &self.src[start..self.pos];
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
                match clean.parse::<u64>() {
                    Ok(v) => {
                        self.push(TokenKind::Duration(v.saturating_mul(mul)), start, self.pos);
                    }
                    Err(_) => {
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
