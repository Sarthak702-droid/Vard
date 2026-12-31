use crate::ast::*;
use crate::diagnostics::{Diagnostic, Span};
use crate::lexer::{tokenize, tokenize_with_offset, StrPart, Token, TokenKind};

pub fn parse(source: &str, file: &str) -> (Program, Vec<Diagnostic>) {
    let (tokens, mut diagnostics) = tokenize(source, file);
    let mut parser = Parser {
        tokens,
        pos: 0,
        file: file.to_string(),
        diagnostics: Vec::new(),
        depth: 0,
    };
    let program = parser.parse_program();
    diagnostics.extend(parser.diagnostics);
    (program, diagnostics)
}

const MAX_PARSE_DEPTH: usize = 64;
const MAX_CELL_TIMEOUT_MS: u64 = 24 * 60 * 60 * 1000; // 24 hours
const MAX_CELL_RETRY: u32 = 100;

pub fn parse_tokens(mut tokens: Vec<Token>, file: &str) -> (Program, Vec<Diagnostic>) {
    if tokens.is_empty() {
        tokens.push(Token {
            kind: TokenKind::Eof,
            span: Span::empty(),
        });
    }
    let mut parser = Parser {
        tokens,
        pos: 0,
        file: file.to_string(),
        diagnostics: Vec::new(),
        depth: 0,
    };
    let program = parser.parse_program();
    (program, parser.diagnostics)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    file: String,
    diagnostics: Vec<Diagnostic>,
    depth: usize,
}

impl Parser {
    fn with_depth<T>(&mut self, f: impl FnOnce(&mut Self) -> Option<T>) -> Option<T> {
        if self.depth >= MAX_PARSE_DEPTH {
            let span = self.peek().span;
            self.diagnostics.push(Diagnostic::error(
                "E0201",
                "Maximum nesting depth exceeded",
                &self.file,
                span,
                format!("Expression or block nesting exceeded limit ({MAX_PARSE_DEPTH})."),
                "Flatten deeply nested expressions or blocks.",
            ));
            return None;
        }
        self.depth += 1;
        let out = f(self);
        self.depth -= 1;
        out
    }

    fn peek(&self) -> &Token {
        self.tokens
            .get(self.pos)
            .unwrap_or_else(|| self.tokens.last().expect("parser initialized with Eof token"))
    }

    fn peek_kind(&self) -> &TokenKind {
        &self.peek().kind
    }

    fn peek_at(&self, delta: usize) -> &TokenKind {
        self.tokens
            .get(self.pos + delta)
            .map(|t| &t.kind)
            .unwrap_or(&TokenKind::Eof)
    }

    fn advance(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.pos < self.tokens.len().saturating_sub(1) {
            self.pos += 1;
        }
        tok
    }

    fn prev_span(&self) -> Span {
        if self.pos > 0 {
            self.tokens[self.pos - 1].span
        } else {
            Span::empty()
        }
    }

    fn at_eof(&self) -> bool {
        matches!(self.peek_kind(), TokenKind::Eof)
    }

    fn skip_newlines(&mut self) {
        while matches!(self.peek_kind(), TokenKind::Newline) {
            self.advance();
        }
    }

    fn expect(&mut self, expected: &TokenKind, msg: &str) -> Option<Token> {
        if std::mem::discriminant(self.peek_kind()) == std::mem::discriminant(expected) {
            Some(self.advance())
        } else {
            let tok = self.peek().clone();
            self.diagnostics.push(Diagnostic::error(
                "E0201",
                format!("Expected {msg}"),
                &self.file,
                tok.span,
                format!("Found {} instead.", describe_token(&tok.kind)),
                format!("Insert {msg} here."),
            ));
            None
        }
    }

    fn expect_ident(&mut self, msg: &str) -> Option<(String, Span)> {
        match self.peek_kind().clone() {
            TokenKind::Ident(name) => {
                let tok = self.advance();
                Some((name, tok.span))
            }
            _ => {
                let tok = self.peek().clone();
                self.diagnostics.push(Diagnostic::error(
                    "E0201",
                    format!("Expected {msg}"),
                    &self.file,
                    tok.span,
                    format!("Found {} instead.", describe_token(&tok.kind)),
                    format!("Provide a valid identifier for {msg}."),
                ));
                None
            }
        }
    }

    fn synchronize_line(&mut self) {
        while !self.at_eof() {
            match self.peek_kind() {
                TokenKind::Newline => {
                    self.advance();
                    break;
                }
                TokenKind::Dedent => break,
                _ => {
                    self.advance();
                }
            }
        }
    }

    fn skip_to_matching_dedent(&mut self) {
        let mut depth = 1usize;
        while !self.at_eof() && depth > 0 {
            match self.peek_kind() {
                TokenKind::Indent => {
                    depth += 1;
                    self.advance();
                }
                TokenKind::Dedent => {
                    depth -= 1;
                    self.advance();
                }
                _ => {
                    self.advance();
                }
            }
        }
    }

    fn recover_in_block(&mut self) {
        self.synchronize_line();
        self.skip_newlines();
        if matches!(self.peek_kind(), TokenKind::Indent) {
            self.advance();
            self.skip_to_matching_dedent();
        }
    }

    fn ended_with_dedent(&self) -> bool {
        self.pos > 0 && matches!(self.tokens[self.pos - 1].kind, TokenKind::Dedent)
    }

    fn parse_program(&mut self) -> Program {
        let mut items = Vec::new();
        self.skip_newlines();
        while !self.at_eof() {
            let start_pos = self.pos;
            match self.peek_kind() {
                TokenKind::Fn => {
                    if let Some(decl) = self.parse_fn_decl() {
                        items.push(Item::FnDecl(decl));
                    } else if self.pos == start_pos || !self.ended_with_dedent() {
                        self.synchronize_line();
                    }
                }
                TokenKind::Record => {
                    if let Some(decl) = self.parse_record_decl() {
                        items.push(Item::RecordDecl(decl));
                    } else if self.pos == start_pos || !self.ended_with_dedent() {
                        self.synchronize_line();
                    }
                }
                TokenKind::Choice => {
                    if let Some(decl) = self.parse_choice_decl() {
                        items.push(Item::ChoiceDecl(decl));
                    } else if self.pos == start_pos || !self.ended_with_dedent() {
                        self.synchronize_line();
                    }
                }
                TokenKind::Import => {
                    let start = self.advance().span;
                    match self.peek_kind().clone() {
                        TokenKind::Ident(name) => {
                            let tok = self.advance();
                            items.push(Item::Import { module: name, span: start.join(tok.span) });
                        }
                        TokenKind::Str(path) => {
                            let tok = self.advance();
                            items.push(Item::Import { module: path, span: start.join(tok.span) });
                        }
                        _ => {
                            let tok = self.peek().clone();
                            self.diagnostics.push(Diagnostic::error(
                                "E0201",
                                "Expected module name or path after 'import'",
                                &self.file,
                                tok.span,
                                format!("Found {} instead.", describe_token(&tok.kind)),
                                "Write `import date_kit` or `import \"./helpers.vd\"`.",
                            ));
                            self.synchronize_line();
                        }
                    }
                }
                TokenKind::Dedent => {
                    self.advance();
                }
                _ => {
                    if let Some(stmt) = self.parse_stmt() {
                        items.push(Item::Stmt(stmt));
                    } else if self.pos == start_pos || !self.ended_with_dedent() {
                        self.synchronize_line();
                    }
                }
            }
            self.skip_newlines();
        }
        Program { items }
    }

    fn parse_fn_decl(&mut self) -> Option<FnDecl> {
        let start = self.advance().span; // fn
        let (name, name_span) = self.expect_ident("function name")?;
        self.expect(&TokenKind::LParen, "'('")?;

        let mut params = Vec::new();
        if !matches!(self.peek_kind(), TokenKind::RParen) {
            loop {
                let p_start = self.peek().span;
                let (pname, _) = self.expect_ident("parameter name")?;
                let type_ann = if matches!(self.peek_kind(), TokenKind::Colon) {
                    self.advance();
                    Some(self.parse_type_expr()?)
                } else {
                    None
                };
                let default = if matches!(self.peek_kind(), TokenKind::Assign) {
                    self.advance();
                    Some(self.parse_expr(0)?)
                } else {
                    None
                };
                let p_end = self.prev_span();
                params.push(Param {
                    name: pname,
                    type_ann,
                    default,
                    span: p_start.join(p_end),
                });
                if matches!(self.peek_kind(), TokenKind::Comma) {
                    self.advance();
                    if matches!(self.peek_kind(), TokenKind::RParen) {
                        break;
                    }
                } else {
                    break;
                }
            }
        }
        self.expect(&TokenKind::RParen, "')'")?;

        let return_type = if matches!(self.peek_kind(), TokenKind::Arrow) {
            self.advance();
            Some(self.parse_type_expr()?)
        } else {
            None
        };

        let mut needs = Vec::new();
        let mut needs_meta = None;
        if matches!(self.peek_kind(), TokenKind::Needs) {
            self.advance();
            let (parsed_needs, meta) = self.parse_cap_list_with_meta(false)?;
            needs = parsed_needs;
            needs_meta = Some(meta);
        }

        let colon = self.expect(&TokenKind::Colon, "':'")?;
        let header_colon_pos = colon.span.start;

        let body = self.parse_block()?;
        let end = body.last().map(|s| s.span).unwrap_or(colon.span);

        Some(FnDecl {
            name,
            params,
            return_type,
            needs,
            body,
            span: start.join(end),
            header_colon_pos,
            needs_meta,
            name_span,
        })
    }

    fn parse_cap_list(&mut self, require_brackets: bool) -> Option<Vec<SpannedCap>> {
        self.parse_cap_list_with_meta(require_brackets)
            .map(|(caps, _)| caps)
    }

    fn parse_cap_list_with_meta(
        &mut self,
        require_brackets: bool,
    ) -> Option<(Vec<SpannedCap>, NeedsClauseMeta)> {
        let mut caps = Vec::new();
        let mut trailing_comma = false;
        let insert_pos = if matches!(self.peek_kind(), TokenKind::LBracket) {
            self.advance();
            if !matches!(self.peek_kind(), TokenKind::RBracket) {
                loop {
                    caps.push(self.parse_single_cap()?);
                    if matches!(self.peek_kind(), TokenKind::Comma) {
                        self.advance();
                        if matches!(self.peek_kind(), TokenKind::RBracket) {
                            trailing_comma = true;
                            break;
                        }
                    } else {
                        break;
                    }
                }
            }
            let rbracket = self.expect(&TokenKind::RBracket, "']'")?;
            rbracket.span.start
        } else if require_brackets {
            let tok = self.peek().clone();
            self.diagnostics.push(Diagnostic::error(
                "E0205",
                "Expected '[' after 'allow'",
                &self.file,
                tok.span,
                "Capabilities in 'cell allow [...]' must be enclosed in square brackets.",
                "Write `cell allow [net]:` or `cell allow []:`.",
            ));
            return None;
        } else {
            loop {
                caps.push(self.parse_single_cap()?);
                if matches!(self.peek_kind(), TokenKind::Comma) {
                    let comma = self.advance().span;
                    if matches!(self.peek_kind(), TokenKind::Colon | TokenKind::Eof) {
                        trailing_comma = true;
                        return Some((
                            caps,
                            NeedsClauseMeta {
                                insert_pos: comma.end,
                                non_empty: true,
                                trailing_comma,
                            },
                        ));
                    }
                } else {
                    break;
                }
            }
            caps.last().map(|c| c.span.end).unwrap_or(self.peek().span.start)
        };
        let non_empty = !caps.is_empty();
        Some((
            caps,
            NeedsClauseMeta {
                insert_pos,
                non_empty,
                trailing_comma,
            },
        ))
    }

    fn parse_single_cap(&mut self) -> Option<SpannedCap> {
        let (first, first_span) = self.expect_ident("capability name")?;
        let (full, span) = if matches!(self.peek_kind(), TokenKind::Dot) {
            self.advance();
            let (second, second_span) = self.expect_ident("capability sub-scope")?;
            (format!("{first}.{second}"), first_span.join(second_span))
        } else {
            (first, first_span)
        };

        match Capability::from_dotted(&full) {
            Some(cap) => Some(SpannedCap { cap, span }),
            None => {
                self.diagnostics.push(Diagnostic::error(
                    "E0401",
                    format!("Unknown capability '{full}'"),
                    &self.file,
                    span,
                    format!("'{full}' is not a recognized Vard v0.1 capability."),
                    "Valid capabilities are: net, files.read, files.write, env.",
                ));
                None
            }
        }
    }

    fn parse_record_decl(&mut self) -> Option<RecordDecl> {
        let start = self.advance().span; // record
        let (name, _) = self.expect_ident("record name")?;
        self.expect(&TokenKind::Colon, "':'")?;
        self.skip_newlines();
        if !matches!(self.peek_kind(), TokenKind::Indent) {
            let tok = self.peek().clone();
            self.diagnostics.push(Diagnostic::error(
                "E0204",
                format!("Expected indented fields for record '{name}'"),
                &self.file,
                tok.span,
                "Record definitions require an indented block of `field: Type` declarations.",
                "Indent field declarations by 4 spaces.",
            ));
            return None;
        }
        self.advance(); // INDENT

        let mut fields = Vec::new();
        let mut had_error = false;
        self.skip_newlines();
        while !matches!(self.peek_kind(), TokenKind::Dedent | TokenKind::Eof) {
            let entry = (|| -> Option<FieldDecl> {
                let (fname, fspan) = self.expect_ident("field name")?;
                self.expect(&TokenKind::Colon, "':'")?;
                let ty = self.parse_type_expr()?;
                let end = self.prev_span();
                if !matches!(
                    self.peek_kind(),
                    TokenKind::Newline | TokenKind::Dedent | TokenKind::Eof
                ) {
                    let tok = self.peek().clone();
                    self.diagnostics.push(Diagnostic::error(
                        "E0204",
                        "Expected newline after record field",
                        &self.file,
                        tok.span,
                        format!(
                            "Found {} on the same line as a field declaration.",
                            describe_token(&tok.kind)
                        ),
                        "Place each record field on its own line.",
                    ));
                    return None;
                }
                Some(FieldDecl {
                    name: fname,
                    type_ann: ty,
                    span: fspan.join(end),
                })
            })();
            match entry {
                Some(field) => fields.push(field),
                None => {
                    had_error = true;
                    self.recover_in_block();
                }
            }
            self.skip_newlines();
        }
        let end = if matches!(self.peek_kind(), TokenKind::Dedent) {
            self.advance().span
        } else {
            self.prev_span()
        };

        if had_error {
            return None;
        }
        Some(RecordDecl {
            name,
            fields,
            span: start.join(end),
        })
    }

    fn parse_choice_decl(&mut self) -> Option<ChoiceDecl> {
        let start = self.advance().span; // choice
        let (name, _) = self.expect_ident("choice name")?;
        self.expect(&TokenKind::Colon, "':'")?;
        self.skip_newlines();
        if !matches!(self.peek_kind(), TokenKind::Indent) {
            let tok = self.peek().clone();
            self.diagnostics.push(Diagnostic::error(
                "E0204",
                format!("Expected indented variants for choice '{name}'"),
                &self.file,
                tok.span,
                "Choice definitions require at least one indented variant.",
                "Indent variant declarations by 4 spaces.",
            ));
            return None;
        }
        self.advance(); // INDENT

        let mut variants = Vec::new();
        let mut had_error = false;
        self.skip_newlines();
        while !matches!(self.peek_kind(), TokenKind::Dedent | TokenKind::Eof) {
            let entry = (|| -> Option<VariantDecl> {
                let (vname, vspan) = self.expect_ident("variant name")?;
                let mut fields = Vec::new();
                if matches!(self.peek_kind(), TokenKind::LParen) {
                    self.advance();
                    if !matches!(self.peek_kind(), TokenKind::RParen) {
                        loop {
                            let (fname, fspan) = self.expect_ident("variant field name")?;
                            self.expect(&TokenKind::Colon, "':'")?;
                            let ty = self.parse_type_expr()?;
                            let fend = self.prev_span();
                            fields.push(FieldDecl {
                                name: fname,
                                type_ann: ty,
                                span: fspan.join(fend),
                            });
                            if matches!(self.peek_kind(), TokenKind::Comma) {
                                self.advance();
                                if matches!(self.peek_kind(), TokenKind::RParen) {
                                    break;
                                }
                            } else {
                                break;
                            }
                        }
                    }
                    self.expect(&TokenKind::RParen, "')'")?;
                }
                let vend = self.prev_span();
                if !matches!(
                    self.peek_kind(),
                    TokenKind::Newline | TokenKind::Dedent | TokenKind::Eof
                ) {
                    let tok = self.peek().clone();
                    self.diagnostics.push(Diagnostic::error(
                        "E0204",
                        "Expected newline after choice variant",
                        &self.file,
                        tok.span,
                        format!(
                            "Found {} on the same line as a variant declaration.",
                            describe_token(&tok.kind)
                        ),
                        "Place each choice variant on its own line.",
                    ));
                    return None;
                }
                Some(VariantDecl {
                    name: vname,
                    fields,
                    span: vspan.join(vend),
                })
            })();
            match entry {
                Some(variant) => variants.push(variant),
                None => {
                    had_error = true;
                    self.recover_in_block();
                }
            }
            self.skip_newlines();
        }
        let end = if matches!(self.peek_kind(), TokenKind::Dedent) {
            self.advance().span
        } else {
            self.prev_span()
        };

        if had_error {
            return None;
        }
        Some(ChoiceDecl {
            name,
            variants,
            span: start.join(end),
        })
    }

    fn parse_type_expr(&mut self) -> Option<TypeExpr> {
        self.with_depth(|p| p.parse_type_expr_inner())
    }

    fn parse_type_expr_inner(&mut self) -> Option<TypeExpr> {
        let (name, _) = self.expect_ident("type name")?;
        let mut ty = if matches!(self.peek_kind(), TokenKind::LBracket) {
            let lbr = self.advance().span;
            let mut args = Vec::new();
            if !matches!(self.peek_kind(), TokenKind::RBracket) {
                loop {
                    args.push(self.parse_type_expr()?);
                    if matches!(self.peek_kind(), TokenKind::Comma) {
                        self.advance();
                    } else {
                        break;
                    }
                }
            }
            let rbr = self.expect(&TokenKind::RBracket, "']'")?;
            if args.is_empty() {
                self.diagnostics.push(Diagnostic::error(
                    "E0201",
                    format!("Type '{name}' requires at least one type argument"),
                    &self.file,
                    lbr.join(rbr.span),
                    "Empty generic argument list '[]' is not allowed.",
                    format!("Provide type arguments, e.g. '{name}[Text]'."),
                ));
                return None;
            }
            TypeExpr::Generic(name, args)
        } else {
            TypeExpr::Named(name)
        };

        if matches!(self.peek_kind(), TokenKind::Question) {
            self.advance();
            ty = TypeExpr::Optional(Box::new(ty));
        }

        Some(ty)
    }

    fn parse_block(&mut self) -> Option<Vec<Stmt>> {
        self.with_depth(|p| p.parse_block_inner())
    }

    fn parse_block_inner(&mut self) -> Option<Vec<Stmt>> {
        if matches!(self.peek_kind(), TokenKind::Newline) {
            self.skip_newlines();
            if !matches!(self.peek_kind(), TokenKind::Indent) {
                let tok = self.peek().clone();
                self.diagnostics.push(Diagnostic::error(
                    "E0202",
                    "Expected indented block",
                    &self.file,
                    tok.span,
                    "A colon ':' must be followed by an indented block.",
                    "Indent the block body by 4 spaces.",
                ));
                return None;
            }
            self.advance(); // INDENT
            let mut stmts = Vec::new();
            self.skip_newlines();
            while !matches!(self.peek_kind(), TokenKind::Dedent | TokenKind::Eof) {
                let start_pos = self.pos;
                if let Some(stmt) = self.parse_stmt() {
                    stmts.push(stmt);
                } else if self.pos == start_pos || !self.ended_with_dedent() {
                    self.synchronize_line();
                }
                self.skip_newlines();
            }
            if matches!(self.peek_kind(), TokenKind::Dedent) {
                self.advance();
            }
            Some(stmts)
        } else {
            // Single-line block body
            let stmt = self.parse_stmt()?;
            Some(vec![stmt])
        }
    }

    fn parse_stmt(&mut self) -> Option<Stmt> {
        let start = self.peek().span;
        match self.peek_kind() {
            TokenKind::Var => {
                self.advance();
                let (name, _) = self.expect_ident("variable name")?;
                let type_ann = if matches!(self.peek_kind(), TokenKind::Colon) {
                    self.advance();
                    Some(self.parse_type_expr()?)
                } else {
                    None
                };
                self.expect(&TokenKind::Assign, "'='")?;
                let value = self.parse_expr(0)?;
                let span = start.join(value.span);
                Some(Stmt {
                    kind: StmtKind::Let {
                        mutable: true,
                        name,
                        type_ann,
                        value,
                    },
                    span,
                })
            }
            TokenKind::Return => {
                self.advance();
                let value = if matches!(
                    self.peek_kind(),
                    TokenKind::Newline | TokenKind::Dedent | TokenKind::Eof
                ) {
                    None
                } else {
                    Some(self.parse_expr(0)?)
                };
                let end = value.as_ref().map(|e| e.span).unwrap_or(start);
                Some(Stmt {
                    kind: StmtKind::Return(value),
                    span: start.join(end),
                })
            }
            TokenKind::Break => {
                self.advance();
                Some(Stmt {
                    kind: StmtKind::Break,
                    span: start,
                })
            }
            TokenKind::Continue => {
                self.advance();
                Some(Stmt {
                    kind: StmtKind::Continue,
                    span: start,
                })
            }
            TokenKind::If => self.parse_if_stmt(),
            TokenKind::For => self.parse_for_stmt(),
            TokenKind::While => self.parse_while_stmt(),
            _ => {
                // Typed immutable binding: `name: Type = expr`
                if matches!(self.peek_kind(), TokenKind::Ident(_))
                    && matches!(self.peek_at(1), TokenKind::Colon)
                {
                    let (name, _) = self.expect_ident("variable name")?;
                    self.advance(); // :
                    let type_ann = Some(self.parse_type_expr()?);
                    self.expect(&TokenKind::Assign, "'='")?;
                    let value = self.parse_expr(0)?;
                    let span = start.join(value.span);
                    return Some(Stmt {
                        kind: StmtKind::Let {
                            mutable: false,
                            name,
                            type_ann,
                            value,
                        },
                        span,
                    });
                }

                let expr = self.parse_expr(0)?;
                let op = match self.peek_kind() {
                    TokenKind::Assign => Some(AssignOp::Assign),
                    TokenKind::PlusAssign => Some(AssignOp::AddAssign),
                    TokenKind::MinusAssign => Some(AssignOp::SubAssign),
                    TokenKind::StarAssign => Some(AssignOp::MulAssign),
                    TokenKind::SlashAssign => Some(AssignOp::DivAssign),
                    _ => None,
                };
                if let Some(op) = op {
                    self.advance();
                    let target = match expr.kind {
                        ExprKind::Ident(name) => AssignTarget::Var(name),
                        ExprKind::Index { object, index } => AssignTarget::Index {
                            object: *object,
                            index: *index,
                        },
                        ExprKind::Member { object, field } => AssignTarget::Member {
                            object: *object,
                            field,
                        },
                        _ => {
                            self.diagnostics.push(Diagnostic::error(
                                "E0201",
                                "Invalid assignment target",
                                &self.file,
                                expr.span,
                                "You can only assign to a variable, list/map index, or record field.",
                                "Assign to an identifier such as `x = ...`.",
                            ));
                            return None;
                        }
                    };
                    let value = self.parse_expr(0)?;
                    let span = start.join(value.span);
                    Some(Stmt {
                        kind: StmtKind::Assign { target, op, value },
                        span,
                    })
                } else {
                    let span = expr.span;
                    Some(Stmt {
                        kind: StmtKind::Expr(expr),
                        span,
                    })
                }
            }
        }
    }

    fn parse_if_stmt(&mut self) -> Option<Stmt> {
        let start = self.advance().span; // if
        let cond = self.parse_expr(0)?;
        self.expect(&TokenKind::Colon, "':'")?;
        let then_body = self.parse_block()?;

        let mut elifs = Vec::new();
        let mut else_body = None;

        self.skip_newlines();
        while matches!(self.peek_kind(), TokenKind::Elif) {
            self.advance();
            let e_cond = self.parse_expr(0)?;
            self.expect(&TokenKind::Colon, "':'")?;
            let e_body = self.parse_block()?;
            elifs.push((e_cond, e_body));
            self.skip_newlines();
        }
        if matches!(self.peek_kind(), TokenKind::Else) {
            self.advance();
            self.expect(&TokenKind::Colon, "':'")?;
            else_body = Some(self.parse_block()?);
        }

        let end = self.prev_span();
        Some(Stmt {
            kind: StmtKind::If {
                cond,
                then_body,
                elifs,
                else_body,
            },
            span: start.join(end),
        })
    }

    fn parse_for_stmt(&mut self) -> Option<Stmt> {
        let start = self.advance().span; // for
        let (var, _) = self.expect_ident("loop variable")?;
        self.expect(&TokenKind::In, "'in'")?;
        let iter = self.parse_expr(0)?;
        self.expect(&TokenKind::Colon, "':'")?;
        let body = self.parse_block()?;
        let end = body.last().map(|s| s.span).unwrap_or(self.prev_span());
        Some(Stmt {
            kind: StmtKind::For { var, iter, body },
            span: start.join(end),
        })
    }

    fn parse_while_stmt(&mut self) -> Option<Stmt> {
        let start = self.advance().span; // while
        let cond = self.parse_expr(0)?;
        self.expect(&TokenKind::Colon, "':'")?;
        let body = self.parse_block()?;
        let end = body.last().map(|s| s.span).unwrap_or(self.prev_span());
        Some(Stmt {
            kind: StmtKind::While { cond, body },
            span: start.join(end),
        })
    }

    fn parse_expr(&mut self, min_bp: u8) -> Option<Expr> {
        self.with_depth(|p| p.parse_expr_inner(min_bp))
    }

    fn parse_expr_inner(&mut self, min_bp: u8) -> Option<Expr> {
        let mut left = self.parse_prefix(min_bp)?;

        loop {
            // Postfix operators
            match self.peek_kind() {
                TokenKind::Dot => {
                    self.advance();
                    let (field, fspan) = self.expect_ident("field or method name")?;
                    let span = left.span.join(fspan);
                    left = Expr {
                        kind: ExprKind::Member {
                            object: Box::new(left),
                            field,
                        },
                        span,
                    };
                    continue;
                }
                TokenKind::LBracket => {
                    self.advance();
                    let index = self.parse_expr(0)?;
                    let r = self.expect(&TokenKind::RBracket, "']'")?;
                    let span = left.span.join(r.span);
                    left = Expr {
                        kind: ExprKind::Index {
                            object: Box::new(left),
                            index: Box::new(index),
                        },
                        span,
                    };
                    continue;
                }
                TokenKind::LParen => {
                    self.advance();
                    let mut args = Vec::new();
                    if !matches!(self.peek_kind(), TokenKind::RParen) {
                        loop {
                            let arg_start = self.peek().span;
                            let (name, value) = if matches!(self.peek_kind(), TokenKind::Ident(_))
                                && matches!(self.peek_at(1), TokenKind::Colon)
                            {
                                let (n, _) = self.expect_ident("argument name")?;
                                self.advance(); // :
                                let v = self.parse_expr(0)?;
                                (Some(n), v)
                            } else {
                                (None, self.parse_expr(0)?)
                            };
                            let arg_span = arg_start.join(value.span);
                            args.push(CallArg {
                                name,
                                value,
                                span: arg_span,
                            });
                            if matches!(self.peek_kind(), TokenKind::Comma) {
                                self.advance();
                                if matches!(self.peek_kind(), TokenKind::RParen) {
                                    break;
                                }
                            } else {
                                break;
                            }
                        }
                    }
                    let r = self.expect(&TokenKind::RParen, "')'")?;
                    let span = left.span.join(r.span);
                    left = Expr {
                        kind: ExprKind::Call {
                            callee: Box::new(left),
                            args,
                        },
                        span,
                    };
                    continue;
                }
                _ => {}
            }

            let Some((op, l_bp, r_bp)) = infix_binding_power(self.peek_kind()) else {
                break;
            };
            if l_bp < min_bp {
                break;
            }
            self.advance();
            let right = self.parse_expr(r_bp)?;
            let span = left.span.join(right.span);
            left = Expr {
                kind: ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span,
            };
        }

        Some(left)
    }

    fn parse_prefix(&mut self, min_bp: u8) -> Option<Expr> {
        self.parse_prefix_inner(min_bp)
    }

    fn parse_prefix_inner(&mut self, min_bp: u8) -> Option<Expr> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Int(v) => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::Int(v),
                    span: tok.span,
                })
            }
            TokenKind::Float(v) => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::Float(v),
                    span: tok.span,
                })
            }
            TokenKind::Duration(ms) => {
                self.advance();
                match i64::try_from(ms) {
                    Ok(v) => Some(Expr {
                        kind: ExprKind::Int(v),
                        span: tok.span,
                    }),
                    Err(_) => {
                        self.diagnostics.push(Diagnostic::error(
                            "E0201",
                            format!("Duration literal '{ms}ms' exceeds signed 64-bit integer range"),
                            &self.file,
                            tok.span,
                            "Duration expressions must fit in a signed 64-bit integer (Int).",
                            "Use a smaller duration literal.",
                        ));
                        None
                    }
                }
            }
            TokenKind::Bool(v) => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::Bool(v),
                    span: tok.span,
                })
            }
            TokenKind::None => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::None,
                    span: tok.span,
                })
            }
            TokenKind::Str(s) => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::Text(s),
                    span: tok.span,
                })
            }
            TokenKind::FStr(parts) => {
                self.advance();
                let mut interp = Vec::new();
                for part in parts {
                    match part {
                        StrPart::Literal(lit) => interp.push(InterpPart::Literal(lit)),
                        StrPart::Expr(src, offset) => {
                            let (sub_tokens, mut sub_diags) =
                                tokenize_with_offset(&src, &self.file, offset);
                            self.diagnostics.append(&mut sub_diags);
                            let mut sub_parser = Parser {
                                tokens: sub_tokens,
                                pos: 0,
                                file: self.file.clone(),
                                diagnostics: Vec::new(),
                                depth: self.depth,
                            };
                            if let Some(expr) = sub_parser.parse_expr(0) {
                                sub_parser.skip_newlines();
                                if !sub_parser.at_eof() {
                                    let extra = sub_parser.peek().clone();
                                    sub_parser.diagnostics.push(Diagnostic::error(
                                        "E0201",
                                        "Unexpected token in string interpolation",
                                        &self.file,
                                        extra.span,
                                        format!(
                                            "Found {} after interpolation expression.",
                                            describe_token(&extra.kind)
                                        ),
                                        "Each '{...}' interpolation must contain a single expression.",
                                    ));
                                }
                                interp.push(InterpPart::Expr(expr));
                            }
                            self.diagnostics.append(&mut sub_parser.diagnostics);
                        }
                    }
                }
                Some(Expr {
                    kind: ExprKind::Interpolated(interp),
                    span: tok.span,
                })
            }
            TokenKind::Ident(name) => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::Ident(name),
                    span: tok.span,
                })
            }
            TokenKind::Minus => {
                self.advance();
                let expr = self.parse_expr(13)?;
                let span = tok.span.join(expr.span);
                Some(Expr {
                    kind: ExprKind::Unary {
                        op: UnaryOp::Neg,
                        expr: Box::new(expr),
                    },
                    span,
                })
            }
            TokenKind::Not => {
                if min_bp > 5 {
                    self.diagnostics.push(Diagnostic::error(
                        "E0201",
                        "Unexpected 'not' in higher-precedence expression",
                        &self.file,
                        tok.span,
                        "'not' has lower precedence than unary '-' and comparison/arithmetic operators.",
                        "Wrap 'not ...' in parentheses, e.g. 'a == (not b)'.",
                    ));
                    return None;
                }
                self.advance();
                let expr = self.parse_expr(5)?;
                let span = tok.span.join(expr.span);
                Some(Expr {
                    kind: ExprKind::Unary {
                        op: UnaryOp::Not,
                        expr: Box::new(expr),
                    },
                    span,
                })
            }
            TokenKind::LParen => {
                self.advance();
                let expr = self.parse_expr(0)?;
                let r = self.expect(&TokenKind::RParen, "')'")?;
                Some(Expr {
                    kind: expr.kind,
                    span: tok.span.join(r.span),
                })
            }
            TokenKind::LBracket => {
                self.advance();
                let mut items = Vec::new();
                if !matches!(self.peek_kind(), TokenKind::RBracket) {
                    loop {
                        items.push(self.parse_expr(0)?);
                        if matches!(self.peek_kind(), TokenKind::Comma) {
                            self.advance();
                            if matches!(self.peek_kind(), TokenKind::RBracket) {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                }
                let r = self.expect(&TokenKind::RBracket, "']'")?;
                Some(Expr {
                    kind: ExprKind::List(items),
                    span: tok.span.join(r.span),
                })
            }
            TokenKind::LBrace => {
                self.advance();
                let mut entries = Vec::new();
                if !matches!(self.peek_kind(), TokenKind::RBrace) {
                    loop {
                        let k = self.parse_expr(0)?;
                        self.expect(&TokenKind::Colon, "':'")?;
                        let v = self.parse_expr(0)?;
                        entries.push((k, v));
                        if matches!(self.peek_kind(), TokenKind::Comma) {
                            self.advance();
                            if matches!(self.peek_kind(), TokenKind::RBrace) {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                }
                let r = self.expect(&TokenKind::RBrace, "'}'")?;
                Some(Expr {
                    kind: ExprKind::Map(entries),
                    span: tok.span.join(r.span),
                })
            }
            TokenKind::When => self.parse_when_expr(),
            TokenKind::Cell => self.parse_cell_expr(),
            _ => {
                self.diagnostics.push(Diagnostic::error(
                    "E0201",
                    "Expected expression",
                    &self.file,
                    tok.span,
                    format!("Found {} where an expression was expected.", describe_token(&tok.kind)),
                    "Provide a value, identifier, or call expression.",
                ));
                None
            }
        }
    }

    fn parse_when_expr(&mut self) -> Option<Expr> {
        self.parse_when_expr_inner()
    }

    fn parse_when_expr_inner(&mut self) -> Option<Expr> {
        let start = self.advance().span; // when
        let subject = self.parse_expr(0)?;
        self.expect(&TokenKind::Colon, "':'")?;
        self.skip_newlines();

        if !matches!(self.peek_kind(), TokenKind::Indent) {
            let tok = self.peek().clone();
            self.diagnostics.push(Diagnostic::error(
                "E0202",
                "Expected indented match arms after 'when'",
                &self.file,
                tok.span,
                "Each `when` arm must be indented beneath the `when` header.",
                "Indent match arms by 4 spaces.",
            ));
            return None;
        }
        self.advance(); // INDENT

        let mut arms = Vec::new();
        let mut had_error = false;
        self.skip_newlines();
        while !matches!(self.peek_kind(), TokenKind::Dedent | TokenKind::Eof) {
            let entry = (|| -> Option<WhenArm> {
                let arm_start = self.peek().span;
                let pattern = self.parse_pattern()?;
                self.expect(&TokenKind::Colon, "':'")?;
                let body = self.parse_block()?;
                let arm_end = body.last().map(|s| s.span).unwrap_or(arm_start);
                if !self.ended_with_dedent()
                    && !matches!(
                        self.peek_kind(),
                        TokenKind::Newline | TokenKind::Dedent | TokenKind::Eof
                    )
                {
                    let tok = self.peek().clone();
                    self.diagnostics.push(Diagnostic::error(
                        "E0201",
                        "Expected newline after 'when' arm",
                        &self.file,
                        tok.span,
                        format!(
                            "Found {} on the same line as a 'when' arm.",
                            describe_token(&tok.kind)
                        ),
                        "Place each 'when' arm on its own line.",
                    ));
                    return None;
                }
                Some(WhenArm {
                    pattern,
                    body,
                    span: arm_start.join(arm_end),
                })
            })();
            match entry {
                Some(arm) => arms.push(arm),
                None => {
                    had_error = true;
                    self.recover_in_block();
                }
            }
            self.skip_newlines();
        }
        let end = if matches!(self.peek_kind(), TokenKind::Dedent) {
            self.advance().span
        } else {
            self.prev_span()
        };

        if had_error {
            return None;
        }
        Some(Expr {
            kind: ExprKind::When {
                subject: Box::new(subject),
                arms,
            },
            span: start.join(end),
        })
    }

    fn parse_pattern(&mut self) -> Option<Pattern> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Ident(ref s) if s == "_" => {
                self.advance();
                Some(Pattern {
                    kind: PatternKind::Wildcard,
                    span: tok.span,
                })
            }
            TokenKind::None => {
                self.advance();
                Some(Pattern {
                    kind: PatternKind::None,
                    span: tok.span,
                })
            }
            TokenKind::Int(v) => {
                self.advance();
                Some(Pattern {
                    kind: PatternKind::Int(v),
                    span: tok.span,
                })
            }
            TokenKind::Float(v) => {
                self.advance();
                Some(Pattern {
                    kind: PatternKind::Float(v),
                    span: tok.span,
                })
            }
            TokenKind::Minus => {
                let minus_tok = self.advance();
                match self.peek_kind().clone() {
                    TokenKind::Int(v) => {
                        let num_tok = self.advance();
                        match v.checked_neg() {
                            Some(neg) => Some(Pattern {
                                kind: PatternKind::Int(neg),
                                span: minus_tok.span.join(num_tok.span),
                            }),
                            None => {
                                self.diagnostics.push(Diagnostic::error(
                                    "E0203",
                                    "Negative integer pattern overflows signed 64-bit range",
                                    &self.file,
                                    minus_tok.span.join(num_tok.span),
                                    "Integer patterns must fit in signed 64-bit range.",
                                    "Use a smaller integer value.",
                                ));
                                None
                            }
                        }
                    }
                    TokenKind::Float(v) => {
                        let num_tok = self.advance();
                        Some(Pattern {
                            kind: PatternKind::Float(-v),
                            span: minus_tok.span.join(num_tok.span),
                        })
                    }
                    _ => {
                        let next = self.peek().clone();
                        self.diagnostics.push(Diagnostic::error(
                            "E0203",
                            "Expected numeric literal after '-' in pattern",
                            &self.file,
                            next.span,
                            format!("Found {} after '-'.", describe_token(&next.kind)),
                            "Use a negative integer or float literal such as '-1' or '-0.5'.",
                        ));
                        None
                    }
                }
            }
            TokenKind::Str(s) => {
                self.advance();
                Some(Pattern {
                    kind: PatternKind::Text(s),
                    span: tok.span,
                })
            }
            TokenKind::Bool(v) => {
                self.advance();
                Some(Pattern {
                    kind: PatternKind::Bool(v),
                    span: tok.span,
                })
            }
            TokenKind::Ident(name) => {
                self.advance();
                if matches!(self.peek_kind(), TokenKind::LParen) {
                    self.advance();
                    let mut bindings = Vec::new();
                    if !matches!(self.peek_kind(), TokenKind::RParen) {
                        loop {
                            let (b, _) = self.expect_ident("pattern binding")?;
                            bindings.push(b);
                            if matches!(self.peek_kind(), TokenKind::Comma) {
                                self.advance();
                                if matches!(self.peek_kind(), TokenKind::RParen) {
                                    break;
                                }
                            } else {
                                break;
                            }
                        }
                    }
                    let r = self.expect(&TokenKind::RParen, "')'")?;
                    Some(Pattern {
                        kind: PatternKind::Variant { name, bindings },
                        span: tok.span.join(r.span),
                    })
                } else if name.chars().next().map(|c| c.is_uppercase()).unwrap_or(false) {
                    Some(Pattern {
                        kind: PatternKind::Variant {
                            name,
                            bindings: Vec::new(),
                        },
                        span: tok.span,
                    })
                } else {
                    Some(Pattern {
                        kind: PatternKind::Ident(name),
                        span: tok.span,
                    })
                }
            }
            _ => {
                self.diagnostics.push(Diagnostic::error(
                    "E0203",
                    "Invalid match pattern",
                    &self.file,
                    tok.span,
                    format!("Found {} where a pattern was expected.", describe_token(&tok.kind)),
                    "Use a variant name, literal, identifier, 'none', or '_'.",
                ));
                None
            }
        }
    }

    fn parse_cell_expr(&mut self) -> Option<Expr> {
        self.parse_cell_expr_inner()
    }

    fn parse_cell_expr_inner(&mut self) -> Option<Expr> {
        let start = self.advance().span; // cell
        let mut allow = Vec::new();
        let mut timeout_ms = None;
        let mut retry = 0u32;
        let mut fuel = None;
        let mut seen_allow = false;
        let mut seen_timeout = false;
        let mut seen_retry = false;
        let mut seen_fuel = false;
        let mut has_clause = false;

        while !matches!(self.peek_kind(), TokenKind::Colon | TokenKind::Eof) {
            if has_clause {
                if matches!(self.peek_kind(), TokenKind::Comma) {
                    self.advance();
                    if matches!(self.peek_kind(), TokenKind::Colon | TokenKind::Eof) {
                        let comma_span = self.prev_span();
                        self.diagnostics.push(Diagnostic::error(
                            "E0205",
                            "Trailing comma in 'cell' header",
                            &self.file,
                            comma_span,
                            "Remove the trailing comma before ':'.",
                            "Write e.g. `cell allow [net], timeout 2s:`.",
                        ));
                        return None;
                    }
                } else {
                    let tok = self.peek().clone();
                    self.diagnostics.push(Diagnostic::error(
                        "E0205",
                        "Expected ',' between 'cell' header clauses",
                        &self.file,
                        tok.span,
                        format!("Found {} where ',' or ':' was expected.", describe_token(&tok.kind)),
                        "Separate cell clauses with commas, e.g. `cell allow [net], timeout 2s:`.",
                    ));
                    return None;
                }
            }
            match self.peek_kind() {
                TokenKind::Allow => {
                    let kw = self.advance().span;
                    if seen_allow {
                        self.diagnostics.push(Diagnostic::error(
                            "E0205",
                            "Duplicate 'allow' clause in cell",
                            &self.file,
                            kw,
                            "A cell header may specify `allow [...]` at most once.",
                            "Combine all capabilities into a single `allow [...]` clause.",
                        ));
                        return None;
                    }
                    seen_allow = true;
                    allow.extend(self.parse_cap_list(true)?);
                }
                TokenKind::Timeout => {
                    let kw = self.advance().span;
                    if seen_timeout {
                        self.diagnostics.push(Diagnostic::error(
                            "E0205",
                            "Duplicate 'timeout' clause in cell",
                            &self.file,
                            kw,
                            "A cell header may specify `timeout` at most once.",
                            "Keep only a single `timeout` clause.",
                        ));
                        return None;
                    }
                    seen_timeout = true;
                    match self.peek_kind().clone() {
                        TokenKind::Duration(ms) if ms > 0 && ms <= MAX_CELL_TIMEOUT_MS => {
                            self.advance();
                            timeout_ms = Some(ms);
                        }
                        TokenKind::Int(ms) if ms > 0 && (ms as u64) <= MAX_CELL_TIMEOUT_MS => {
                            self.advance();
                            timeout_ms = Some(ms as u64);
                        }
                        TokenKind::Duration(ms) if ms > MAX_CELL_TIMEOUT_MS => {
                            let tok = self.peek().clone();
                            self.diagnostics.push(Diagnostic::error(
                                "E0205",
                                "Cell timeout exceeds maximum allowed duration",
                                &self.file,
                                tok.span,
                                format!("Timeout must be at most {MAX_CELL_TIMEOUT_MS}ms (24h)."),
                                "Use a smaller timeout such as `timeout 30s` or `timeout 5m`.",
                            ));
                            return None;
                        }
                        TokenKind::Int(ms) if ms > 0 => {
                            let tok = self.peek().clone();
                            self.diagnostics.push(Diagnostic::error(
                                "E0205",
                                "Cell timeout exceeds maximum allowed duration",
                                &self.file,
                                tok.span,
                                format!("Timeout must be at most {MAX_CELL_TIMEOUT_MS}ms (24h)."),
                                "Use a smaller timeout such as `timeout 30s` or `timeout 5m`.",
                            ));
                            return None;
                        }
                        _ => {
                            let tok = self.peek().clone();
                            self.diagnostics.push(Diagnostic::error(
                                "E0205",
                                "Expected positive duration after 'timeout'",
                                &self.file,
                                tok.span,
                                "Timeout expects a positive duration (> 0) such as '2s', '500ms', or '1m'.",
                                "Specify e.g. `timeout 2s`.",
                            ));
                            return None;
                        }
                    }
                }
                TokenKind::Retry => {
                    let kw = self.advance().span;
                    if seen_retry {
                        self.diagnostics.push(Diagnostic::error(
                            "E0205",
                            "Duplicate 'retry' clause in cell",
                            &self.file,
                            kw,
                            "A cell header may specify `retry` at most once.",
                            "Keep only a single `retry` clause.",
                        ));
                        return None;
                    }
                    seen_retry = true;
                    match self.peek_kind().clone() {
                        TokenKind::Int(n) if n >= 0 => {
                            let tok = self.peek().clone();
                            match u32::try_from(n) {
                                Ok(r) if r <= MAX_CELL_RETRY => {
                                    self.advance();
                                    retry = r;
                                }
                                _ => {
                                    self.diagnostics.push(Diagnostic::error(
                                        "E0205",
                                        format!("Cell retry count exceeds maximum ({MAX_CELL_RETRY})"),
                                        &self.file,
                                        tok.span,
                                        format!("Retry must be between 0 and {MAX_CELL_RETRY}."),
                                        "Specify a smaller retry count such as `retry 3`.",
                                    ));
                                    return None;
                                }
                            }
                        }
                        _ => {
                            let tok = self.peek().clone();
                            self.diagnostics.push(Diagnostic::error(
                                "E0205",
                                "Expected non-negative integer after 'retry'",
                                &self.file,
                                tok.span,
                                "Retry expects a retry count such as `retry 2`.",
                                "Specify a non-negative integer.",
                            ));
                            return None;
                        }
                    }
                }
                TokenKind::Fuel => {
                    let kw = self.advance().span;
                    if seen_fuel {
                        self.diagnostics.push(Diagnostic::error(
                            "E0205",
                            "Duplicate 'fuel' clause in cell",
                            &self.file,
                            kw,
                            "A cell header may specify `fuel` at most once.",
                            "Keep only a single `fuel` clause.",
                        ));
                        return None;
                    }
                    seen_fuel = true;
                    match self.peek_kind().clone() {
                        TokenKind::Int(n) if n > 0 => {
                            self.advance();
                            fuel = Some(n as u64);
                        }
                        _ => {
                            let tok = self.peek().clone();
                            self.diagnostics.push(Diagnostic::error(
                                "E0205",
                                "Expected positive integer after 'fuel'",
                                &self.file,
                                tok.span,
                                "Fuel expects a positive execution-step budget.",
                                "Specify e.g. `fuel 100000`.",
                            ));
                            return None;
                        }
                    }
                }
                _ => {
                    let tok = self.peek().clone();
                    self.diagnostics.push(Diagnostic::error(
                        "E0205",
                        "Unexpected clause in 'cell' header",
                        &self.file,
                        tok.span,
                        format!("Unexpected {} in cell specification.", describe_token(&tok.kind)),
                        "Supported cell clauses: `allow [...]`, `timeout <dur>`, `retry <n>`, `fuel <n>`.",
                    ));
                    return None;
                }
            }
            has_clause = true;
        }

        self.expect(&TokenKind::Colon, "':'")?;
        let body = self.parse_block()?;
        let end = body.last().map(|s| s.span).unwrap_or(self.prev_span());

        Some(Expr {
            kind: ExprKind::Cell {
                allow,
                timeout_ms,
                retry,
                fuel,
                body,
            },
            span: start.join(end),
        })
    }
}

fn infix_binding_power(kind: &TokenKind) -> Option<(BinaryOp, u8, u8)> {
    Some(match kind {
        TokenKind::Or => (BinaryOp::Or, 1, 2),
        TokenKind::And => (BinaryOp::And, 3, 4),
        TokenKind::Eq => (BinaryOp::Eq, 7, 8),
        TokenKind::Neq => (BinaryOp::Neq, 7, 8),
        TokenKind::Lt => (BinaryOp::Lt, 7, 8),
        TokenKind::Le => (BinaryOp::Le, 7, 8),
        TokenKind::Gt => (BinaryOp::Gt, 7, 8),
        TokenKind::Ge => (BinaryOp::Ge, 7, 8),
        TokenKind::In => (BinaryOp::In, 7, 8),
        TokenKind::Is => (BinaryOp::Is, 7, 8),
        TokenKind::Plus => (BinaryOp::Add, 9, 10),
        TokenKind::Minus => (BinaryOp::Sub, 9, 10),
        TokenKind::Star => (BinaryOp::Mul, 11, 12),
        TokenKind::Slash => (BinaryOp::Div, 11, 12),
        TokenKind::Percent => (BinaryOp::Mod, 11, 12),
        _ => return None,
    })
}

fn describe_token(kind: &TokenKind) -> String {
    match kind {
        TokenKind::Indent => "indentation".to_string(),
        TokenKind::Dedent => "dedent".to_string(),
        TokenKind::Newline => "end of line".to_string(),
        TokenKind::Eof => "end of file".to_string(),
        TokenKind::Int(v) => format!("integer '{v}'"),
        TokenKind::Float(v) => format!("float '{v}'"),
        TokenKind::Duration(ms) => format!("duration '{ms}ms'"),
        TokenKind::Str(_) | TokenKind::FStr(_) => "string literal".to_string(),
        TokenKind::Bool(b) => format!("'{b}'"),
        TokenKind::None => "'none'".to_string(),
        TokenKind::Ident(s) => format!("identifier '{s}'"),
        other => format!("'{other:?}'").to_lowercase(),
    }
}

/// Helper to tokenize a source string directly (re-exported for snapshot tests).
pub fn lex_for_snapshot(source: &str) -> Vec<Token> {
    tokenize(source, "snapshot.vd").0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duration_expr_overflow_and_cell_bounds() {
        // Duration > i64::MAX as expression
        let (_, diags) = parse("x = 9223372036854775808ms\n", "t.vd");
        assert!(diags.iter().any(|d| d.code == "E0201"), "got {diags:?}");

        // Cell retry overflow (4294967296 would truncate to 0 with `as u32`)
        let (_, diags2) = parse("x = cell retry 4294967296:\n    1\n", "t.vd");
        assert!(diags2.iter().any(|d| d.code == "E0205"), "got {diags2:?}");

        // Cell retry > MAX_CELL_RETRY
        let (_, diags3) = parse("x = cell retry 101:\n    1\n", "t.vd");
        assert!(diags3.iter().any(|d| d.code == "E0205"), "got {diags3:?}");

        // Cell timeout > 24h
        let (_, diags4) = parse("x = cell timeout 1441m:\n    1\n", "t.vd");
        assert!(diags4.iter().any(|d| d.code == "E0205"), "got {diags4:?}");

        // Valid max boundary
        let (_, ok_diags) = parse("x = cell timeout 1440m, retry 100:\n    1\n", "t.vd");
        assert!(ok_diags.is_empty(), "got {ok_diags:?}");
    }

    #[test]
    fn deep_type_nesting_returns_error_not_stack_overflow() {
        let deep = format!("fn f(x: {}Int{}):\n    1\n", "List[".repeat(200), "]".repeat(200));
        let (_, diags) = parse(&deep, "t.vd");
        assert!(diags.iter().any(|d| d.code == "E0201"), "got {diags:?}");
    }

    #[test]
    fn rejects_trailing_tokens_in_fstr_interpolation() {
        for bad in [
            "s = \"{1 2 3}\"\n",
            "s = \"{x = 1}\"\n",
        ] {
            let (_, diags) = parse(bad, "t.vd");
            assert!(diags.iter().any(|d| d.code == "E0201"), "expected E0201 for {bad}, got {diags:?}");
        }
    }

    #[test]
    fn enforces_not_precedence_and_valid_uses() {
        for bad in ["x = -not true\n", "x = a == not b\n"] {
            let (_, diags) = parse(bad, "t.vd");
            assert!(diags.iter().any(|d| d.code == "E0201"), "expected E0201 for {bad}, got {diags:?}");
        }
        for good in [
            "if not x:\n    1\n",
            "z = x and not y\n",
            "z = x or not y\n",
            "z = a == (not b)\n",
            "z = not not x\n",
            "z = not a == b\n",
        ] {
            let (_, diags) = parse(good, "t.vd");
            assert!(diags.is_empty(), "unexpected diagnostics for {good}: {diags:?}");
        }
    }

    #[test]
    fn rejects_empty_generics_and_malformed_cell_headers() {
        for (src, code) in [
            ("fn f(x: List[]):\n    1\n", "E0201"),
            ("x = cell , , :\n    1\n", "E0205"),
            ("x = cell allow [net] timeout 2s:\n    1\n", "E0205"),
            ("x = cell allow [net],:\n    1\n", "E0205"),
        ] {
            let (_, diags) = parse(src, "t.vd");
            assert!(diags.iter().any(|d| d.code == code), "expected {code} for {src}, got {diags:?}");
        }
    }

    #[test]
    fn requires_newline_between_fields_variants_and_arms() {
        let (_, r_diags) = parse("record R:\n    a: Int b: Text\n", "t.vd");
        assert!(r_diags.iter().any(|d| d.code == "E0204"), "got {r_diags:?}");

        let (_, c_diags) = parse("choice C:\n    A B\n", "t.vd");
        assert!(c_diags.iter().any(|d| d.code == "E0204"), "got {c_diags:?}");

        let (_, w_diags) = parse("fn f(x: Int) -> Int:\n    when x:\n        1: 10 2: 20\n        _: 0\n", "t.vd");
        assert!(w_diags.iter().any(|d| d.code == "E0201"), "got {w_diags:?}");
    }

    #[test]
    fn supports_negative_numeric_patterns() {
        let (prog, diags) = parse("fn f(x: Int) -> Text:\n    when x:\n        -1: \"neg\"\n        _: \"other\"\n", "t.vd");
        assert!(diags.is_empty(), "got {diags:?}");
        assert_eq!(prog.items.len(), 1);
    }

    #[test]
    fn error_recovery_does_not_strand_dedent() {
        let src = "record R:
    a: Int
    b: 123
    c: Text

fn after() -> Int:
    return 42
";
        let (prog, diags) = parse(src, "t.vd");
        assert!(!diags.is_empty());
        assert!(
            prog.items.iter().any(|i| matches!(i, Item::FnDecl(f) if f.name == "after")),
            "expected fn after() to parse cleanly after broken record, items={:?}",
            prog.items
        );

        let choice_src = "choice C:
    Ok
    Bad(123)
    Done

fn next() -> Int:
    return 7
";
        let (cprog, cdiags) = parse(choice_src, "t.vd");
        assert!(!cdiags.is_empty());
        assert!(
            cprog.items.iter().any(|i| matches!(i, Item::FnDecl(f) if f.name == "next")),
            "expected fn next() to parse cleanly after broken choice, items={:?}",
            cprog.items
        );

        let when_src = "fn f(x: Int) -> Int:
    r = when x:
        1: +
        2: 20
    return 9
";
        let (wprog, wdiags) = parse(when_src, "t.vd");
        assert!(!wdiags.is_empty());
        assert!(
            wprog.items.iter().any(|i| matches!(i, Item::FnDecl(f) if f.name == "f" && f.body.len() == 1)),
            "expected return 9 after broken when, items={:?}",
            wprog.items
        );
    }
}
