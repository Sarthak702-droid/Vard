use ariadne::{Color, Label, Report, ReportKind, Source};
use serde::Serialize;

// Vard brand palette (Blueprint Section 2)
pub const COLOR_VERMILION: Color = Color::Rgb(255, 90, 31); // #FF5A1F
pub const COLOR_EMERALD: Color = Color::Rgb(16, 185, 129); // #10B981
pub const COLOR_CRIMSON: Color = Color::Rgb(239, 68, 68); // #EF4444
pub const COLOR_AMBER: Color = Color::Rgb(245, 158, 11); // #F59E0B
pub const COLOR_SILVER: Color = Color::Rgb(154, 163, 176); // #9AA3B0

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

impl Span {
    pub fn new(start: usize, end: usize) -> Self {
        Self {
            start,
            end: end.max(start),
        }
    }

    pub fn join(self, other: Span) -> Self {
        Self {
            start: self.start.min(other.start),
            end: self.end.max(other.end),
        }
    }

    pub fn empty() -> Self {
        Self { start: 0, end: 0 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SuggestedFix {
    pub start: usize,
    pub end: usize,
    pub replacement: String,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Diagnostic {
    pub code: String,
    pub severity: Severity,
    pub message: String,
    pub file: String,
    pub span: Span,
    pub context: String,
    pub remediation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<SuggestedFix>,
}

#[derive(Debug, Serialize)]
struct JsonDiagnostic<'a> {
    status: &'a str,
    code: &'a str,
    message: &'a str,
    location: JsonLocation<'a>,
    context: &'a str,
    remediation: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    fix: Option<&'a SuggestedFix>,
}

#[derive(Debug, Serialize)]
struct JsonPos {
    line: usize,
    col: usize,
}

#[derive(Debug, Serialize)]
struct JsonLocation<'a> {
    file: &'a str,
    line: usize,
    col: usize,
    end: JsonPos,
}

/// Escapes ASCII C0, DEL, and C1 control characters (keeping `\n` and `\t` intact)
/// to prevent terminal escape/control injection when rendering diagnostics.
fn sanitize_terminal_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let code = ch as u32;
        if (code < 0x20 && ch != '\n' && ch != '\t') || code == 0x7f || (0x80..=0x9f).contains(&code)
        {
            out.push_str(&format!("\\x{code:02x}"));
        } else {
            out.push(ch);
        }
    }
    out
}

impl Diagnostic {
    pub fn error(
        code: impl Into<String>,
        message: impl Into<String>,
        file: impl Into<String>,
        span: Span,
        context: impl Into<String>,
        remediation: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            severity: Severity::Error,
            message: message.into(),
            file: file.into(),
            span,
            context: context.into(),
            remediation: remediation.into(),
            fix: None,
        }
    }

    pub fn warning(
        code: impl Into<String>,
        message: impl Into<String>,
        file: impl Into<String>,
        span: Span,
        context: impl Into<String>,
        remediation: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            severity: Severity::Warning,
            message: message.into(),
            file: file.into(),
            span,
            context: context.into(),
            remediation: remediation.into(),
            fix: None,
        }
    }

    pub fn with_fix(mut self, fix: SuggestedFix) -> Self {
        self.fix = Some(fix);
        self
    }

    pub fn is_error(&self) -> bool {
        self.severity == Severity::Error
    }

    pub fn to_json_line(&self, source: &str) -> String {
        let (line, col) = byte_offset_to_line_col(source, self.span.start);
        let (end_line, end_col) = byte_offset_to_line_col(source, self.span.end);
        let status = match self.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        let payload = JsonDiagnostic {
            status,
            code: &self.code,
            message: &self.message,
            location: JsonLocation {
                file: &self.file,
                line,
                col,
                end: JsonPos {
                    line: end_line,
                    col: end_col,
                },
            },
            context: &self.context,
            remediation: &self.remediation,
            fix: self.fix.as_ref(),
        };
        serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string())
    }

    pub fn render(&self, source: &str) -> String {
        let mut start_byte = self.span.start.min(source.len());
        while start_byte > 0 && !source.is_char_boundary(start_byte) {
            start_byte -= 1;
        }
        let mut end_byte = self.span.end.max(start_byte).min(source.len());
        while end_byte < source.len() && !source.is_char_boundary(end_byte) {
            end_byte += 1;
        }

        let safe_prefix = sanitize_terminal_text(&source[..start_byte]);
        let safe_middle = sanitize_terminal_text(&source[start_byte..end_byte]);
        let safe_suffix = sanitize_terminal_text(&source[end_byte..]);
        let start_char = safe_prefix.chars().count();
        let end_char = start_char + safe_middle.chars().count();
        let safe_source = format!("{safe_prefix}{safe_middle}{safe_suffix}");
        let total_chars = safe_source.chars().count();
        let range = if start_char == end_char && total_chars > 0 {
            let safe_end = (start_char + 1).min(total_chars);
            start_char..safe_end
        } else {
            start_char..end_char
        };

        let safe_file = sanitize_terminal_text(&self.file);
        let safe_message = sanitize_terminal_text(&self.message);
        let safe_context = sanitize_terminal_text(&self.context);
        let safe_remediation = sanitize_terminal_text(&self.remediation);

        let (kind, accent) = match self.severity {
            Severity::Error => (ReportKind::Error, COLOR_CRIMSON),
            Severity::Warning => (ReportKind::Warning, COLOR_AMBER),
        };

        let mut builder = Report::build(kind, (safe_file.as_str(), range.clone()))
            .with_code(&self.code)
            .with_message(&safe_message)
            .with_label(
                Label::new((safe_file.as_str(), range))
                    .with_message(&safe_context)
                    .with_color(accent),
            );

        if !safe_remediation.is_empty() {
            builder = builder.with_help(&safe_remediation);
        }
        if let Some(fix) = &self.fix {
            builder = builder.with_note(format!(
                "Auto-fix available (`vard fix {}`): {}",
                safe_file,
                sanitize_terminal_text(&fix.description)
            ));
        }

        let mut out = Vec::new();
        let report = builder.finish();
        if report
            .write((safe_file.as_str(), Source::from(safe_source.as_str())), &mut out)
            .is_ok()
        {
            String::from_utf8_lossy(&out).into_owned()
        } else {
            let (line, col) = byte_offset_to_line_col(source, self.span.start);
            format!(
                "{}[{}]: {} ({}:{}:{})
  {}
  help: {}
",
                match self.severity {
                    Severity::Error => "error",
                    Severity::Warning => "warning",
                },
                self.code,
                safe_message,
                safe_file,
                line,
                col,
                safe_context,
                safe_remediation
            )
        }
    }
}

pub fn byte_offset_to_line_col(source: &str, offset: usize) -> (usize, usize) {
    let clamped = offset.min(source.len());
    let mut line = 1usize;
    let mut col = 1usize;
    for (idx, ch) in source.char_indices() {
        if idx >= clamped {
            break;
        }
        if ch == '\n' {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
    }
    (line, col)
}

/// Applies non-overlapping machine-applicable fixes from end to start.
pub fn apply_fixes(source: &str, diagnostics: &[Diagnostic]) -> (String, usize) {
    let mut fixes: Vec<&SuggestedFix> = diagnostics.iter().filter_map(|d| d.fix.as_ref()).collect();
    // Deduplicate identical spans/replacements
    fixes.sort_by(|a, b| {
        b.start
            .cmp(&a.start)
            .then_with(|| b.end.cmp(&a.end))
            .then_with(|| a.replacement.cmp(&b.replacement))
    });
    fixes.dedup_by(|a, b| a.start == b.start && a.end == b.end && a.replacement == b.replacement);

    let mut result = source.to_string();
    let mut applied = 0usize;
    let mut last_start = usize::MAX;
    let mut last_zero_width_at: Option<usize> = None;

    for fix in fixes {
        let is_zero_width = fix.start == fix.end;
        if is_zero_width && (last_zero_width_at == Some(fix.start) || fix.start == last_start) {
            continue;
        }
        if fix.end <= last_start
            && fix.end <= result.len()
            && fix.start <= fix.end
            && result.is_char_boundary(fix.start)
            && result.is_char_boundary(fix.end)
        {
            result.replace_range(fix.start..fix.end, &fix.replacement);
            last_start = fix.start;
            if is_zero_width {
                last_zero_width_at = Some(fix.start);
            }
            applied += 1;
        }
    }

    (result, applied)
}

pub fn render_all(diagnostics: &[Diagnostic], source: &str, json: bool) -> String {
    let mut out = String::new();
    for d in diagnostics {
        if json {
            out.push_str(&d.to_json_line(source));
            out.push('\n');
        } else {
            out.push_str(&d.render(source));
        }
    }
    out
}
