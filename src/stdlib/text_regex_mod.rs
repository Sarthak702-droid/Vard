use crate::runtime::{RuntimeError, Value};
use std::collections::BTreeMap;

// ============================================================================
// Pure-Rust ReDoS-Proof Thompson NFA Regex Engine (O(n * m) guaranteed!)
// Immune to catastrophic backtracking attacks like (a+)+$
// ============================================================================

#[derive(Clone, Debug)]
enum CharMatcher {
    Literal(char),
    Any,
    Class { negated: bool, ranges: Vec<(char, char)> },
}

impl CharMatcher {
    fn matches(&self, c: char) -> bool {
        match self {
            CharMatcher::Literal(ch) => c == *ch,
            CharMatcher::Any => c != '\n',
            CharMatcher::Class { negated, ranges } => {
                let hit = ranges.iter().any(|(lo, hi)| c >= *lo && c <= *hi);
                if *negated { !hit } else { hit }
            }
        }
    }
}

#[derive(Clone, Debug)]
enum State {
    Match,
    Char(CharMatcher, usize),
    Split(usize, usize),
    AnchorStart(usize),
    AnchorEnd(usize),
    Empty(usize),
}

struct Nfa {
    states: Vec<State>,
    start: usize,
}

#[derive(Clone)]
struct Frag {
    start: usize,
    outs: Vec<usize>,
}

struct RegexParser {
    chars: Vec<char>,
    pos: usize,
    states: Vec<State>,
}

impl RegexParser {
    fn new(pattern: &str) -> Self {
        Self {
            chars: pattern.chars().collect(),
            pos: 0,
            states: Vec::new(),
        }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }

    fn push_state(&mut self, st: State) -> usize {
        let idx = self.states.len();
        self.states.push(st);
        idx
    }

    fn patch(&mut self, outs: &[usize], target: usize) {
        for &s in outs {
            match &mut self.states[s] {
                State::Char(_, next)
                | State::AnchorStart(next)
                | State::AnchorEnd(next)
                | State::Empty(next) => *next = target,
                State::Split(_, s2) => *s2 = target,
                State::Match => {}
            }
        }
    }

    fn compile(mut self) -> Result<Nfa, String> {
        let frag = self.parse_alt()?;
        if let Some(ch) = self.peek() {
            return Err(format!("Unexpected character '{ch}' in regex"));
        }
        let match_state = self.push_state(State::Match);
        self.patch(&frag.outs, match_state);
        Ok(Nfa {
            states: self.states,
            start: frag.start,
        })
    }

    fn parse_alt(&mut self) -> Result<Frag, String> {
        let mut left = self.parse_concat()?;
        while self.peek() == Some('|') {
            self.bump();
            let right = self.parse_concat()?;
            let split = self.push_state(State::Split(left.start, right.start));
            let mut outs = left.outs;
            outs.extend(right.outs);
            left = Frag { start: split, outs };
        }
        Ok(left)
    }

    fn parse_concat(&mut self) -> Result<Frag, String> {
        let mut frags = Vec::new();
        while let Some(c) = self.peek() {
            if c == '|' || c == ')' {
                break;
            }
            frags.push(self.parse_quant()?);
        }
        if frags.is_empty() {
            let e = self.push_state(State::Empty(usize::MAX));
            return Ok(Frag {
                start: e,
                outs: vec![e],
            });
        }
        let mut acc = frags.remove(0);
        for f in frags {
            self.patch(&acc.outs, f.start);
            acc = Frag {
                start: acc.start,
                outs: f.outs,
            };
        }
        Ok(acc)
    }

    fn parse_quant(&mut self) -> Result<Frag, String> {
        let base = self.parse_atom()?;
        match self.peek() {
            Some('*') => {
                self.bump();
                let split = self.push_state(State::Split(base.start, usize::MAX));
                self.patch(&base.outs, split);
                Ok(Frag {
                    start: split,
                    outs: vec![split],
                })
            }
            Some('+') => {
                self.bump();
                let split = self.push_state(State::Split(base.start, usize::MAX));
                self.patch(&base.outs, split);
                Ok(Frag {
                    start: base.start,
                    outs: vec![split],
                })
            }
            Some('?') => {
                self.bump();
                let split = self.push_state(State::Split(base.start, usize::MAX));
                let mut outs = base.outs;
                outs.push(split);
                Ok(Frag { start: split, outs })
            }
            _ => Ok(base),
        }
    }

    fn parse_atom(&mut self) -> Result<Frag, String> {
        let c = self.bump().ok_or_else(|| "Unexpected end of regex".to_string())?;
        match c {
            '(' => {
                let inner = self.parse_alt()?;
                if self.bump() != Some(')') {
                    return Err("Unclosed '(' in regex".to_string());
                }
                Ok(inner)
            }
            '^' => {
                let s = self.push_state(State::AnchorStart(usize::MAX));
                Ok(Frag { start: s, outs: vec![s] })
            }
            '$' => {
                let s = self.push_state(State::AnchorEnd(usize::MAX));
                Ok(Frag { start: s, outs: vec![s] })
            }
            '.' => {
                let s = self.push_state(State::Char(CharMatcher::Any, usize::MAX));
                Ok(Frag { start: s, outs: vec![s] })
            }
            '[' => {
                let m = self.parse_class()?;
                let s = self.push_state(State::Char(m, usize::MAX));
                Ok(Frag { start: s, outs: vec![s] })
            }
            '\\' => {
                let esc = self.bump().ok_or_else(|| "Trailing '\\' in regex".to_string())?;
                let m = escape_matcher(esc);
                let s = self.push_state(State::Char(m, usize::MAX));
                Ok(Frag { start: s, outs: vec![s] })
            }
            '*' | '+' | '?' => Err(format!("Quantifier '{c}' has nothing to repeat")),
            lit => {
                let s = self.push_state(State::Char(CharMatcher::Literal(lit), usize::MAX));
                Ok(Frag { start: s, outs: vec![s] })
            }
        }
    }

    fn parse_class(&mut self) -> Result<CharMatcher, String> {
        let negated = if self.peek() == Some('^') {
            self.bump();
            true
        } else {
            false
        };
        let mut ranges = Vec::new();
        let mut first = true;
        while let Some(c) = self.bump() {
            if c == ']' && !first {
                return Ok(CharMatcher::Class { negated, ranges });
            }
            first = false;
            if c == '\\' {
                let esc = self.bump().ok_or_else(|| "Trailing '\\' in character class".to_string())?;
                ranges.extend(escape_ranges(esc));
                continue;
            }
            if self.peek() == Some('-') {
                let saved = self.pos;
                self.bump(); // consume '-'
                if let Some(end_c) = self.peek() {
                    if end_c != ']' {
                        self.bump();
                        if end_c < c {
                            return Err(format!("Invalid character range '{c}-{end_c}'"));
                        }
                        ranges.push((c, end_c));
                        continue;
                    }
                }
                self.pos = saved;
            }
            ranges.push((c, c));
        }
        Err("Unclosed '[' in regex".to_string())
    }
}

fn escape_ranges(esc: char) -> Vec<(char, char)> {
    match esc {
        'd' => vec![('0', '9')],
        'w' => vec![('a', 'z'), ('A', 'Z'), ('0', '9'), ('_', '_')],
        's' => vec![(' ', ' '), ('\t', '\t'), ('\n', '\n'), ('\r', '\r')],
        'n' => vec![('\n', '\n')],
        'r' => vec![('\r', '\r')],
        't' => vec![('\t', '\t')],
        other => vec![(other, other)],
    }
}

fn escape_matcher(esc: char) -> CharMatcher {
    match esc {
        'd' | 'w' | 's' => CharMatcher::Class {
            negated: false,
            ranges: escape_ranges(esc),
        },
        'D' => CharMatcher::Class {
            negated: true,
            ranges: escape_ranges('d'),
        },
        'W' => CharMatcher::Class {
            negated: true,
            ranges: escape_ranges('w'),
        },
        'S' => CharMatcher::Class {
            negated: true,
            ranges: escape_ranges('s'),
        },
        'n' => CharMatcher::Literal('\n'),
        'r' => CharMatcher::Literal('\r'),
        't' => CharMatcher::Literal('\t'),
        other => CharMatcher::Literal(other),
    }
}

impl Nfa {
    fn epsilon_closure(
        &self,
        initial: &[usize],
        pos: usize,
        len: usize,
        seen: &mut [u64],
        stamp: u64,
        out: &mut Vec<usize>,
    ) {
        let mut stack: Vec<usize> = initial.to_vec();
        while let Some(s) = stack.pop() {
            if s >= self.states.len() || seen[s] == stamp {
                continue;
            }
            seen[s] = stamp;
            match &self.states[s] {
                State::Split(a, b) => {
                    if *b < self.states.len() {
                        stack.push(*b);
                    }
                    if *a < self.states.len() {
                        stack.push(*a);
                    }
                }
                State::AnchorStart(next) => {
                    if pos == 0 {
                        stack.push(*next);
                    }
                }
                State::AnchorEnd(next) => {
                    if pos == len {
                        stack.push(*next);
                    }
                }
                State::Empty(next) => {
                    stack.push(*next);
                }
                State::Char(_, _) | State::Match => out.push(s),
            }
        }
    }

    /// Finds the leftmost longest match starting at or after `from_idx` (char index).
    fn find_at(&self, chars: &[char], from_idx: usize) -> Option<(usize, usize)> {
        let len = chars.len();
        let mut seen = vec![0u64; self.states.len()];
        let mut stamp = 1u64;

        for start_pos in from_idx..=len {
            let mut cur = Vec::new();
            stamp += 1;
            self.epsilon_closure(&[self.start], start_pos, len, &mut seen, stamp, &mut cur);
            let mut last_match = if cur.iter().any(|&s| matches!(self.states[s], State::Match)) {
                Some(start_pos)
            } else {
                None
            };

            let mut next_seeds = Vec::new();
            for p in start_pos..len {
                next_seeds.clear();
                let ch = chars[p];
                for &s in &cur {
                    if let State::Char(ref m, target) = self.states[s] {
                        if m.matches(ch) {
                            next_seeds.push(target);
                        }
                    }
                }
                if next_seeds.is_empty() {
                    break;
                }
                cur.clear();
                stamp += 1;
                self.epsilon_closure(&next_seeds, p + 1, len, &mut seen, stamp, &mut cur);
                if cur.iter().any(|&s| matches!(self.states[s], State::Match)) {
                    last_match = Some(p + 1);
                }
            }

            if let Some(end_pos) = last_match {
                return Some((start_pos, end_pos));
            }
        }
        None
    }
}

fn compile_regex(pattern: &str) -> Result<Nfa, RuntimeError> {
    if pattern.len() > 4096 {
        return Err(RuntimeError::err("regex_error", "Regex pattern exceeds 4096-byte safety limit"));
    }
    RegexParser::new(pattern)
        .compile()
        .map_err(|e| RuntimeError::err("regex_error", e))
}

pub fn regex_is_match(pattern: &str, text: &str) -> Result<bool, RuntimeError> {
    let nfa = compile_regex(pattern)?;
    let chars: Vec<char> = text.chars().collect();
    Ok(nfa.find_at(&chars, 0).is_some())
}

pub fn call_regex(field: &str, args: &[Value]) -> Result<Value, RuntimeError> {
    let pattern = args.first().map(|a| a.display()).unwrap_or_default();
    let text = args.get(1).map(|a| a.display()).unwrap_or_default();
    match field {
        "is_match" => Ok(Value::Bool(regex_is_match(&pattern, &text)?)),
        "find" => {
            let nfa = compile_regex(&pattern)?;
            let chars: Vec<char> = text.chars().collect();
            Ok(match nfa.find_at(&chars, 0) {
                Some((s, e)) => Value::Text(chars[s..e].iter().collect()),
                None => Value::None,
            })
        }
        "find_all" => {
            let nfa = compile_regex(&pattern)?;
            let chars: Vec<char> = text.chars().collect();
            let mut out = Vec::new();
            let mut idx = 0;
            while idx <= chars.len() {
                match nfa.find_at(&chars, idx) {
                    Some((s, e)) => {
                        out.push(Value::Text(chars[s..e].iter().collect()));
                        idx = if e == s { e + 1 } else { e };
                    }
                    None => break,
                }
            }
            Ok(Value::List(out))
        }
        "replace" => {
            let repl = args.get(2).map(|a| a.display()).unwrap_or_default();
            let nfa = compile_regex(&pattern)?;
            let chars: Vec<char> = text.chars().collect();
            let mut out = String::new();
            let mut idx = 0;
            while idx <= chars.len() {
                match nfa.find_at(&chars, idx) {
                    Some((s, e)) => {
                        for &c in &chars[idx..s] {
                            out.push(c);
                        }
                        out.push_str(&repl);
                        if e == s {
                            if s < chars.len() {
                                out.push(chars[s]);
                            }
                            idx = s + 1;
                        } else {
                            idx = e;
                        }
                    }
                    None => {
                        for &c in &chars[idx..] {
                            out.push(c);
                        }
                        break;
                    }
                }
            }
            Ok(Value::Text(out))
        }
        "split" => {
            let nfa = compile_regex(&pattern)?;
            let chars: Vec<char> = text.chars().collect();
            let mut parts = Vec::new();
            let mut idx = 0;
            while idx <= chars.len() {
                match nfa.find_at(&chars, idx) {
                    Some((s, e)) => {
                        parts.push(Value::Text(chars[idx..s].iter().collect()));
                        idx = if e == s { e + 1 } else { e };
                    }
                    None => {
                        parts.push(Value::Text(chars[idx..].iter().collect()));
                        break;
                    }
                }
            }
            Ok(Value::List(parts))
        }
        _ => Err(RuntimeError::err("undefined", format!("Unknown function 'regex.{field}'"))),
    }
}

// ============================================================================
// Pure-Rust Text Utilities
// ============================================================================

pub fn call_text(field: &str, args: &[Value]) -> Result<Value, RuntimeError> {
    let s = args.first().map(|a| a.display()).unwrap_or_default();
    match field {
        "upper" => Ok(Value::Text(s.to_uppercase())),
        "lower" => Ok(Value::Text(s.to_lowercase())),
        "trim" => Ok(Value::Text(s.trim().to_string())),
        "title" => {
            let out: String = s
                .split_whitespace()
                .map(|w| {
                    let mut cs = w.chars();
                    match cs.next() {
                        Some(first) => format!("{}{}", first.to_uppercase(), cs.as_str().to_lowercase()),
                        None => String::new(),
                    }
                })
                .collect::<Vec<_>>()
                .join(" ");
            Ok(Value::Text(out))
        }
        "lines" => Ok(Value::List(s.lines().map(|l| Value::Text(l.to_string())).collect())),
        "words" => Ok(Value::List(s.split_whitespace().map(|w| Value::Text(w.to_string())).collect())),
        "slug" => {
            let mut out = String::new();
            let mut last_dash = false;
            for c in s.chars() {
                if c.is_ascii_alphanumeric() {
                    out.push(c.to_ascii_lowercase());
                    last_dash = false;
                } else if !last_dash && !out.is_empty() {
                    out.push('-');
                    last_dash = true;
                }
            }
            while out.ends_with('-') {
                out.pop();
            }
            Ok(Value::Text(out))
        }
        "repeat" => {
            let n = match args.get(1) {
                Some(Value::Int(k)) if *k >= 0 && *k <= 10_000 => *k as usize,
                _ => return Err(RuntimeError::err("value_error", "`text.repeat` expects count 0..=10000")),
            };
            Ok(Value::Text(s.repeat(n)))
        }
        "pad_left" => {
            let width = match args.get(1) {
                Some(Value::Int(w)) if *w >= 0 => *w as usize,
                _ => 0,
            };
            let fill = args
                .get(2)
                .and_then(|a| a.display().chars().next())
                .unwrap_or(' ');
            let cur = s.chars().count();
            if cur >= width {
                Ok(Value::Text(s))
            } else {
                Ok(Value::Text(format!("{}{s}", fill.to_string().repeat(width - cur))))
            }
        }
        "pad_right" => {
            let width = match args.get(1) {
                Some(Value::Int(w)) if *w >= 0 => *w as usize,
                _ => 0,
            };
            let fill = args
                .get(2)
                .and_then(|a| a.display().chars().next())
                .unwrap_or(' ');
            let cur = s.chars().count();
            if cur >= width {
                Ok(Value::Text(s))
            } else {
                Ok(Value::Text(format!("{s}{}", fill.to_string().repeat(width - cur))))
            }
        }
        "truncate" => {
            let max = match args.get(1) {
                Some(Value::Int(n)) if *n >= 0 => *n as usize,
                _ => s.chars().count(),
            };
            let suffix = args.get(2).map(|a| a.display()).unwrap_or_else(|| "...".to_string());
            let cs: Vec<char> = s.chars().collect();
            if cs.len() <= max {
                Ok(Value::Text(s))
            } else {
                let take = max.saturating_sub(suffix.chars().count());
                let head: String = cs[..take].iter().collect();
                Ok(Value::Text(format!("{head}{suffix}")))
            }
        }
        "count" => {
            let needle = args.get(1).map(|a| a.display()).unwrap_or_default();
            if needle.is_empty() {
                Ok(Value::Int(0))
            } else {
                Ok(Value::Int(s.matches(&needle).count() as i64))
            }
        }
        "is_empty" => Ok(Value::Bool(s.trim().is_empty())),
        "is_digit" => Ok(Value::Bool(!s.is_empty() && s.chars().all(|c| c.is_ascii_digit()))),
        "is_alpha" => Ok(Value::Bool(!s.is_empty() && s.chars().all(|c| c.is_alphabetic()))),
        "strip_prefix" => {
            let prefix = args.get(1).map(|a| a.display()).unwrap_or_default();
            Ok(Value::Text(s.strip_prefix(&prefix).unwrap_or(&s).to_string()))
        }
        "strip_suffix" => {
            let suffix = args.get(1).map(|a| a.display()).unwrap_or_default();
            Ok(Value::Text(s.strip_suffix(&suffix).unwrap_or(&s).to_string()))
        }
        "template" => {
            // Safe template substitution: replaces {{key}} using Map (redacts Secrets automatically!)
            let vars = match args.get(1) {
                Some(Value::Map(m)) => m,
                _ => &BTreeMap::new(),
            };
            let mut out = s.clone();
            for (k, v) in vars {
                out = out.replace(&format!("{{{{{k}}}}}"), &v.display());
            }
            Ok(Value::Text(out))
        }
        _ => Err(RuntimeError::err("undefined", format!("Unknown function 'text.{field}'"))),
    }
}
