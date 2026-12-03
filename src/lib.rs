//! PCRE2-compatible regular expressions in pure Rust.
//!
//! Patterns are written in PCRE2's syntax and matched as PCRE2 matches them without its UTF option,
//! which is how PHP's `preg_*` functions run a pattern without the `/u` modifier: over the bytes of
//! the subject. `.`, `\w`, `\d`, `\s` and case folding are ASCII-only, counted repeats count bytes,
//! and offsets are byte offsets. The matcher backtracks, as PCRE2's does, so it supports what an
//! automaton can't: lookahead and lookbehind, backreferences, atomic groups and possessive
//! quantifiers.
//!
//! ```
//! use pcre_rs::Regex;
//!
//! let status = Regex::new(r"(?<![\d.])([245])\.(\d{1,3})\.(\d{1,3})(?!\d|\.\d)").unwrap();
//! let found = status.captures(b"host 10.5.1.1 said 550 5.1.1 user unknown").unwrap().unwrap();
//! assert_eq!(found.get(0).unwrap().as_bytes(), b"5.1.1");
//! ```
//!
//! What PCRE2 can do that this crate can't yet, it refuses when compiling: recursion and subroutine
//! calls, conditional groups, branch reset groups, backtracking control verbs, callouts, Unicode
//! properties and the UTF mode itself.

mod compile;
mod exec;
mod parse;
mod possess;
mod set;
mod study;

use std::sync::Arc;

use compile::{Anchor, Program, UNSET};
use exec::Search;
use parse::Flags;

/// PCRE2's default match limit: how many backtracking steps one search may take.
pub const DEFAULT_MATCH_LIMIT: u64 = 10_000_000;

/// A pattern that could not be compiled, or a search that stopped at the match limit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    message: String,
    offset: Option<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The pattern is not valid, or uses what this crate does not support.
    Compile,
    /// The search took more steps than the match limit allows.
    MatchLimit,
}

impl Error {
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// The byte offset in the pattern where compiling failed.
    pub fn offset(&self) -> Option<usize> {
        self.offset
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.kind, self.offset) {
            (ErrorKind::Compile, Some(offset)) => write!(
                formatter,
                "error compiling pattern at offset {offset}: {}",
                self.message
            ),
            _ => formatter.write_str(&self.message),
        }
    }
}

impl std::error::Error for Error {}

fn limit_exceeded() -> Error {
    Error {
        kind: ErrorKind::MatchLimit,
        message: "match limit exceeded".to_owned(),
        offset: None,
    }
}

/// Options a pattern is compiled with, as PCRE2's compile options (and PHP's modifiers) name them.
#[derive(Clone, Debug)]
pub struct RegexBuilder {
    flags: Flags,
    match_limit: u64,
}

impl Default for RegexBuilder {
    fn default() -> RegexBuilder {
        RegexBuilder::new()
    }
}

impl RegexBuilder {
    pub fn new() -> RegexBuilder {
        RegexBuilder {
            flags: Flags::default(),
            match_limit: DEFAULT_MATCH_LIMIT,
        }
    }

    /// `PCRE2_CASELESS`, PHP's `/i`: ASCII letters match either case.
    pub fn caseless(&mut self, yes: bool) -> &mut RegexBuilder {
        self.flags.caseless = yes;
        self
    }

    /// `PCRE2_MULTILINE`, PHP's `/m`: `^` and `$` also match at line breaks.
    pub fn multi_line(&mut self, yes: bool) -> &mut RegexBuilder {
        self.flags.multiline = yes;
        self
    }

    /// `PCRE2_DOTALL`, PHP's `/s`: `.` also matches a line feed.
    pub fn dotall(&mut self, yes: bool) -> &mut RegexBuilder {
        self.flags.dotall = yes;
        self
    }

    /// `PCRE2_EXTENDED`, PHP's `/x`: white space and `#` comments in the pattern are ignored.
    pub fn extended(&mut self, yes: bool) -> &mut RegexBuilder {
        self.flags.extended = yes;
        self
    }

    /// `PCRE2_EXTENDED_MORE`, PHP's `/xx`: also spaces and tabs inside character classes.
    pub fn extended_more(&mut self, yes: bool) -> &mut RegexBuilder {
        self.flags.extended = yes;
        self.flags.extended_more = yes;
        self
    }

    /// `PCRE2_UNGREEDY`, PHP's `/U`: quantifiers are lazy unless followed by `?`.
    pub fn ungreedy(&mut self, yes: bool) -> &mut RegexBuilder {
        self.flags.ungreedy = yes;
        self
    }

    /// `PCRE2_DOLLAR_ENDONLY`, PHP's `/D`: `$` matches only at the very end, not before a final
    /// newline.
    pub fn dollar_endonly(&mut self, yes: bool) -> &mut RegexBuilder {
        self.flags.dollar_endonly = yes;
        self
    }

    /// `PCRE2_NO_AUTO_CAPTURE`, PHP's `/n`: plain parentheses don't capture; named groups still do.
    pub fn no_auto_capture(&mut self, yes: bool) -> &mut RegexBuilder {
        self.flags.no_auto_capture = yes;
        self
    }

    /// How many backtracking steps one search may take before it stops with
    /// [`ErrorKind::MatchLimit`]; [`DEFAULT_MATCH_LIMIT`] by default.
    pub fn match_limit(&mut self, steps: u64) -> &mut RegexBuilder {
        self.match_limit = steps;
        self
    }

    pub fn build(&self, pattern: &str) -> Result<Regex, Error> {
        let compile_error = |error: parse::ParseError| Error {
            kind: ErrorKind::Compile,
            message: error.message,
            offset: Some(error.offset),
        };
        let parsed = parse::parse(pattern, self.flags).map_err(compile_error)?;
        let program = compile::compile(&parsed.node, parsed.captures).map_err(compile_error)?;
        let mut names = vec![None; parsed.captures + 1];
        for (name, index) in &parsed.names {
            names[*index] = Some(name.clone());
        }
        Ok(Regex {
            pattern: pattern.to_owned(),
            program: Arc::new(program),
            names: Arc::from(names),
            match_limit: self.match_limit,
        })
    }
}

/// A compiled pattern.
#[derive(Clone, Debug)]
pub struct Regex {
    pattern: String,
    program: Arc<Program>,
    names: Arc<[Option<String>]>,
    match_limit: u64,
}

/// Where a pattern or one of its groups matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Match<'s> {
    subject: &'s [u8],
    start: usize,
    end: usize,
}

impl<'s> Match<'s> {
    pub fn start(&self) -> usize {
        self.start
    }

    pub fn end(&self) -> usize {
        self.end
    }

    pub fn range(&self) -> std::ops::Range<usize> {
        self.start..self.end
    }

    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }

    pub fn as_bytes(&self) -> &'s [u8] {
        &self.subject[self.start..self.end]
    }
}

/// A match and what each of the pattern's groups captured in it.
#[derive(Clone, Debug)]
pub struct Captures<'s> {
    subject: &'s [u8],
    slots: Vec<usize>,
    names: Arc<[Option<String>]>,
}

impl<'s> Captures<'s> {
    /// Group `index`'s match (0 is the whole match); None when it did not take part.
    pub fn get(&self, index: usize) -> Option<Match<'s>> {
        let (start, end) = (*self.slots.get(2 * index)?, *self.slots.get(2 * index + 1)?);
        (start != UNSET && end != UNSET).then_some(Match {
            subject: self.subject,
            start,
            end,
        })
    }

    /// The named group's match.
    pub fn name(&self, name: &str) -> Option<Match<'s>> {
        let index = self
            .names
            .iter()
            .position(|known| known.as_deref() == Some(name))?;
        self.get(index)
    }

    /// The number of groups, the whole match included.
    pub fn len(&self) -> usize {
        self.slots.len() / 2
    }

    pub fn is_empty(&self) -> bool {
        false
    }
}

impl Regex {
    pub fn new(pattern: &str) -> Result<Regex, Error> {
        RegexBuilder::new().build(pattern)
    }

    pub fn as_str(&self) -> &str {
        &self.pattern
    }

    /// The number of groups, the whole match included.
    pub fn captures_len(&self) -> usize {
        self.names.len()
    }

    /// Each group's name, by its number; None for group 0 and groups without one.
    pub fn capture_names(&self) -> &[Option<String>] {
        &self.names
    }

    pub fn is_match(&self, subject: &[u8]) -> Result<bool, Error> {
        self.is_match_at(subject, 0)
    }

    pub fn is_match_at(&self, subject: &[u8], start: usize) -> Result<bool, Error> {
        Ok(self.search(subject, start, false, false)?.is_some())
    }

    pub fn find<'s>(&self, subject: &'s [u8]) -> Result<Option<Match<'s>>, Error> {
        self.find_at(subject, 0)
    }

    /// The first match at or after `start`. What lies before `start` is still the subject: a
    /// lookbehind sees it and `^` is the start of the subject, not of the search (`\G` is).
    pub fn find_at<'s>(&self, subject: &'s [u8], start: usize) -> Result<Option<Match<'s>>, Error> {
        Ok(self
            .search(subject, start, false, false)?
            .map(|slots| Match {
                subject,
                start: slots[0],
                end: slots[1],
            }))
    }

    pub fn captures<'s>(&self, subject: &'s [u8]) -> Result<Option<Captures<'s>>, Error> {
        self.captures_at(subject, 0)
    }

    pub fn captures_at<'s>(
        &self,
        subject: &'s [u8],
        start: usize,
    ) -> Result<Option<Captures<'s>>, Error> {
        Ok(self
            .search(subject, start, false, false)?
            .map(|slots| Captures {
                subject,
                slots,
                names: Arc::clone(&self.names),
            }))
    }

    /// Every match, as PHP's `preg_match_all` finds them: each search starts where the last match
    /// ended, and after an empty match it first tries for a non-empty one at the same place, then
    /// moves one byte on. A search that reaches the match limit yields its error and ends the
    /// iteration.
    pub fn find_iter<'r, 's>(&'r self, subject: &'s [u8]) -> Matches<'r, 's> {
        Matches(self.captures_iter(subject))
    }

    pub fn captures_iter<'r, 's>(&'r self, subject: &'s [u8]) -> CaptureMatches<'r, 's> {
        CaptureMatches {
            regex: self,
            subject,
            offset: 0,
            after_empty: false,
            done: false,
        }
    }

    /// The first match from `start`: its slots. `anchored` tries `start` only; `not_empty_at_start`
    /// refuses an empty match there (PCRE2_ANCHORED and PCRE2_NOTEMPTY_ATSTART).
    fn search(
        &self,
        subject: &[u8],
        start: usize,
        anchored: bool,
        not_empty_at_start: bool,
    ) -> Result<Option<Vec<usize>>, Error> {
        if start > subject.len() {
            return Ok(None);
        }
        let program = &self.program;
        if program
            .required
            .is_some_and(|byte| !subject[start..].contains(&byte))
        {
            return Ok(None);
        }
        let mut search = Search::new(
            program,
            subject,
            start,
            not_empty_at_start,
            self.match_limit,
        );
        // Per top-level branch: the last start it can be skipped at (`compile::Branch`).
        let mut skip_until: Vec<Option<usize>> = vec![None; program.branches.len()];
        let mut attempt = |position: usize| -> Result<Option<Vec<usize>>, Error> {
            if subject.len() - position < program.min_length {
                // Too little left for PCRE2 to try, and less at every later start.
                return Ok(None);
            }
            for (branch, until) in skip_until.iter_mut().enumerate() {
                if until.is_some_and(|until| position <= until) {
                    continue;
                }
                if search
                    .attempt(position, branch)
                    .map_err(|_| limit_exceeded())?
                    .is_some()
                {
                    return Ok(Some(search.slots.clone()));
                }
                if let Some(end) = search.leading_end {
                    *until = Some(end);
                }
            }
            Ok(None)
        };
        match program.anchor {
            Anchor::SubjectStart => return if start == 0 { attempt(0) } else { Ok(None) },
            Anchor::SearchStart => return attempt(start),
            Anchor::None if anchored => return attempt(start),
            Anchor::None => {}
        }
        let mut position = start;
        loop {
            if let Some(bytes) = &program.start_bytes {
                // A match must start with one of these: skip to the next.
                match subject[position..]
                    .iter()
                    .position(|byte| bytes.contains(*byte))
                {
                    Some(offset) => position += offset,
                    None => return Ok(None),
                }
            }
            if subject.len() - position < program.min_length {
                return Ok(None);
            }
            if let Some(found) = attempt(position)? {
                return Ok(Some(found));
            }
            if position == subject.len() {
                return Ok(None);
            }
            position += 1;
        }
    }
}

/// The iterator of [`Regex::captures_iter`].
pub struct CaptureMatches<'r, 's> {
    regex: &'r Regex,
    subject: &'s [u8],
    offset: usize,
    /// The last match was empty: try at the same offset for a non-empty one first.
    after_empty: bool,
    done: bool,
}

impl<'s> Iterator for CaptureMatches<'_, 's> {
    type Item = Result<Captures<'s>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.done {
                return None;
            }
            match self.regex.search(
                self.subject,
                self.offset,
                self.after_empty,
                self.after_empty,
            ) {
                Err(error) => {
                    self.done = true;
                    return Some(Err(error));
                }
                Ok(Some(slots)) => {
                    let (start, end) = (slots[0], slots[1]);
                    self.offset = end;
                    self.after_empty = start == end;
                    return Some(Ok(Captures {
                        subject: self.subject,
                        slots,
                        names: Arc::clone(&self.regex.names),
                    }));
                }
                Ok(None) if self.after_empty && self.offset < self.subject.len() => {
                    self.offset += 1;
                    self.after_empty = false;
                }
                Ok(None) => self.done = true,
            }
        }
    }
}

/// The iterator of [`Regex::find_iter`].
pub struct Matches<'r, 's>(CaptureMatches<'r, 's>);

impl<'s> Iterator for Matches<'_, 's> {
    type Item = Result<Match<'s>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        self.0
            .next()
            .map(|found| found.map(|captures| captures.get(0).expect("the whole match")))
    }
}
