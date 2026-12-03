//! A pattern's text, read as PCRE2 reads it without the UTF option: every byte of the pattern is
//! one character, and options set inline are resolved into the nodes they apply to.

use crate::set::ByteSet;

/// A position a zero-width assertion checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Assertion {
    /// `\A`, and `^` without multiline: the start of the subject.
    SubjectStart,
    /// `\z`, and `$` with dollar-end-only: the end of the subject.
    SubjectEnd,
    /// `\Z`, and `$`: the end of the subject, or before a newline that ends it.
    SubjectEndOrFinalNewline,
    /// `^` with multiline: the start of the subject or after a newline, not one that ends it.
    LineStart,
    /// `$` with multiline: the end of the subject or before a newline.
    LineEnd,
    WordBoundary,
    NotWordBoundary,
    /// `\G`: where the search started.
    SearchStart,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RepeatKind {
    Greedy,
    Lazy,
    Possessive,
}

/// A character type, as PCRE2 compiles it (OP_DIGIT and the like).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CharType {
    NotDigit,
    Digit,
    NotSpace,
    Space,
    NotWord,
    Word,
    /// `.` (and `\N`): any byte but a line feed.
    Any,
    /// `.` with dotall: any byte.
    AllAny,
    NotHorizontalSpace,
    HorizontalSpace,
    NotVerticalSpace,
    VerticalSpace,
}

/// How PCRE2 compiles a one-byte item: which of its opcodes it becomes, which decides how its
/// auto-possessification compares it with others (`possess`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Form {
    /// A caseless letter, or a class of a letter and its other case (`[aA]`): OP_CHARI.
    CharCaseless(u8),
    /// A class of one byte left out, `[^x]`: OP_NOT, or OP_NOTI when caseless.
    Not(u8),
    NotCaseless(u8),
    Type(CharType),
    /// Any other class: OP_CLASS.
    Class,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Node {
    Empty,
    /// One byte, exactly: a character, or a class of one (`[x]`).
    Byte(u8),
    /// One byte of the set, in PCRE2's form.
    Set(ByteSet, Form),
    /// `\R`: a line break, CR LF or one of LF, VT, FF, CR, NEL, never split (PCRE2's OP_ANYNL).
    Newline,
    Assert(Assertion),
    /// A group: capturing (its number) or not.
    Group(Option<usize>, Box<Node>),
    Concat(Vec<Node>),
    Alternate(Vec<Node>),
    Repeat {
        node: Box<Node>,
        min: u32,
        max: Option<u32>,
        kind: RepeatKind,
    },
    Atomic(Box<Node>),
    Look {
        behind: bool,
        negate: bool,
        node: Box<Node>,
    },
    /// The text a group captured, again: the group's number, and whether case is ignored.
    Backref {
        group: usize,
        caseless: bool,
    },
    /// `\K`: the match is reported as starting here.
    Keep,
    /// Copies of a group, each optional and tried only once the one before matched: how PCRE2
    /// compiles the optional part of a counted repeat, `(?:G(?:G(?:G)?)?)?` for `G{0,3}`
    /// (`possess::expand`). A list, so a count in the thousands doesn't nest thousands deep.
    /// Greedy or lazy; only expanding makes it.
    Optional {
        copies: Vec<Node>,
        kind: RepeatKind,
    },
}

/// A pattern that can't be compiled: where, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParseError {
    pub(crate) offset: usize,
    pub(crate) message: String,
}

/// The options a pattern starts with, and those `(?…)` sets inside it.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Flags {
    pub(crate) caseless: bool,
    pub(crate) multiline: bool,
    pub(crate) dotall: bool,
    pub(crate) extended: bool,
    pub(crate) extended_more: bool,
    pub(crate) ungreedy: bool,
    pub(crate) no_auto_capture: bool,
    pub(crate) dollar_endonly: bool,
}

pub(crate) struct Parsed {
    pub(crate) node: Node,
    pub(crate) captures: usize,
    pub(crate) names: Vec<(String, usize)>,
}

/// The largest repeat count PCRE2 accepts.
const MAX_REPEAT: u32 = 65_535;
const MAX_NAME_LENGTH: usize = 32;

enum BackrefTarget {
    Number(usize),
    Name(String),
}

enum Escape {
    Byte(u8),
    Set(ByteSet, CharType),
    Node(Node),
    Backref(BackrefTarget),
    /// `\Q`: what follows is literal, up to `\E`.
    Quote,
    /// `\E` with no `\Q` open: nothing.
    EndQuote,
}

/// What a group's opening says.
enum Opening {
    /// A group, whose body comes next.
    Body(GroupKind),
    /// An item whole, `(?P=name)`.
    Item(Node),
    /// No item: an option setting such as `(?i)`.
    Nothing,
}

enum GroupKind {
    Capture(usize),
    NonCapture,
    Atomic,
    Look { behind: bool, negate: bool },
}

struct Parser<'p> {
    pattern: &'p [u8],
    position: usize,
    flags: Flags,
    captures: usize,
    names: Vec<(String, usize)>,
    /// Backreferences to resolve once every group is known: where, the target, and the node's slot.
    references: Vec<(usize, BackrefTarget, bool)>,
    /// How many groups the parser is inside.
    depth: usize,
}

/// How deep groups can nest: PCRE2's default limit, which PHP keeps.
const NESTING_LIMIT: usize = 250;

pub(crate) fn parse(pattern: &str, flags: Flags) -> Result<Parsed, ParseError> {
    let mut parser = Parser {
        pattern: pattern.as_bytes(),
        position: 0,
        flags,
        captures: 0,
        names: Vec::new(),
        references: Vec::new(),
        depth: 0,
    };
    let mut node = parser.alternation()?;
    if parser.position < parser.pattern.len() {
        return Err(parser.error("unmatched closing parenthesis"));
    }
    parser.resolve(&mut node)?;
    Ok(Parsed {
        node,
        captures: parser.captures,
        names: parser.names,
    })
}

fn is_name_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

impl Parser<'_> {
    fn error(&self, message: impl Into<String>) -> ParseError {
        ParseError {
            offset: self.position,
            message: message.into(),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.pattern.get(self.position).copied()
    }

    fn peek_at(&self, ahead: usize) -> Option<u8> {
        self.pattern.get(self.position + ahead).copied()
    }

    fn eat(&mut self, byte: u8) -> bool {
        if self.peek() == Some(byte) {
            self.position += 1;
            return true;
        }
        false
    }

    fn rest_starts_with(&self, text: &[u8]) -> bool {
        self.pattern[self.position..].starts_with(text)
    }

    /// Skip white space and `#` comments in extended mode, and `(?#…)` comments in any mode.
    fn skip_ignored(&mut self) -> Result<(), ParseError> {
        loop {
            if self.flags.extended {
                match self.peek() {
                    Some(b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') => {
                        self.position += 1;
                        continue;
                    }
                    Some(b'#') => {
                        while let Some(byte) = self.peek() {
                            self.position += 1;
                            if byte == b'\n' {
                                break;
                            }
                        }
                        continue;
                    }
                    _ => {}
                }
            }
            if self.rest_starts_with(b"(?#") {
                let start = self.position;
                match self.pattern[self.position..]
                    .iter()
                    .position(|&byte| byte == b')')
                {
                    Some(end) => self.position += end + 1,
                    None => {
                        self.position = start;
                        return Err(self.error("missing ) after (?# comment"));
                    }
                }
                continue;
            }
            return Ok(());
        }
    }

    fn alternation(&mut self) -> Result<Node, ParseError> {
        let mut branches = vec![self.concat()?];
        while self.eat(b'|') {
            branches.push(self.concat()?);
        }
        Ok(if branches.len() == 1 {
            branches.pop().expect("a branch")
        } else {
            Node::Alternate(branches)
        })
    }

    fn concat(&mut self) -> Result<Node, ParseError> {
        let mut items: Vec<Node> = Vec::new();
        loop {
            self.skip_ignored()?;
            match self.peek() {
                None | Some(b'|' | b')') => break,
                Some(b'*' | b'+' | b'?') => {
                    return Err(self.error("quantifier does not follow a repeatable item"));
                }
                Some(b'{') if self.quantifier_ahead() => {
                    return Err(self.error("quantifier does not follow a repeatable item"));
                }
                _ => {}
            }
            // A group straight from here: groups nest, and `atom` holds more on the stack.
            let atoms = if self.eat(b'(') {
                self.group()?.into_iter().collect()
            } else {
                self.atom()?
            };
            let Some(mut last) = atoms.last().cloned() else {
                continue;
            };
            let count = atoms.len();
            items.extend(atoms.into_iter().take(count - 1));
            self.skip_ignored()?;
            if let Some((min, max, kind)) = self.quantifier()? {
                last = repeat(last, min, max, kind);
                self.skip_ignored()?;
                if matches!(self.peek(), Some(b'*' | b'+' | b'?'))
                    || (self.peek() == Some(b'{') && self.quantifier_ahead())
                {
                    return Err(self.error("quantifier does not follow a repeatable item"));
                }
            }
            items.push(last);
        }
        Ok(match items.len() {
            0 => Node::Empty,
            1 => items.pop().expect("an item"),
            _ => Node::Concat(items),
        })
    }

    /// Whether the `{` here opens a quantifier: `{n}`, `{n,}`, `{n,m}` or `{,m}`.
    fn quantifier_ahead(&self) -> bool {
        let rest = &self.pattern[self.position..];
        let Some(inner) = rest.strip_prefix(b"{") else {
            return false;
        };
        let Some(close) = inner.iter().position(|&byte| byte == b'}') else {
            return false;
        };
        let inner = &inner[..close];
        let (low, high) = match inner.iter().position(|&byte| byte == b',') {
            Some(comma) => (&inner[..comma], Some(&inner[comma + 1..])),
            None => (inner, None),
        };
        let digits = |text: &[u8]| text.iter().all(u8::is_ascii_digit);
        match high {
            None => !low.is_empty() && digits(low),
            Some(high) => digits(low) && digits(high) && (!low.is_empty() || !high.is_empty()),
        }
    }

    fn number(&mut self) -> Result<Option<u32>, ParseError> {
        let start = self.position;
        while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            self.position += 1;
        }
        if start == self.position {
            return Ok(None);
        }
        let text = std::str::from_utf8(&self.pattern[start..self.position]).expect("digits");
        match text.parse::<u32>() {
            Ok(value) if value <= MAX_REPEAT => Ok(Some(value)),
            _ => {
                self.position = start;
                Err(self.error("number too big in {} quantifier"))
            }
        }
    }

    fn quantifier(&mut self) -> Result<Option<(u32, Option<u32>, RepeatKind)>, ParseError> {
        let (min, max) = match self.peek() {
            Some(b'*') => {
                self.position += 1;
                (0, None)
            }
            Some(b'+') => {
                self.position += 1;
                (1, None)
            }
            Some(b'?') => {
                self.position += 1;
                (0, Some(1))
            }
            Some(b'{') if self.quantifier_ahead() => {
                self.position += 1;
                let min = self.number()?;
                let max = if self.eat(b',') { self.number()? } else { min };
                self.position += 1; // '}'
                let min = min.unwrap_or(0);
                if max.is_some_and(|max| max < min) {
                    return Err(self.error("numbers out of order in {} quantifier"));
                }
                (min, max)
            }
            _ => return Ok(None),
        };
        let kind = if self.eat(b'+') {
            RepeatKind::Possessive
        } else if self.eat(b'?') {
            if self.flags.ungreedy {
                RepeatKind::Greedy
            } else {
                RepeatKind::Lazy
            }
        } else if self.flags.ungreedy {
            RepeatKind::Lazy
        } else {
            RepeatKind::Greedy
        };
        Ok(Some((min, max, kind)))
    }

    /// The next item: usually one node; several for `\Q…\E` (a quantifier takes the last), none for
    /// an option setting.
    fn atom(&mut self) -> Result<Vec<Node>, ParseError> {
        let byte = self.peek().expect("an item");
        match byte {
            b'(' => {
                self.position += 1;
                Ok(self.group()?.into_iter().collect())
            }
            b'[' => {
                self.position += 1;
                Ok(vec![self.class()?])
            }
            b'.' => {
                self.position += 1;
                Ok(vec![if self.flags.dotall {
                    Node::Set(ByteSet::FULL, Form::Type(CharType::AllAny))
                } else {
                    Node::Set(ByteSet::single(b'\n').negated(), Form::Type(CharType::Any))
                }])
            }
            b'^' => {
                self.position += 1;
                Ok(vec![Node::Assert(if self.flags.multiline {
                    Assertion::LineStart
                } else {
                    Assertion::SubjectStart
                })])
            }
            b'$' => {
                self.position += 1;
                let assertion = if self.flags.multiline {
                    Assertion::LineEnd
                } else if self.flags.dollar_endonly {
                    Assertion::SubjectEnd
                } else {
                    Assertion::SubjectEndOrFinalNewline
                };
                Ok(vec![Node::Assert(assertion)])
            }
            b'\\' => {
                self.position += 1;
                match self.escape(false)? {
                    Escape::Byte(byte) => Ok(vec![self.literal(byte)]),
                    Escape::Set(set, kind) => Ok(vec![Node::Set(set, Form::Type(kind))]),
                    Escape::Node(node) => Ok(vec![node]),
                    Escape::Backref(target) => {
                        let caseless = self.flags.caseless;
                        self.references.push((self.position, target, caseless));
                        // Resolved once every group is known (`resolve`).
                        Ok(vec![Node::Backref {
                            group: usize::MAX - (self.references.len() - 1),
                            caseless,
                        }])
                    }
                    Escape::Quote => {
                        let mut items = Vec::new();
                        while self.position < self.pattern.len() && !self.rest_starts_with(b"\\E") {
                            let byte = self.pattern[self.position];
                            self.position += 1;
                            items.push(self.literal(byte));
                        }
                        self.position = (self.position + 2).min(self.pattern.len());
                        Ok(items)
                    }
                    Escape::EndQuote => Ok(Vec::new()),
                }
            }
            _ => {
                self.position += 1;
                Ok(vec![self.literal(byte)])
            }
        }
    }

    fn literal(&self, byte: u8) -> Node {
        if self.flags.caseless && byte.is_ascii_alphabetic() {
            let mut set = ByteSet::single(byte);
            set.fold_ascii_case();
            Node::Set(set, Form::CharCaseless(byte))
        } else {
            Node::Byte(byte)
        }
    }

    fn name(&mut self, terminator: u8) -> Result<String, ParseError> {
        let start = self.position;
        if !self.peek().is_some_and(is_name_start) {
            return Err(self.error("subpattern name expected"));
        }
        while self
            .peek()
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            self.position += 1;
        }
        let name = String::from_utf8(self.pattern[start..self.position].to_vec()).expect("ASCII");
        if name.len() > MAX_NAME_LENGTH {
            return Err(self.error("subpattern name is too long (maximum 32 code units)"));
        }
        if !self.eat(terminator) {
            return Err(self.error(format!(
                "syntax error in subpattern name (missing terminator?): expected {:?}",
                terminator as char
            )));
        }
        Ok(name)
    }

    fn unsupported(&self, what: &str) -> ParseError {
        self.error(format!("{what} is not supported"))
    }

    /// After `(`: a group, or nothing for an option setting or a comment.
    ///
    /// Groups nest as deep as the pattern does: reading what the opening says returns before the
    /// body is read, so a level of nesting keeps only this small frame on the stack.
    fn group(&mut self) -> Result<Option<Node>, ParseError> {
        let saved = self.flags;
        let kind = match self.opening()? {
            Opening::Body(kind) => kind,
            Opening::Item(node) => return Ok(Some(node)),
            Opening::Nothing => return Ok(None),
        };
        let body = Box::new(self.group_body(saved)?);
        Ok(Some(match kind {
            GroupKind::Capture(index) => Node::Group(Some(index), body),
            GroupKind::NonCapture => Node::Group(None, body),
            GroupKind::Atomic => Node::Atomic(body),
            GroupKind::Look { behind, negate } => Node::Look {
                behind,
                negate,
                node: body,
            },
        }))
    }

    /// What follows `(`, up to where the group's body starts.
    fn opening(&mut self) -> Result<Opening, ParseError> {
        if self.eat(b'?') {
            let kind = match self.peek() {
                Some(b':') => {
                    self.position += 1;
                    GroupKind::NonCapture
                }
                Some(b'>') => {
                    self.position += 1;
                    GroupKind::Atomic
                }
                Some(b'=' | b'!') => {
                    let negate = self.peek() == Some(b'!');
                    self.position += 1;
                    GroupKind::Look {
                        behind: false,
                        negate,
                    }
                }
                Some(b'<') if matches!(self.peek_at(1), Some(b'=' | b'!')) => {
                    let negate = self.peek_at(1) == Some(b'!');
                    self.position += 2;
                    GroupKind::Look {
                        behind: true,
                        negate,
                    }
                }
                Some(b'<') => {
                    self.position += 1;
                    self.named_group(b'>')?
                }
                Some(b'\'') => {
                    self.position += 1;
                    self.named_group(b'\'')?
                }
                Some(b'P') => match self.peek_at(1) {
                    Some(b'<') => {
                        self.position += 2;
                        self.named_group(b'>')?
                    }
                    Some(b'=') => {
                        self.position += 2;
                        let name = self.name(b')')?;
                        let caseless = self.flags.caseless;
                        self.references
                            .push((self.position, BackrefTarget::Name(name), caseless));
                        return Ok(Opening::Item(Node::Backref {
                            group: usize::MAX - (self.references.len() - 1),
                            caseless,
                        }));
                    }
                    _ => return Err(self.unsupported("a recursion or subroutine call (?P>…)")),
                },
                Some(b'|') => return Err(self.unsupported("a branch reset group (?|…)")),
                Some(b'(') => return Err(self.unsupported("a conditional group (?(…)…)")),
                Some(b'R' | b'&' | b'+' | b'0'..=b'9') => {
                    return Err(self.unsupported("a recursion or subroutine call"));
                }
                Some(b'-') if self.peek_at(1).is_some_and(|byte| byte.is_ascii_digit()) => {
                    return Err(self.unsupported("a recursion or subroutine call"));
                }
                Some(b'C') => return Err(self.unsupported("a callout (?C…)")),
                _ => return self.option_setting(),
            };
            Ok(Opening::Body(kind))
        } else if self.peek() == Some(b'*') {
            Err(self.unsupported("a backtracking control verb or start-of-pattern option (*…)"))
        } else if self.flags.no_auto_capture {
            Ok(Opening::Body(GroupKind::NonCapture))
        } else {
            self.captures += 1;
            Ok(Opening::Body(GroupKind::Capture(self.captures)))
        }
    }

    fn named_group(&mut self, terminator: u8) -> Result<GroupKind, ParseError> {
        let name = self.name(terminator)?;
        if self.names.iter().any(|(known, _)| *known == name) {
            return Err(
                self.error("two named subpatterns have the same name (PCRE2_DUPNAMES not set)")
            );
        }
        self.captures += 1;
        let index = self.captures;
        self.names.push((name, index));
        Ok(GroupKind::Capture(index))
    }

    /// The alternatives of a group up to its `)`, after which the options are what they were.
    fn group_body(&mut self, saved: Flags) -> Result<Node, ParseError> {
        if self.depth == NESTING_LIMIT {
            return Err(self.error("parentheses are too deeply nested"));
        }
        self.depth += 1;
        let node = self.alternation();
        self.depth -= 1;
        let node = node?;
        if !self.eat(b')') {
            return Err(self.error("missing closing parenthesis"));
        }
        self.flags = saved;
        Ok(node)
    }

    /// `(?imnsxU-imnsxU)`, `(?^…)`, or `(?…:…)`, a group with those options.
    fn option_setting(&mut self) -> Result<Opening, ParseError> {
        let mut flags = self.flags;
        let mut unset = false;
        if self.eat(b'^') {
            flags.caseless = false;
            flags.multiline = false;
            flags.no_auto_capture = false;
            flags.dotall = false;
            flags.extended = false;
            flags.extended_more = false;
        }
        loop {
            let Some(byte) = self.peek() else {
                return Err(self.error("missing closing parenthesis"));
            };
            self.position += 1;
            match byte {
                b'-' if !unset => unset = true,
                b'i' => flags.caseless = !unset,
                b'm' => flags.multiline = !unset,
                b'n' => flags.no_auto_capture = !unset,
                b's' => flags.dotall = !unset,
                b'U' => flags.ungreedy = !unset,
                b'J' => {}
                b'x' => {
                    if self.eat(b'x') {
                        flags.extended_more = !unset;
                    }
                    flags.extended = !unset;
                    if unset {
                        flags.extended_more = false;
                    }
                }
                b')' => {
                    // From here to the end of the enclosing group.
                    self.flags = flags;
                    return Ok(Opening::Nothing);
                }
                b':' => {
                    self.flags = flags;
                    return Ok(Opening::Body(GroupKind::NonCapture));
                }
                _ => {
                    self.position -= 1;
                    return Err(self.error("unrecognized character after (? or (?-"));
                }
            }
        }
    }

    fn hex_digits(&mut self, at_most: usize) -> u32 {
        let mut value = 0;
        let mut read = 0;
        while read < at_most {
            let Some(digit) = self.peek().and_then(|byte| (byte as char).to_digit(16)) else {
                break;
            };
            value = value * 16 + digit;
            self.position += 1;
            read += 1;
        }
        value
    }

    fn octal_digits(&mut self, at_most: usize) -> u32 {
        let mut value = 0;
        let mut read = 0;
        while read < at_most {
            let Some(digit) = self.peek().and_then(|byte| (byte as char).to_digit(8)) else {
                break;
            };
            value = value * 8 + digit;
            self.position += 1;
            read += 1;
        }
        value
    }

    fn code_unit(&self, value: u32, notation: &str) -> Result<u8, ParseError> {
        u8::try_from(value).map_err(|_| {
            self.error(format!(
                "character code point value in {notation} is too large"
            ))
        })
    }

    /// A braced value: `{digits}` in `radix`.
    fn braced(&mut self, radix: u32, notation: &str) -> Result<u8, ParseError> {
        let start = self.position;
        let Some(close) = self.pattern[self.position..]
            .iter()
            .position(|&byte| byte == b'}')
        else {
            return Err(self.error(format!("missing terminating }} in {notation}")));
        };
        let digits = std::str::from_utf8(&self.pattern[start..start + close]).unwrap_or("");
        let value = u32::from_str_radix(digits.trim(), radix).map_err(|_| {
            self.error(format!(
                "non-{} character in {notation}",
                if radix == 16 { "hex" } else { "octal" }
            ))
        })?;
        self.position = start + close + 1;
        self.code_unit(value, notation)
    }

    /// After `\`: what the escape stands for, in a class (`in_class`) or out of one.
    fn escape(&mut self, in_class: bool) -> Result<Escape, ParseError> {
        let Some(byte) = self.peek() else {
            return Err(self.error("\\ at end of pattern"));
        };
        self.position += 1;
        let set = |set: ByteSet, negate: bool, kinds: (CharType, CharType)| {
            Ok(Escape::Set(
                if negate { set.negated() } else { set },
                if negate { kinds.0 } else { kinds.1 },
            ))
        };
        let assertion = |parser: &Self, assertion: Assertion| {
            if in_class {
                Err(parser.error("escape sequence is invalid in character class"))
            } else {
                Ok(Escape::Node(Node::Assert(assertion)))
            }
        };
        match byte {
            b'a' => Ok(Escape::Byte(0x07)),
            b'e' => Ok(Escape::Byte(0x1b)),
            b'f' => Ok(Escape::Byte(0x0c)),
            b'n' => Ok(Escape::Byte(b'\n')),
            b'r' => Ok(Escape::Byte(b'\r')),
            b't' => Ok(Escape::Byte(b'\t')),
            b'0' => {
                let value = self.octal_digits(2);
                Ok(Escape::Byte(self.code_unit(value, "\\0")?))
            }
            b'o' => {
                if !self.eat(b'{') {
                    return Err(self.error("missing opening brace after \\o"));
                }
                Ok(Escape::Byte(self.braced(8, "\\o{}")?))
            }
            b'x' => {
                if self.eat(b'{') {
                    Ok(Escape::Byte(self.braced(16, "\\x{}")?))
                } else {
                    let value = self.hex_digits(2);
                    Ok(Escape::Byte(value as u8))
                }
            }
            b'c' => {
                let Some(control) = self.peek().filter(|byte| (32..=126).contains(byte)) else {
                    return Err(self.error("\\c must be followed by a printable ASCII character"));
                };
                self.position += 1;
                Ok(Escape::Byte(control.to_ascii_uppercase() ^ 0x40))
            }
            b'd' | b'D' => set(
                ByteSet::digit(),
                byte == b'D',
                (CharType::NotDigit, CharType::Digit),
            ),
            b's' | b'S' => set(
                ByteSet::space(),
                byte == b'S',
                (CharType::NotSpace, CharType::Space),
            ),
            b'w' | b'W' => set(
                ByteSet::word(),
                byte == b'W',
                (CharType::NotWord, CharType::Word),
            ),
            b'h' | b'H' => set(
                ByteSet::horizontal_space(),
                byte == b'H',
                (CharType::NotHorizontalSpace, CharType::HorizontalSpace),
            ),
            b'v' | b'V' => set(
                ByteSet::vertical_space(),
                byte == b'V',
                (CharType::NotVerticalSpace, CharType::VerticalSpace),
            ),
            b'b' if in_class => Ok(Escape::Byte(0x08)),
            b'b' => assertion(self, Assertion::WordBoundary),
            b'B' => assertion(self, Assertion::NotWordBoundary),
            b'A' => assertion(self, Assertion::SubjectStart),
            b'z' => assertion(self, Assertion::SubjectEnd),
            b'Z' => assertion(self, Assertion::SubjectEndOrFinalNewline),
            b'G' => assertion(self, Assertion::SearchStart),
            b'N' if !in_class && self.peek() != Some(b'{') => {
                Ok(Escape::Set(ByteSet::single(b'\n').negated(), CharType::Any))
            }
            b'R' if !in_class => Ok(Escape::Node(Node::Newline)),
            b'K' if !in_class => Ok(Escape::Node(Node::Keep)),
            b'Q' => Ok(Escape::Quote),
            b'E' => Ok(Escape::EndQuote),
            b'1'..=b'9' if in_class => {
                // An octal value, or a literal 8 or 9.
                self.position -= 1;
                if byte >= b'8' {
                    self.position += 1;
                    return Ok(Escape::Byte(byte));
                }
                let value = self.octal_digits(3);
                Ok(Escape::Byte(self.code_unit(value, "octal escape")?))
            }
            b'1'..=b'9' => {
                // A backreference when the number is below 10, starts with 8 or 9, or names a group
                // already opened; else up to three octal digits.
                let start = self.position - 1;
                self.position = start;
                while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
                    self.position += 1;
                }
                let digits =
                    std::str::from_utf8(&self.pattern[start..self.position]).expect("digits");
                let number = digits.parse::<usize>().unwrap_or(usize::MAX);
                if number < 10 || byte >= b'8' || number <= self.captures {
                    return Ok(Escape::Backref(BackrefTarget::Number(number)));
                }
                self.position = start;
                let value = self.octal_digits(3);
                Ok(Escape::Byte(self.code_unit(value, "octal escape")?))
            }
            b'g' if !in_class => self.g_reference(),
            b'k' if !in_class => {
                let terminator = match self.peek() {
                    Some(b'<') => b'>',
                    Some(b'\'') => b'\'',
                    Some(b'{') => b'}',
                    _ => {
                        return Err(self.error(
                            "\\k is not followed by a braced, angle-bracketed, or quoted name",
                        ));
                    }
                };
                self.position += 1;
                Ok(Escape::Backref(BackrefTarget::Name(self.name(terminator)?)))
            }
            b'p' | b'P' | b'X' => {
                Err(self.unsupported("a Unicode property escape (\\p, \\P, \\X)"))
            }
            b'C' => Err(self.unsupported("\\C")),
            byte if byte.is_ascii_alphanumeric() => {
                self.position -= 1;
                Err(self.error("unrecognized character follows \\"))
            }
            byte => Ok(Escape::Byte(byte)),
        }
    }

    /// After `\g`: `\gN`, `\g-N`, `\g+N`, `\g{N}`, `\g{-N}` or `\g{name}`.
    fn g_reference(&mut self) -> Result<Escape, ParseError> {
        if matches!(self.peek(), Some(b'<' | b'\'')) {
            return Err(self.unsupported("a subroutine call (\\g<…>)"));
        }
        let braced = self.eat(b'{');
        if braced && self.peek().is_some_and(is_name_start) {
            return Ok(Escape::Backref(BackrefTarget::Name(self.name(b'}')?)));
        }
        let sign = if self.eat(b'-') {
            -1
        } else if self.eat(b'+') {
            return Err(self.unsupported("a forward relative reference \\g+N"));
        } else {
            1
        };
        let start = self.position;
        while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            self.position += 1;
        }
        let number = std::str::from_utf8(&self.pattern[start..self.position])
            .expect("digits")
            .parse::<usize>()
            .ok()
            .filter(|number| *number > 0);
        let Some(number) = number else {
            return Err(self.error("a numbered reference must not be zero"));
        };
        if braced && !self.eat(b'}') {
            return Err(self.error("\\g is not followed by a braced, angle-bracketed, or quoted name/number or by a plain number"));
        }
        if sign < 0 {
            let Some(group) = (self.captures + 1)
                .checked_sub(number)
                .filter(|group| *group > 0)
            else {
                return Err(self.error("reference to non-existent subpattern"));
            };
            return Ok(Escape::Backref(BackrefTarget::Number(group)));
        }
        Ok(Escape::Backref(BackrefTarget::Number(number)))
    }

    /// After `[`: the class, up to its `]`, in the form PCRE2 gives it: a class of one byte is that
    /// byte (or OP_NOT when negated), and one of a letter and its other case is that letter, caseless.
    fn class(&mut self) -> Result<Node, ParseError> {
        let start = self.position - 1;
        let negate = self.eat(b'^');
        let mut set = ByteSet::EMPTY;
        let mut first = true;
        // The bytes written one by one, and whether anything else (a range, a type, a POSIX class)
        // is in the class.
        let mut literals: Vec<u8> = Vec::new();
        let mut complex = false;
        // The single byte last added, which a following `-` can make the start of a range.
        let mut previous: Option<u8> = None;
        let mut quoted = false;
        loop {
            let Some(byte) = self.peek() else {
                self.position = start;
                return Err(self.error("missing terminating ] for character class"));
            };
            if quoted {
                if self.rest_starts_with(b"\\E") {
                    self.position += 2;
                    quoted = false;
                    continue;
                }
                self.position += 1;
                set.insert(byte);
                literals.push(byte);
                previous = Some(byte);
                first = false;
                continue;
            }
            if self.flags.extended_more && matches!(byte, b' ' | b'\t') {
                self.position += 1;
                continue;
            }
            if byte == b']' && !first {
                self.position += 1;
                break;
            }
            first = false;
            if byte == b'['
                && matches!(self.peek_at(1), Some(b':' | b'.' | b'='))
                && let Some(posix) = self.posix_class()?
            {
                set.union(&posix);
                complex = true;
                previous = None;
                continue;
            }
            // A range: the previous single byte, `-`, and a single byte that is not `]`.
            if byte == b'-'
                && previous.is_some()
                && self.peek_at(1).is_some_and(|next| next != b']')
            {
                let save = self.position;
                self.position += 1;
                let high = if self.eat(b'\\') {
                    match self.escape(true)? {
                        Escape::Byte(high) => Some(high),
                        _ => None,
                    }
                } else if self.peek() == Some(b'[')
                    && matches!(self.peek_at(1), Some(b':' | b'.' | b'='))
                {
                    None
                } else {
                    let high = self.peek();
                    self.position += 1;
                    high
                };
                match high {
                    Some(high) => {
                        let low = previous.take().expect("a range start");
                        if high < low {
                            return Err(self.error("range out of order in character class"));
                        }
                        set.insert_range(low, high);
                        complex = true;
                        continue;
                    }
                    None => {
                        // `-` before a class escape or a POSIX class is a literal `-`.
                        self.position = save + 1;
                        set.insert(b'-');
                        literals.push(b'-');
                        previous = None;
                        continue;
                    }
                }
            }
            self.position += 1;
            if byte == b'\\' {
                match self.escape(true)? {
                    Escape::Byte(byte) => {
                        set.insert(byte);
                        literals.push(byte);
                        previous = Some(byte);
                    }
                    Escape::Set(escaped, _) => {
                        set.union(&escaped);
                        complex = true;
                        previous = None;
                    }
                    Escape::Quote => quoted = true,
                    Escape::EndQuote => {}
                    Escape::Node(_) | Escape::Backref(_) => {
                        return Err(self.error("escape sequence is invalid in character class"));
                    }
                }
                continue;
            }
            set.insert(byte);
            literals.push(byte);
            previous = Some(byte);
        }
        if self.flags.caseless {
            set.fold_ascii_case();
        }
        let set = if negate { set.negated() } else { set };
        let caseless = self.flags.caseless;
        Ok(match (complex, negate, literals.as_slice()) {
            (false, false, [byte]) => self.literal(*byte),
            (false, true, [byte]) if caseless => Node::Set(set, Form::NotCaseless(*byte)),
            (false, true, [byte]) => Node::Set(set, Form::Not(*byte)),
            (false, false, [one, other])
                if one != other && one.is_ascii_alphabetic() && one.eq_ignore_ascii_case(other) =>
            {
                Node::Set(set, Form::CharCaseless(*one))
            }
            _ => Node::Set(set, Form::Class),
        })
    }

    /// At `[:`: a POSIX class, `[:name:]` or `[:^name:]`; None when the text is not one (a `[`
    /// in the class).
    fn posix_class(&mut self) -> Result<Option<ByteSet>, ParseError> {
        let rest = &self.pattern[self.position..];
        let kind = rest[1];
        let Some(end) = rest[2..]
            .windows(2)
            .position(|pair| pair[0] == kind && pair[1] == b']')
        else {
            return Ok(None);
        };
        if kind != b':' {
            return Err(self.error("POSIX collating elements are not supported"));
        }
        let name = &rest[2..2 + end];
        let (negate, name) = match name.strip_prefix(b"^") {
            Some(name) => (true, name),
            None => (false, name),
        };
        let name = std::str::from_utf8(name).unwrap_or("");
        let Some(set) = ByteSet::posix(name) else {
            return Err(self.error("unknown POSIX class name"));
        };
        self.position += 2 + end + 2;
        Ok(Some(if negate { set.negated() } else { set }))
    }

    /// Give every backreference its group, now that every group is known.
    fn resolve(&self, node: &mut Node) -> Result<(), ParseError> {
        match node {
            Node::Backref { group, .. } if *group > usize::MAX / 2 => {
                let (offset, target, _) = &self.references[usize::MAX - *group];
                let resolved = match target {
                    BackrefTarget::Number(number) => {
                        Some(*number).filter(|number| *number <= self.captures)
                    }
                    BackrefTarget::Name(name) => self
                        .names
                        .iter()
                        .find(|(known, _)| known == name)
                        .map(|(_, index)| *index),
                };
                *group = resolved.ok_or(ParseError {
                    offset: *offset,
                    message: "reference to non-existent subpattern".to_owned(),
                })?;
            }
            Node::Group(_, inner)
            | Node::Atomic(inner)
            | Node::Look { node: inner, .. }
            | Node::Repeat { node: inner, .. } => self.resolve(inner)?,
            Node::Concat(items) | Node::Alternate(items) => {
                for item in items {
                    self.resolve(item)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// A repeat of `node`. A simple assertion repeats at most once: once holds, it holds again. A
/// lookaround repeats as PCRE2 repeats it (`possess::expand`): each copy runs again, and one that
/// captures a group it refers back to can match differently the second time, as `(?=(\1+|a)){2}`
/// does in "aa".
fn repeat(node: Node, min: u32, max: Option<u32>, kind: RepeatKind) -> Node {
    if matches!(node, Node::Assert(_) | Node::Keep | Node::Empty) {
        return if min == 0 {
            Node::Repeat {
                node: Box::new(node),
                min: 0,
                max: Some(1),
                kind,
            }
        } else {
            node
        };
    }
    Node::Repeat {
        node: Box::new(node),
        min,
        max,
        kind,
    }
}
