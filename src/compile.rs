//! A parsed pattern as a program for the backtracking matcher, with what PCRE2 works out at compile
//! time: counted repeats of groups written out as PCRE2 compiles them (`possess::expand`), repeats
//! made possessive as PCRE2 makes them (`possess`) and wherever giving a byte back can never help,
//! the bytes a match can start with, and whether it is anchored.

use std::collections::HashMap;

use crate::parse::{Assertion, Node, ParseError, RepeatKind};
use crate::possess;
use crate::set::ByteSet;

/// No group has matched: a slot's value before it is set.
pub(crate) const UNSET: usize = usize::MAX;

#[derive(Clone, Debug)]
pub(crate) enum Inst {
    Byte(u8),
    Set(ByteSet),
    /// A single-byte item repeated: `min` to `max` bytes of `set`. `next` holds the bytes what
    /// follows must start with, when it must consume one: a repeat stops only before one of them.
    Repeat {
        set: ByteSet,
        min: usize,
        max: usize,
        kind: RepeatKind,
        next: Option<ByteSet>,
    },
    /// Try `first`; on failure, `second`.
    Split {
        first: usize,
        second: usize,
    },
    Jump(usize),
    /// A group opens: where it started is kept aside until it closes.
    Open(usize),
    /// A group closes: its capture becomes where it opened to here, as PCRE2 records it, so a
    /// backreference inside the group still sees its last complete match.
    Close(usize),
    Assert(Assertion),
    Backref {
        group: usize,
        caseless: bool,
    },
    /// A general repeat: its counter and iteration start live in registers `2 * reg` and `2 * reg + 1`.
    LoopInit {
        reg: usize,
    },
    LoopHead {
        reg: usize,
        min: usize,
        max: usize,
        greedy: bool,
        exit: usize,
    },
    /// Start an iteration (the instruction after `LoopHead`).
    LoopEnter {
        reg: usize,
    },
    LoopTail {
        reg: usize,
        head: usize,
        exit: usize,
    },
    /// The body from here to its `SubEnd` matches once, and is never backtracked into.
    Atomic {
        end: usize,
    },
    /// An assertion on what is ahead (`branches` one, at the next instruction) or behind (one per
    /// branch: its fixed length and first instruction); the pattern goes on at `end`.
    Look {
        behind: bool,
        negate: bool,
        branches: Vec<(usize, usize)>,
        end: usize,
    },
    /// The end of an atomic group's or an assertion's body.
    SubEnd,
    Keep,
    Match,
}

/// Where a match may start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Anchor {
    /// Anywhere.
    None,
    /// Only at the start of the subject.
    SubjectStart,
    /// Only where the search starts (`\G`).
    SearchStart,
}

/// One of the pattern's top-level branches: where it starts, and the unbounded single-byte repeat it
/// starts with, if any, before only what consumes nothing (assertions; a capture's start and a
/// lookaround when no backreference reads a capture).
///
/// When an attempt at a branch fails after that repeat took the bytes up to some position, an
/// attempt from a later start before that position would take the bytes up to the same position
/// and try a subset of the same ways on from there: the branch is skipped there (PCRE2's JIT does
/// the same, its "early fail").
#[derive(Clone, Debug)]
pub(crate) struct Branch {
    pub(crate) entry: usize,
    pub(crate) leading: Option<usize>,
}

#[derive(Clone, Debug)]
pub(crate) struct Program {
    pub(crate) insts: Vec<Inst>,
    pub(crate) branches: Vec<Branch>,
    /// A byte every match contains: a subject without it from the search's start has no match.
    pub(crate) required: Option<u8>,
    /// Two per group, the whole match being group 0.
    pub(crate) slots: usize,
    pub(crate) groups: usize,
    pub(crate) registers: usize,
    /// The bytes a match can start with, when a match always starts with one.
    pub(crate) start_bytes: Option<ByteSet>,
    pub(crate) anchor: Anchor,
    /// PCRE2's minimum length (`study`): a search gives up where less of the subject is left.
    pub(crate) min_length: usize,
    /// Per instruction, its number among the single-byte repeats (`UNSET` for any other): a
    /// search's caches of repeat runs hold one entry per repeat, not per instruction.
    pub(crate) repeat_numbers: Vec<usize>,
    pub(crate) repeats: usize,
}

/// The bytes that can come next, as far as compiling can tell.
#[derive(Clone, Debug)]
enum Follow {
    /// Unknown: an assertion or backreference comes next, whose effect depends on the subject.
    Unknown,
    /// `set` holds every byte the rest of the pattern can consume first; `may_end` when the rest
    /// can also match without consuming any.
    Known { set: ByteSet, may_end: bool },
}

impl Follow {
    /// Nothing more: a match, or the end of a body that holds however it ends.
    fn end() -> Follow {
        Follow::Known {
            set: ByteSet::EMPTY,
            may_end: true,
        }
    }
}

/// How a node starts, for one of two uses: the bytes it can consume first (None when unknown), and
/// whether it can match without consuming any.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Use {
    /// The bytes a match can start with: an assertion only narrows where it starts.
    StartBytes,
    /// What may follow a repeat: an assertion's effect depends on where the repeat stops.
    Possessify,
}

fn first(node: &Node, use_: Use) -> (Option<ByteSet>, bool) {
    match node {
        Node::Empty | Node::Keep => (Some(ByteSet::EMPTY), true),
        Node::Byte(byte) => (Some(ByteSet::single(*byte)), false),
        Node::Set(set, _) => (Some(*set), false),
        Node::Newline => (Some(ByteSet::vertical_space()), false),
        Node::Assert(_) | Node::Look { .. } => match use_ {
            Use::StartBytes => (Some(ByteSet::EMPTY), true),
            Use::Possessify => (None, true),
        },
        Node::Backref { .. } => (None, true),
        Node::Group(_, inner) | Node::Atomic(inner) => first(inner, use_),
        Node::Repeat { node, min, max, .. } => {
            if *max == Some(0) {
                return (Some(ByteSet::EMPTY), true);
            }
            let (set, nullable) = first(node, use_);
            (set, nullable || *min == 0)
        }
        Node::Concat(items) => {
            let mut set = ByteSet::EMPTY;
            for item in items {
                let (item_set, nullable) = first(item, use_);
                let Some(item_set) = item_set else {
                    return (None, true);
                };
                set.union(&item_set);
                if !nullable {
                    return (Some(set), false);
                }
            }
            (Some(set), true)
        }
        Node::Optional { copies, .. } => {
            // A copy is tried only after the one before: the first, then the next while the ones
            // before can match nothing.
            let mut set = ByteSet::EMPTY;
            for copy in copies {
                let (copy_set, nullable) = first(copy, use_);
                let Some(copy_set) = copy_set else {
                    return (None, true);
                };
                set.union(&copy_set);
                if !nullable {
                    break;
                }
            }
            (Some(set), true)
        }
        Node::Alternate(branches) => {
            let mut set = ByteSet::EMPTY;
            let mut nullable = false;
            for branch in branches {
                let (branch_set, branch_nullable) = first(branch, use_);
                let Some(branch_set) = branch_set else {
                    return (None, true);
                };
                set.union(&branch_set);
                nullable |= branch_nullable;
            }
            (Some(set), nullable)
        }
    }
}

/// What follows `node` when `then` follows it.
fn followed_by(node: &Node, then: &Follow) -> Follow {
    match (first(node, Use::Possessify), then) {
        ((None, _), _) => Follow::Unknown,
        ((Some(set), false), _) => Follow::Known {
            set,
            may_end: false,
        },
        ((Some(_), true), Follow::Unknown) => Follow::Unknown,
        ((Some(mut set), true), Follow::Known { set: then, may_end }) => {
            set.union(then);
            Follow::Known {
                set,
                may_end: *may_end,
            }
        }
    }
}

/// What follows when either `one` or `other` does.
fn either(one: &Follow, other: &Follow) -> Follow {
    match (one, other) {
        (
            Follow::Known {
                set: one,
                may_end: one_ends,
            },
            Follow::Known {
                set: other,
                may_end: other_ends,
            },
        ) => {
            let mut set = *one;
            set.union(other);
            Follow::Known {
                set,
                may_end: *one_ends || *other_ends,
            }
        }
        _ => Follow::Unknown,
    }
}

/// The fixed number of bytes a node matches, when it always matches the same number.
fn fixed_length(node: &Node) -> Option<usize> {
    match node {
        Node::Empty | Node::Assert(_) | Node::Look { .. } | Node::Keep => Some(0),
        Node::Byte(_) | Node::Set(..) => Some(1),
        Node::Group(_, inner) | Node::Atomic(inner) => fixed_length(inner),
        Node::Concat(items) => items.iter().map(fixed_length).sum(),
        Node::Alternate(branches) => {
            let lengths: Option<Vec<usize>> = branches.iter().map(fixed_length).collect();
            let lengths = lengths?;
            lengths
                .windows(2)
                .all(|pair| pair[0] == pair[1])
                .then(|| lengths.first().copied().unwrap_or(0))
        }
        Node::Repeat { node, min, max, .. } if Some(*min) == *max => {
            Some(fixed_length(node)? * *min as usize)
        }
        Node::Repeat { .. } | Node::Optional { .. } | Node::Backref { .. } | Node::Newline => None,
    }
}

/// Where a match of `node` is anchored.
fn anchor(node: &Node) -> Anchor {
    match node {
        Node::Assert(Assertion::SubjectStart) => Anchor::SubjectStart,
        Node::Assert(Assertion::SearchStart) => Anchor::SearchStart,
        Node::Group(_, inner) | Node::Atomic(inner) => anchor(inner),
        Node::Concat(items) => items.first().map_or(Anchor::None, anchor),
        Node::Alternate(branches) => {
            let anchors: Vec<Anchor> = branches.iter().map(anchor).collect();
            if anchors.iter().all(|found| *found == anchors[0]) {
                anchors[0]
            } else {
                Anchor::None
            }
        }
        _ => Anchor::None,
    }
}

struct Compiler {
    insts: Vec<Inst>,
    registers: usize,
    /// The repeats PCRE2 makes possessive.
    possessive: HashMap<*const Node, bool>,
}

/// A byte every match of `node` consumes, the last such one it is sure of.
fn required(node: &Node) -> Option<u8> {
    match node {
        Node::Byte(byte) => Some(*byte),
        Node::Group(_, inner) | Node::Atomic(inner) => required(inner),
        Node::Repeat { node, min, .. } if *min > 0 => required(node),
        Node::Concat(items) => items.iter().rev().find_map(required),
        _ => None,
    }
}

pub(crate) fn compile(node: &Node, captures: usize) -> Result<Program, ParseError> {
    let node = possess::expand(node.clone());
    let mut compiler = Compiler {
        insts: Vec::new(),
        registers: 0,
        possessive: possess::possessive_repeats(&node),
    };
    // Each top-level branch on its own, so a failed attempt can skip it alone (`Branch`).
    let roots: Vec<&Node> = match &node {
        Node::Alternate(branches) => branches.iter().collect(),
        other => vec![other],
    };
    let mut entries = Vec::new();
    for root in roots {
        entries.push(compiler.insts.len());
        compiler.emit(root, &Follow::end(), None)?;
        compiler.insts.push(Inst::Match);
    }
    let insts = &compiler.insts;
    let reads_captures = insts
        .iter()
        .any(|inst| matches!(inst, Inst::Backref { .. }));
    let branches = entries
        .into_iter()
        .map(|entry| {
            let mut pc = entry;
            let leading = loop {
                match &insts[pc] {
                    Inst::Assert(_) | Inst::Keep => pc += 1,
                    Inst::Open(_) if !reads_captures => pc += 1,
                    // A lookaround may capture what a backreference reads: from a later start it
                    // captures otherwise, and the attempt is no subset of the one that failed.
                    Inst::Look { end, .. } if !reads_captures => pc = *end,
                    Inst::Repeat {
                        max: usize::MAX, ..
                    } => break Some(pc),
                    _ => break None,
                }
            };
            Branch { entry, leading }
        })
        .collect();
    let (start_bytes, nullable) = first(&node, Use::StartBytes);
    let mut repeats = 0;
    let repeat_numbers = compiler
        .insts
        .iter()
        .map(|inst| {
            if matches!(inst, Inst::Repeat { .. }) {
                repeats += 1;
                repeats - 1
            } else {
                UNSET
            }
        })
        .collect();
    Ok(Program {
        branches,
        required: required(&node),
        repeat_numbers,
        repeats,
        insts: compiler.insts,
        slots: 2 * (captures + 1),
        groups: captures + 1,
        registers: compiler.registers,
        start_bytes: start_bytes.filter(|_| !nullable),
        anchor: anchor(&node),
        min_length: crate::study::minimum_length(&node),
    })
}

impl Compiler {
    fn push(&mut self, inst: Inst) -> usize {
        self.insts.push(inst);
        self.insts.len() - 1
    }

    /// Emit an atomic group around what `body` emits.
    fn atomic(
        &mut self,
        body: impl FnOnce(&mut Compiler) -> Result<(), ParseError>,
    ) -> Result<(), ParseError> {
        let atomic = self.push(Inst::Atomic { end: 0 });
        body(self)?;
        let end = self.push(Inst::SubEnd);
        self.insts[atomic] = Inst::Atomic { end };
        Ok(())
    }

    /// Emit `node`, which `follow` follows; `next` is the byte the pattern requires right after it.
    ///
    /// Groups nest as deep as the pattern does, so this only dispatches: each kind of node is
    /// emitted by a function of its own, and a level of nesting costs the stack only what that
    /// kind needs.
    fn emit(&mut self, node: &Node, follow: &Follow, next: Option<u8>) -> Result<(), ParseError> {
        match node {
            Node::Empty => {}
            Node::Byte(byte) => self.single(Inst::Byte(*byte)),
            Node::Set(set, _) => self.single(Inst::Set(*set)),
            Node::Newline => self.newline(),
            Node::Assert(assertion) => self.single(Inst::Assert(*assertion)),
            Node::Keep => self.single(Inst::Keep),
            Node::Backref { group, caseless } => self.single(Inst::Backref {
                group: *group,
                caseless: *caseless,
            }),
            Node::Group(index, inner) => self.group(*index, inner, follow, next)?,
            Node::Concat(items) => self.concat(items, follow, next)?,
            Node::Alternate(branches) => self.alternate(branches, follow, next)?,
            Node::Atomic(inner) => {
                // The body keeps its first match: what follows the group can't make a repeat in it
                // go on, so the body is judged as ending where it ends.
                self.atomic(|compiler| compiler.emit(inner, &Follow::end(), None))?;
            }
            Node::Look {
                behind: false,
                negate,
                node: inner,
            } => self.lookahead(*negate, inner)?,
            Node::Look {
                behind: true,
                negate,
                node: inner,
            } => self.lookbehind(*negate, inner)?,
            Node::Repeat {
                node: inner,
                min,
                max,
                kind,
            } => {
                let kind = if self.possessive.get(&std::ptr::from_ref(node)) == Some(&true) {
                    RepeatKind::Possessive
                } else {
                    *kind
                };
                self.repeat(inner, *min, *max, kind, follow, next)?;
            }
            Node::Optional { copies, kind } => self.optional(copies, *kind, follow)?,
        }
        Ok(())
    }

    fn single(&mut self, inst: Inst) {
        self.push(inst);
    }

    /// `\R`: (?>\r\n|[\n\x0b\x0c\r\x85]).
    fn newline(&mut self) {
        let atomic = self.push(Inst::Atomic { end: 0 });
        let split = self.push(Inst::Split {
            first: 0,
            second: 0,
        });
        self.push(Inst::Byte(b'\r'));
        self.push(Inst::Byte(b'\n'));
        let jump = self.push(Inst::Jump(0));
        let second = self.push(Inst::Set(ByteSet::vertical_space()));
        let end = self.push(Inst::SubEnd);
        self.insts[split] = Inst::Split {
            first: split + 1,
            second,
        };
        self.insts[jump] = Inst::Jump(end);
        self.insts[atomic] = Inst::Atomic { end };
    }

    fn group(
        &mut self,
        index: Option<usize>,
        inner: &Node,
        follow: &Follow,
        next: Option<u8>,
    ) -> Result<(), ParseError> {
        if let Some(index) = index {
            self.push(Inst::Open(index));
            self.emit(inner, follow, next)?;
            self.push(Inst::Close(index));
            Ok(())
        } else {
            self.emit(inner, follow, next)
        }
    }

    fn concat(
        &mut self,
        items: &[Node],
        follow: &Follow,
        next: Option<u8>,
    ) -> Result<(), ParseError> {
        let mut follows = vec![follow.clone(); items.len()];
        for index in (0..items.len().saturating_sub(1)).rev() {
            follows[index] = followed_by(&items[index + 1], &follows[index + 1]);
        }
        for (index, item) in items.iter().enumerate() {
            let after = match items.get(index + 1) {
                Some(Node::Byte(byte)) => Some(*byte),
                Some(_) => None,
                None => next,
            };
            self.emit(item, &follows[index], after)?;
        }
        Ok(())
    }

    fn alternate(
        &mut self,
        branches: &[Node],
        follow: &Follow,
        next: Option<u8>,
    ) -> Result<(), ParseError> {
        let mut jumps = Vec::new();
        for (index, branch) in branches.iter().enumerate() {
            let split = (index + 1 < branches.len()).then(|| {
                self.push(Inst::Split {
                    first: 0,
                    second: 0,
                })
            });
            let start = self.insts.len();
            self.emit(branch, follow, next)?;
            if let Some(split) = split {
                jumps.push(self.push(Inst::Jump(0)));
                let second = self.insts.len();
                self.insts[split] = Inst::Split {
                    first: start,
                    second,
                };
            }
        }
        let end = self.insts.len();
        for jump in jumps {
            self.insts[jump] = Inst::Jump(end);
        }
        Ok(())
    }

    fn lookahead(&mut self, negate: bool, inner: &Node) -> Result<(), ParseError> {
        let look = self.push(Inst::Look {
            behind: false,
            negate,
            branches: Vec::new(),
            end: 0,
        });
        // The body ends the assertion, which holds however it ends.
        self.emit(inner, &Follow::end(), None)?;
        self.push(Inst::SubEnd);
        let end = self.insts.len();
        self.insts[look] = Inst::Look {
            behind: false,
            negate,
            branches: vec![(0, look + 1)],
            end,
        };
        Ok(())
    }

    fn lookbehind(&mut self, negate: bool, inner: &Node) -> Result<(), ParseError> {
        let branches: Vec<&Node> = match inner {
            Node::Alternate(branches) => branches.iter().collect(),
            other => vec![other],
        };
        let look = self.push(Inst::Look {
            behind: true,
            negate,
            branches: Vec::new(),
            end: 0,
        });
        let mut starts = Vec::new();
        for branch in branches {
            let Some(length) = fixed_length(branch) else {
                return Err(ParseError {
                    offset: 0,
                    message: "lookbehind assertion is not fixed length".to_owned(),
                });
            };
            starts.push((length, self.insts.len()));
            // A lookbehind's body must end where it started looking: no repeat in it stops early.
            self.emit(branch, &Follow::Unknown, None)?;
            self.push(Inst::SubEnd);
        }
        let end = self.insts.len();
        self.insts[look] = Inst::Look {
            behind: true,
            negate,
            branches: starts,
            end,
        };
        Ok(())
    }

    /// PCRE2's nested optional copies (`Node::Optional`), in a loop: before each copy, a choice
    /// between it and the end of them all, the copy first when greedy.
    fn optional(
        &mut self,
        copies: &[Node],
        kind: RepeatKind,
        follow: &Follow,
    ) -> Result<(), ParseError> {
        // After a copy: the next one, if taken, and what follows them all.
        let mut follows = vec![follow.clone(); copies.len()];
        for index in (0..copies.len().saturating_sub(1)).rev() {
            follows[index] = either(
                &followed_by(&copies[index + 1], &follows[index + 1]),
                follow,
            );
        }
        let mut splits = Vec::with_capacity(copies.len());
        for (copy, after) in copies.iter().zip(&follows) {
            splits.push(self.push(Inst::Split {
                first: 0,
                second: 0,
            }));
            self.emit(copy, after, None)?;
        }
        let end = self.insts.len();
        for split in splits {
            let (first, second) = if kind == RepeatKind::Lazy {
                (end, split + 1)
            } else {
                (split + 1, end)
            };
            self.insts[split] = Inst::Split { first, second };
        }
        Ok(())
    }

    fn repeat(
        &mut self,
        inner: &Node,
        min: u32,
        max: Option<u32>,
        kind: RepeatKind,
        follow: &Follow,
        next: Option<u8>,
    ) -> Result<(), ParseError> {
        if max == Some(0) {
            return Ok(());
        }
        match inner {
            Node::Byte(byte) => self.single_repeat(ByteSet::single(*byte), min, max, kind, follow),
            Node::Set(set, _) => self.single_repeat(*set, min, max, kind, follow),
            // (?>x*): the greedy repeat, matched once.
            _ if kind == RepeatKind::Possessive => {
                self.atomic(|compiler| {
                    compiler.repeat(inner, min, max, RepeatKind::Greedy, &Follow::end(), None)
                })?;
            }
            _ if min == 1 && max == Some(1) => self.emit(inner, follow, next)?,
            _ => self.counted_loop(inner, min, max, kind, follow)?,
        }
        Ok(())
    }

    fn single_repeat(
        &mut self,
        set: ByteSet,
        min: u32,
        max: Option<u32>,
        kind: RepeatKind,
        follow: &Follow,
    ) {
        let kind = possessive_if_safe(kind, &set, follow);
        let next = match follow {
            Follow::Known {
                set,
                may_end: false,
            } => Some(*set),
            _ => None,
        };
        self.push(Inst::Repeat {
            set,
            min: min as usize,
            max: max.map_or(usize::MAX, |max| max as usize),
            kind,
            next,
        });
    }

    fn counted_loop(
        &mut self,
        inner: &Node,
        min: u32,
        max: Option<u32>,
        kind: RepeatKind,
        follow: &Follow,
    ) -> Result<(), ParseError> {
        let (min, max) = (min as usize, max.map_or(usize::MAX, |max| max as usize));
        let reg = self.registers;
        self.registers += 1;
        self.push(Inst::LoopInit { reg });
        let head = self.push(Inst::LoopHead {
            reg,
            min,
            max,
            greedy: kind == RepeatKind::Greedy,
            exit: 0,
        });
        self.push(Inst::LoopEnter { reg });
        // After an iteration: another iteration, or what follows the repeat.
        let inside = either(&followed_by(inner, follow), follow);
        self.emit(inner, &inside, None)?;
        let tail = self.push(Inst::LoopTail { reg, head, exit: 0 });
        let exit = self.insts.len();
        self.insts[head] = Inst::LoopHead {
            reg,
            min,
            max,
            greedy: kind == RepeatKind::Greedy,
            exit,
        };
        self.insts[tail] = Inst::LoopTail { reg, head, exit };
        Ok(())
    }
}

/// A single-byte repeat that can never give a byte back usefully, made possessive: what follows can
/// never start with a byte the repeat takes. A greedy repeat is first tried at its longest, so this
/// changes nothing it matches. A lazy one is only when what follows must consume a byte.
fn possessive_if_safe(kind: RepeatKind, set: &ByteSet, follow: &Follow) -> RepeatKind {
    match (kind, follow) {
        (RepeatKind::Greedy, Follow::Known { set: next, .. }) if set.is_disjoint(next) => {
            RepeatKind::Possessive
        }
        (
            RepeatKind::Lazy,
            Follow::Known {
                set: next,
                may_end: false,
            },
        ) if set.is_disjoint(next) => RepeatKind::Possessive,
        _ => kind,
    }
}
