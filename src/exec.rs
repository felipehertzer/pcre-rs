//! The backtracking matcher. Every choice it can come back to is a frame on a stack of its own, so
//! a long subject never deepens the call stack: only an atomic group or an assertion inside another
//! does, as deep as the pattern nests them.

use crate::compile::{Inst, Program, UNSET};
use crate::parse::{Assertion, RepeatKind};
use crate::set::ByteSet;

/// The match limit was reached: the search stopped without an answer.
pub(crate) struct LimitExceeded;

enum Frame {
    /// Go on from `pc` at `position`.
    Resume { pc: usize, position: usize },
    /// Undo a capture slot's change.
    Slot { slot: usize, old: usize },
    /// Undo a loop register's change.
    Register { index: usize, old: usize },
    /// Undo where an open group started.
    Open { group: usize, old: usize },
    /// A greedy single-byte repeat now ending at `position`, which may give bytes back down to
    /// `min_position`.
    Greedy {
        inst: usize,
        min_position: usize,
        position: usize,
    },
    /// A lazy single-byte repeat now ending at `position`, which may take more up to `max_position`.
    Lazy {
        inst: usize,
        max_position: usize,
        position: usize,
    },
}

#[derive(Clone, Copy)]
enum End {
    /// The pattern's end: a match.
    Match,
    /// The end of an atomic group's or assertion's body; a lookbehind's must be at `required`.
    Sub { required: Option<usize> },
}

pub(crate) struct Search<'p, 's> {
    program: &'p Program,
    subject: &'s [u8],
    pub(crate) slots: Vec<usize>,
    registers: Vec<usize>,
    /// Where each group last opened.
    opens: Vec<usize>,
    /// Where this search started (`\G`), and whether an empty match there is refused.
    search_start: usize,
    not_empty_at_start: bool,
    steps: u64,
    limit: u64,
    pool: Vec<Vec<Frame>>,
    /// The attempted branch's leading repeat, and where it stopped taking bytes in this attempt.
    leading: Option<usize>,
    pub(crate) leading_end: Option<usize>,
    /// Per repeat, the last run of its bytes found: from where, to the first byte not of its set.
    /// A search can start the same repeat at many places in one long run (once after each `@` of
    /// "a@a@a@…", right to left as an earlier repeat gives bytes back): each scans only the bytes
    /// it adds to the run known.
    runs: Vec<(usize, usize)>,
    /// Per repeat, giving bytes back from a run's end: the end, how far back it was scanned, and
    /// the last place in there where what follows can start (`UNSET` for none). Many attempts give
    /// back from the same end; each scans only what the ones before did not.
    restarts: Vec<(usize, usize, usize)>,
    /// The last attempt matched, leaving its captures in the state.
    matched: bool,
}

fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

impl<'p, 's> Search<'p, 's> {
    pub(crate) fn new(
        program: &'p Program,
        subject: &'s [u8],
        search_start: usize,
        not_empty_at_start: bool,
        limit: u64,
    ) -> Search<'p, 's> {
        Search {
            program,
            subject,
            slots: vec![UNSET; program.slots],
            registers: vec![0; 2 * program.registers],
            opens: vec![UNSET; program.groups],
            search_start,
            not_empty_at_start,
            steps: 0,
            limit,
            pool: Vec::new(),
            leading: None,
            leading_end: None,
            runs: Vec::new(),
            restarts: Vec::new(),
            matched: false,
        }
    }

    /// Where a run of `set`'s bytes from `position` ends (repeat `inst`'s run).
    fn run_end(&mut self, inst: usize, set: &ByteSet, position: usize) -> usize {
        if self.runs.is_empty() {
            self.runs = vec![(UNSET, UNSET); self.program.repeats];
        }
        let inst = self.program.repeat_numbers[inst];
        let subject = self.subject;
        let (from, end) = self.runs[inst];
        let (from, end) = if from != UNSET && from <= position && position <= end {
            return end;
        } else if from != UNSET && position < from {
            // Before the run known: only the bytes up to it are new.
            match subject[position..from]
                .iter()
                .position(|byte| !set.contains(*byte))
            {
                None => (position, end),
                Some(offset) => (position, position + offset),
            }
        } else {
            (
                position,
                position
                    + subject[position..]
                        .iter()
                        .position(|byte| !set.contains(*byte))
                        .unwrap_or(subject.len() - position),
            )
        };
        self.runs[inst] = (from, end);
        end
    }

    /// The last place before `at`, and not before `low`, whose byte is in `next` (repeat `inst`).
    fn restart_before(
        &mut self,
        inst: usize,
        next: &ByteSet,
        low: usize,
        at: usize,
    ) -> Option<usize> {
        if self.restarts.is_empty() {
            self.restarts = vec![(UNSET, UNSET, UNSET); self.program.repeats];
        }
        let inst = self.program.repeat_numbers[inst];
        let subject = self.subject;
        let (known, scanned, found) = self.restarts[inst];
        let from = if known == at {
            if found != UNSET {
                // The last one in all of `scanned..at`.
                return (found >= low).then_some(found);
            }
            if low >= scanned {
                return None;
            }
            scanned
        } else {
            at
        };
        let found = subject[low..from]
            .iter()
            .rposition(|byte| next.contains(*byte))
            .map(|offset| low + offset);
        self.restarts[inst] = (at, low, found.unwrap_or(UNSET));
        found
    }

    /// A match of top-level branch `branch` starting at `start`: where it ends, its groups in
    /// `slots`. `leading_end` says where the branch's leading repeat stopped, when it ran.
    pub(crate) fn attempt(
        &mut self,
        start: usize,
        branch: usize,
    ) -> Result<Option<usize>, LimitExceeded> {
        // A failed attempt leaves the state as it found it: every write pushes an undo frame, and
        // failing pops them all. Only a match leaves it changed.
        if self.matched {
            self.slots.fill(UNSET);
            self.registers.fill(0);
            self.opens.fill(UNSET);
            self.matched = false;
        }
        self.slots[0] = start;
        let branch = &self.program.branches[branch];
        self.leading = branch.leading;
        self.leading_end = None;
        let found = self.run(branch.entry, start, End::Match)?;
        Ok(found.map(|(end, stack)| {
            self.pool.push(stack);
            self.slots[1] = end;
            self.matched = true;
            end
        }))
    }

    fn step(&mut self) -> Result<(), LimitExceeded> {
        self.steps += 1;
        if self.steps > self.limit {
            Err(LimitExceeded)
        } else {
            Ok(())
        }
    }

    fn holds(&self, assertion: Assertion, position: usize) -> bool {
        let subject = self.subject;
        let length = subject.len();
        match assertion {
            Assertion::SubjectStart => position == 0,
            Assertion::SubjectEnd => position == length,
            Assertion::SubjectEndOrFinalNewline => {
                position == length || (position + 1 == length && subject[position] == b'\n')
            }
            Assertion::LineStart => {
                position == 0 || (position < length && subject[position - 1] == b'\n')
            }
            Assertion::LineEnd => position == length || subject[position] == b'\n',
            Assertion::WordBoundary | Assertion::NotWordBoundary => {
                let before = position > 0 && is_word(subject[position - 1]);
                let after = position < length && is_word(subject[position]);
                (before != after) == (assertion == Assertion::WordBoundary)
            }
            Assertion::SearchStart => position == self.search_start,
        }
    }

    /// Keep an inner run's undo frames, so backtracking past what it matched undoes its captures.
    fn keep_undo(outer: &mut Vec<Frame>, inner: &mut Vec<Frame>) {
        outer.extend(inner.drain(..).filter(|frame| {
            matches!(
                frame,
                Frame::Slot { .. } | Frame::Register { .. } | Frame::Open { .. }
            )
        }));
    }

    /// Undo an inner run's changes.
    fn undo(&mut self, inner: &mut Vec<Frame>) {
        while let Some(frame) = inner.pop() {
            match frame {
                Frame::Slot { slot, old } => self.slots[slot] = old,
                Frame::Register { index, old } => self.registers[index] = old,
                Frame::Open { group, old } => self.opens[group] = old,
                _ => {}
            }
        }
    }

    /// Match from `pc` at `position` to `end`: where it ended, and the frames it left (its undo
    /// frames among them). None when it can't.
    fn run(
        &mut self,
        mut pc: usize,
        mut position: usize,
        end: End,
    ) -> Result<Option<(usize, Vec<Frame>)>, LimitExceeded> {
        let program = self.program;
        let subject = self.subject;
        let insts = &program.insts;
        let mut stack = self.pool.pop().unwrap_or_default();
        stack.clear();
        loop {
            let matched = match &insts[pc] {
                Inst::Byte(byte) => {
                    let matched = subject.get(position) == Some(byte);
                    if matched {
                        position += 1;
                        pc += 1;
                    }
                    matched
                }
                Inst::Set(set) => {
                    let matched = position < subject.len() && set.contains(subject[position]);
                    if matched {
                        position += 1;
                        pc += 1;
                    }
                    matched
                }
                Inst::Repeat {
                    set,
                    min,
                    max,
                    kind,
                    ..
                } => {
                    let limit = subject.len().min(position.saturating_add(*max));
                    let stop = if *kind == RepeatKind::Lazy {
                        let wanted = position.saturating_add(*min).min(limit);
                        let mut stop = position;
                        while stop < wanted && set.contains(subject[stop]) {
                            stop += 1;
                        }
                        stop
                    } else {
                        self.run_end(pc, set, position).min(limit)
                    };
                    if self.leading == Some(pc) && self.leading_end.is_none() {
                        self.leading_end = Some(stop);
                    }
                    if stop - position < *min {
                        false
                    } else {
                        match kind {
                            RepeatKind::Greedy if stop - position > *min => {
                                stack.push(Frame::Greedy {
                                    inst: pc,
                                    min_position: position + min,
                                    position: stop,
                                });
                            }
                            RepeatKind::Lazy if stop < limit => {
                                stack.push(Frame::Lazy {
                                    inst: pc,
                                    max_position: limit,
                                    position: stop,
                                });
                            }
                            _ => {}
                        }
                        position = stop;
                        pc += 1;
                        true
                    }
                }
                Inst::Split { first, second } => {
                    self.step()?;
                    stack.push(Frame::Resume {
                        pc: *second,
                        position,
                    });
                    pc = *first;
                    true
                }
                Inst::Jump(target) => {
                    pc = *target;
                    true
                }
                Inst::Open(group) => {
                    stack.push(Frame::Open {
                        group: *group,
                        old: self.opens[*group],
                    });
                    self.opens[*group] = position;
                    pc += 1;
                    true
                }
                Inst::Close(group) => {
                    let (start, end) = (2 * group, 2 * group + 1);
                    stack.push(Frame::Slot {
                        slot: start,
                        old: self.slots[start],
                    });
                    stack.push(Frame::Slot {
                        slot: end,
                        old: self.slots[end],
                    });
                    self.slots[start] = self.opens[*group];
                    self.slots[end] = position;
                    pc += 1;
                    true
                }
                Inst::Assert(assertion) => {
                    let matched = self.holds(*assertion, position);
                    pc += 1;
                    matched
                }
                Inst::Backref { group, caseless } => {
                    let (start, stop) = (self.slots[2 * group], self.slots[2 * group + 1]);
                    // A group that has not matched matches nothing, as PCRE2 does by default.
                    if start == UNSET || stop == UNSET || stop < start {
                        false
                    } else {
                        let text = &subject[start..stop];
                        let ahead = subject.get(position..position + text.len());
                        let matched = ahead.is_some_and(|ahead| {
                            if *caseless {
                                ahead.eq_ignore_ascii_case(text)
                            } else {
                                ahead == text
                            }
                        });
                        if matched {
                            position += text.len();
                            pc += 1;
                        }
                        matched
                    }
                }
                Inst::LoopInit { reg } => {
                    stack.push(Frame::Register {
                        index: 2 * reg,
                        old: self.registers[2 * reg],
                    });
                    stack.push(Frame::Register {
                        index: 2 * reg + 1,
                        old: self.registers[2 * reg + 1],
                    });
                    self.registers[2 * reg] = 0;
                    pc += 1;
                    true
                }
                Inst::LoopHead {
                    reg,
                    min,
                    max,
                    greedy,
                    exit,
                } => {
                    let count = self.registers[2 * reg];
                    if count < *min {
                        pc += 1;
                    } else if count >= *max {
                        pc = *exit;
                    } else {
                        self.step()?;
                        if *greedy {
                            stack.push(Frame::Resume {
                                pc: *exit,
                                position,
                            });
                            pc += 1;
                        } else {
                            stack.push(Frame::Resume {
                                pc: pc + 1,
                                position,
                            });
                            pc = *exit;
                        }
                    }
                    true
                }
                Inst::LoopEnter { reg } => {
                    stack.push(Frame::Register {
                        index: 2 * reg + 1,
                        old: self.registers[2 * reg + 1],
                    });
                    self.registers[2 * reg + 1] = position;
                    pc += 1;
                    true
                }
                Inst::LoopTail { reg, head, exit } => {
                    let Inst::LoopHead { max, .. } = &insts[*head] else {
                        unreachable!("a loop head")
                    };
                    if position == self.registers[2 * reg + 1] && *max == usize::MAX {
                        // An unbounded repeat's iteration that matched nothing would match nothing
                        // again: stop here, as PCRE2's repeating bracket does. Its required
                        // iterations before, and those up to a bound, are copies of the group
                        // (`possess::expand`), which each run however little the one before matched.
                        pc = *exit;
                    } else {
                        let count = self.registers[2 * reg];
                        stack.push(Frame::Register {
                            index: 2 * reg,
                            old: count,
                        });
                        self.registers[2 * reg] = count + 1;
                        pc = *head;
                    }
                    true
                }
                Inst::Atomic { end: body_end } => {
                    self.step()?;
                    match self.run(pc + 1, position, End::Sub { required: None })? {
                        Some((stop, mut inner)) => {
                            Self::keep_undo(&mut stack, &mut inner);
                            self.pool.push(inner);
                            position = stop;
                            pc = body_end + 1;
                            true
                        }
                        None => false,
                    }
                }
                Inst::Look {
                    behind,
                    negate,
                    branches,
                    end: after,
                } => {
                    self.step()?;
                    let mut held = None;
                    for &(length, start) in branches {
                        let at = if *behind {
                            let Some(at) = position.checked_sub(length) else {
                                continue;
                            };
                            at
                        } else {
                            position
                        };
                        let required = behind.then_some(position);
                        if let Some((_, inner)) = self.run(start, at, End::Sub { required })? {
                            held = Some(inner);
                            break;
                        }
                    }
                    match (held, *negate) {
                        (Some(mut inner), false) => {
                            Self::keep_undo(&mut stack, &mut inner);
                            self.pool.push(inner);
                            pc = *after;
                            true
                        }
                        (Some(mut inner), true) => {
                            self.undo(&mut inner);
                            self.pool.push(inner);
                            false
                        }
                        (None, false) => false,
                        (None, true) => {
                            pc = *after;
                            true
                        }
                    }
                }
                Inst::SubEnd => match end {
                    End::Sub { required }
                        if required.is_none_or(|required| required == position) =>
                    {
                        return Ok(Some((position, stack)));
                    }
                    _ => false,
                },
                Inst::Keep => {
                    stack.push(Frame::Slot {
                        slot: 0,
                        old: self.slots[0],
                    });
                    self.slots[0] = position;
                    pc += 1;
                    true
                }
                Inst::Match => {
                    let empty_at_start = self.not_empty_at_start
                        && position == self.slots[0]
                        && position == self.search_start;
                    if !empty_at_start && matches!(end, End::Match) {
                        return Ok(Some((position, stack)));
                    }
                    false
                }
            };
            if matched {
                continue;
            }
            // Back to the last choice, undoing what was done since.
            loop {
                match stack.pop() {
                    None => {
                        self.pool.push(stack);
                        return Ok(None);
                    }
                    Some(Frame::Resume {
                        pc: resume,
                        position: at,
                    }) => {
                        pc = resume;
                        position = at;
                        break;
                    }
                    Some(Frame::Slot { slot, old }) => self.slots[slot] = old,
                    Some(Frame::Register { index, old }) => self.registers[index] = old,
                    Some(Frame::Open { group, old }) => self.opens[group] = old,
                    Some(Frame::Greedy {
                        inst,
                        min_position,
                        position: at,
                    }) => {
                        self.step()?;
                        let Inst::Repeat { next, .. } = &insts[inst] else {
                            unreachable!("a repeat")
                        };
                        // One byte fewer, or, when what follows must start with one of some bytes,
                        // back to the last place one is.
                        let shorter = match next {
                            Some(next) => match self.restart_before(inst, next, min_position, at) {
                                Some(found) => found,
                                None => continue,
                            },
                            None => at - 1,
                        };
                        if shorter > min_position {
                            stack.push(Frame::Greedy {
                                inst,
                                min_position,
                                position: shorter,
                            });
                        }
                        pc = inst + 1;
                        position = shorter;
                        break;
                    }
                    Some(Frame::Lazy {
                        inst,
                        max_position,
                        position: at,
                    }) => {
                        self.step()?;
                        let Inst::Repeat { set, next, .. } = &insts[inst] else {
                            unreachable!("a repeat")
                        };
                        // One byte more, or, when what follows must start with one of some bytes,
                        // on to the next place one is.
                        let mut longer = at;
                        let found = loop {
                            if longer >= max_position || !set.contains(subject[longer]) {
                                break None;
                            }
                            longer += 1;
                            if next.is_none_or(|next| {
                                subject.get(longer).is_some_and(|byte| next.contains(*byte))
                            }) {
                                break Some(longer);
                            }
                        };
                        if let Some(longer) = found {
                            if longer < max_position {
                                stack.push(Frame::Lazy {
                                    inst,
                                    max_position,
                                    position: longer,
                                });
                            }
                            pc = inst + 1;
                            position = longer;
                            break;
                        }
                    }
                }
            }
        }
    }
}
