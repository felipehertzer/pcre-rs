//! The shortest subject a match can need, decided as PCRE2 decides it (`find_minlength` in
//! pcre2_study.c), so searches give up where PHP's do.
//!
//! PCRE2 stops a search where less of the subject is left than this length. It is a lower bound,
//! except for one rule: a branch that refers back to the group it is in, as in `(a|\1b)`, is left
//! out of its group's minimum, on the grounds that another branch must end the recursion. So
//! `(\x41|\1{0,2})x` needs two bytes by PCRE2's count, though the second branch can match none,
//! and PHP finds nothing in a subject of one byte past where a search starts. PCRE2 reaches that
//! rule only for the first reference it measures to a group: later ones read what that one found.
//! A pattern that can match nothing, or that needs over a thousand groups measured, has no minimum.

use std::collections::HashMap;

use crate::parse::Node;
use crate::possess::{can_be_empty, is_single};

/// The longest minimum PCRE2 keeps (a 16-bit field).
const LONGEST: u32 = u16::MAX as u32;
/// PCRE2 measures back references only to groups up to this number.
const CACHED_GROUPS: usize = 128;

/// The measure gave up: no minimum.
struct GiveUp;

#[derive(Clone, Copy)]
struct Span {
    /// Where the node is in code order, and where what follows it starts.
    at: usize,
    end: usize,
    /// A group PCRE2 compiles as one that can repeat matching nothing (OP_SCBRA and the like),
    /// which it measures as 0.
    repeats_empty: bool,
}

struct Study<'n> {
    spans: HashMap<*const Node, Span>,
    /// Each group's first bracket in code order: what a back reference measures.
    first: HashMap<usize, &'n Node>,
    /// PCRE2's cache of back reference minima: `[0]` is the highest group set, -1 unset below it.
    cache: [i64; CACHED_GROUPS + 1],
    calls: u32,
}

/// A branch being measured.
struct Branch {
    length: u32,
    /// It refers back to a group it is in, or one being measured for it.
    recursive: bool,
}

/// What a group was measured last at this level: copies of a group follow each other.
#[derive(Default)]
struct Previous {
    group: Option<usize>,
    length: u32,
}

/// The shortest subject from a start a match can need, by PCRE2's count; 0 for none known.
pub(crate) fn minimum_length(root: &Node) -> usize {
    if can_be_empty(root) {
        return 0;
    }
    let mut highest_reference = 0;
    let mut study = Study {
        spans: HashMap::new(),
        first: HashMap::new(),
        cache: [0; CACHED_GROUPS + 1],
        calls: 0,
    };
    let mut at = 0;
    study.index(root, false, &mut at, &mut highest_reference);
    if highest_reference > CACHED_GROUPS {
        return 0;
    }
    match study.bracket(root, &mut Vec::new()) {
        Ok(length) => length.min(LONGEST) as usize,
        Err(GiveUp) => 0,
    }
}

impl<'n> Study<'n> {
    /// Numbers every node in code order, notes each group's first bracket and the highest group
    /// referred to.
    fn index(
        &mut self,
        node: &'n Node,
        repeated: bool,
        at: &mut usize,
        highest_reference: &mut usize,
    ) {
        let start = *at;
        *at += 1;
        match node {
            Node::Group(index, inner) => {
                if let Some(index) = index {
                    self.first.entry(*index).or_insert(node);
                }
                self.index(inner, false, at, highest_reference);
            }
            Node::Atomic(inner) | Node::Look { node: inner, .. } => {
                self.index(inner, false, at, highest_reference)
            }
            Node::Concat(items) | Node::Alternate(items) => {
                for item in items {
                    self.index(item, false, at, highest_reference);
                }
            }
            Node::Repeat {
                node: inner, max, ..
            } => self.index(inner, max.is_none(), at, highest_reference),
            Node::Optional { copies, .. } => {
                for copy in copies {
                    self.index(copy, false, at, highest_reference);
                }
            }
            Node::Backref { group, .. } => *highest_reference = (*highest_reference).max(*group),
            Node::Empty
            | Node::Byte(_)
            | Node::Set(..)
            | Node::Newline
            | Node::Assert(_)
            | Node::Keep => {}
        }
        let repeats_empty = repeated && can_be_empty(node);
        self.spans.insert(
            std::ptr::from_ref(node),
            Span {
                at: start,
                end: *at,
                repeats_empty,
            },
        );
    }

    /// A bracket's minimum: its shortest branch, leaving out the recursive ones after the first.
    fn bracket(&mut self, body: &'n Node, measuring: &mut Vec<*const Node>) -> Result<u32, GiveUp> {
        self.calls += 1;
        if self.calls > 1001 {
            return Err(GiveUp);
        }
        let branches: Vec<&Node> = match body {
            Node::Alternate(branches) => branches.iter().collect(),
            other => vec![other],
        };
        let mut length: Option<u32> = None;
        let mut previous = Previous::default();
        for branch in branches {
            let mut this = Branch {
                length: 0,
                recursive: false,
            };
            self.item(branch, &mut this, &mut previous, measuring)?;
            if length.is_none()
                || (!this.recursive && length.is_some_and(|length| this.length < length))
            {
                length = Some(this.length);
            }
            if length == Some(0) {
                return Ok(0);
            }
        }
        Ok(length.unwrap_or(0))
    }

    fn item(
        &mut self,
        node: &'n Node,
        branch: &mut Branch,
        previous: &mut Previous,
        measuring: &mut Vec<*const Node>,
    ) -> Result<(), GiveUp> {
        if branch.length >= LONGEST {
            // PCRE2 skips the rest of a branch this long.
            branch.length = LONGEST;
            return Ok(());
        }
        match node {
            // Optional brackets (after OP_BRAZERO) are skipped.
            Node::Empty
            | Node::Assert(_)
            | Node::Keep
            | Node::Look { .. }
            | Node::Optional { .. } => {}
            Node::Byte(_) | Node::Set(..) | Node::Newline => branch.length += 1,
            Node::Concat(items) => {
                for item in items {
                    self.item(item, branch, previous, measuring)?;
                }
            }
            Node::Alternate(_) => branch.length += self.bracket(node, measuring)?,
            Node::Group(Some(index), inner) => {
                self.capture(node, *index, inner, branch, previous, measuring)?
            }
            Node::Group(None, inner) | Node::Atomic(inner) => {
                branch.length += self.bracket(inner, measuring)?
            }
            Node::Backref { group, .. } => self.reference(node, *group, 1, branch, measuring)?,
            Node::Repeat {
                node: inner,
                min,
                max,
                kind,
            } => {
                if *max == Some(0) {
                    // PCRE2 compiles nothing for it.
                    return Ok(());
                }
                if is_single(inner) {
                    branch.length = branch.length.saturating_add(*min).min(LONGEST);
                    return Ok(());
                }
                if let Node::Backref { group, .. } = inner.as_ref() {
                    return self.reference(inner, *group, *min, branch, measuring);
                }
                if *min == 0 {
                    // An optional bracket (after OP_BRAZERO): skipped.
                    return Ok(());
                }
                let repeats_empty = self.spans[&std::ptr::from_ref(inner.as_ref())].repeats_empty;
                match inner.as_ref() {
                    Node::Group(Some(index), body) => {
                        self.capture(inner, *index, body, branch, previous, measuring)?
                    }
                    // A repeated atomic group stays one (OP_ONCE) unless the repeat is possessive.
                    Node::Atomic(body) if *kind != crate::parse::RepeatKind::Possessive => {
                        branch.length += self.bracket(body, measuring)?
                    }
                    // Unless it can repeat matching nothing (OP_SBRA and the like).
                    Node::Group(None, body) | Node::Atomic(body)
                        if !repeats_empty || max.is_some() =>
                    {
                        branch.length += self.bracket(body, measuring)?;
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    /// A capturing group: measured once for copies in a row.
    fn capture(
        &mut self,
        node: &'n Node,
        index: usize,
        body: &'n Node,
        branch: &mut Branch,
        previous: &mut Previous,
        measuring: &mut Vec<*const Node>,
    ) -> Result<(), GiveUp> {
        if previous.group != Some(index) {
            previous.group = Some(index);
            previous.length = if self.spans[&std::ptr::from_ref(node)].repeats_empty {
                0
            } else {
                self.bracket(body, measuring)?
            };
        }
        branch.length += previous.length;
        Ok(())
    }

    /// A back reference, `times` at least: the group's minimum, unless the reference is inside the
    /// group or one being measured for it, which marks the branch recursive.
    fn reference(
        &mut self,
        node: &'n Node,
        group: usize,
        times: u32,
        branch: &mut Branch,
        measuring: &mut Vec<*const Node>,
    ) -> Result<(), GiveUp> {
        let length = if usize::try_from(self.cache[0]).is_ok_and(|highest| group <= highest)
            && self.cache[group] >= 0
        {
            self.cache[group]
        } else {
            let Some(&target) = self.first.get(&group) else {
                return Err(GiveUp);
            };
            let target_span = self.spans[&std::ptr::from_ref(target)];
            let at = self.spans[&std::ptr::from_ref(node)].at;
            let target_pointer = std::ptr::from_ref(target);
            let mut length = 0;
            if (target_span.at < at && at < target_span.end) || measuring.contains(&target_pointer)
            {
                branch.recursive = true;
            } else if !target_span.repeats_empty {
                let Node::Group(_, body) = target else {
                    unreachable!("a group")
                };
                measuring.push(target_pointer);
                let measured = self.bracket(body, measuring);
                measuring.pop();
                length = i64::from(measured?);
            }
            self.cache[group] = length;
            let highest = usize::try_from(self.cache[0]).unwrap_or(0);
            if let Some(unset) = self.cache.get_mut(highest + 1..group) {
                unset.fill(-1);
            }
            self.cache[0] = group as i64;
            length
        };
        let length = u32::try_from(length).unwrap_or(0);
        branch.length = match length.checked_mul(times) {
            Some(total) if LONGEST - branch.length >= total => branch.length + total,
            _ => LONGEST,
        };
        Ok(())
    }
}
