//! PCRE2's auto-possessification, decided as PCRE2 decides it, so patterns match as in PHP.
//!
//! PCRE2 makes a repeat of one item possessive (`a*` becomes `a*+`) when what follows can never
//! start with a byte the repeat takes. It decides by walking its compiled code after the repeat
//! (`compare_opcodes` in pcre2_auto_possess.c), and the walk has a flaw: checking what follows an
//! optional group, or a branch before a group's last, it starts a fresh walk, which forgets the
//! repeat is outside any atomic group it then reaches the end of, and it answers as if the repeat
//! were inside. So `a*(?:1)?+a`, which PCRE2 compiles as `a*(?>(?:1)?)a`, never matches "aa" in
//! PHP. A possessive repeat that should not be one changes what matches; one that is safe changes
//! nothing. So this module walks a layout of what PCRE2 would compile, with PCRE2's comparisons, and
//! the compiler makes possessive what it says, besides what it proves safe itself.
//!
//! `expand` first rewrites counted repeats of groups as PCRE2 compiles them, as copies of the
//! group, since one repeat can be possessive in one copy and not in the next.

use std::collections::HashMap;

use crate::parse::{Assertion, CharType, Form, Node, RepeatKind};
use crate::set::ByteSet;

/// Whether a node repeats as a single item (a character, a type, a class, `\R`) rather than as a group.
pub(crate) fn is_single(node: &Node) -> bool {
    matches!(node, Node::Byte(_) | Node::Set(..) | Node::Newline)
}

/// Whether a node can match without consuming a byte, as PCRE2 judges a group it repeats.
pub(crate) fn can_be_empty(node: &Node) -> bool {
    match node {
        Node::Empty | Node::Assert(_) | Node::Look { .. } | Node::Keep | Node::Backref { .. } => {
            true
        }
        Node::Byte(_) | Node::Set(..) | Node::Newline => false,
        Node::Group(_, inner) | Node::Atomic(inner) => can_be_empty(inner),
        Node::Concat(items) => items.iter().all(can_be_empty),
        Node::Alternate(branches) => branches.iter().any(can_be_empty),
        Node::Repeat { node, min, .. } => *min == 0 || can_be_empty(node),
        Node::Optional { .. } => true,
    }
}

/// `node` with every counted repeat of a group written as PCRE2 compiles it: the group once per
/// required iteration, then nested optional copies up to the maximum, or a repeating last copy when
/// there is none; a possessive one inside an atomic group, unless it is unbounded with a minimum
/// below two. What is left are repeats of 0 or 1 to 1 or unbounded.
pub(crate) fn expand(node: Node) -> Node {
    match node {
        Node::Group(index, inner) => Node::Group(index, Box::new(expand(*inner))),
        Node::Atomic(inner) => Node::Atomic(Box::new(expand(*inner))),
        Node::Look {
            behind,
            negate,
            node: inner,
        } => Node::Look {
            behind,
            negate,
            node: Box::new(expand(*inner)),
        },
        Node::Concat(items) => Node::Concat(items.into_iter().map(expand).collect()),
        Node::Alternate(branches) => Node::Alternate(branches.into_iter().map(expand).collect()),
        Node::Repeat {
            node: inner,
            min,
            max,
            kind,
        } => {
            let inner = expand(*inner);
            if is_single(&inner)
                || matches!(
                    inner,
                    Node::Backref { .. } | Node::Assert(_) | Node::Keep | Node::Empty
                )
            {
                return Node::Repeat {
                    node: Box::new(inner),
                    min,
                    max,
                    kind,
                };
            }
            // An assertion repeated without limit repeats once more than its minimum.
            let max = if matches!(inner, Node::Look { .. }) && max.is_none() {
                Some(min + 1)
            } else {
                max
            };
            group_repeat(inner, min, max, kind)
        }
        other => other,
    }
}

fn repeat(node: Node, min: u32, max: Option<u32>, kind: RepeatKind) -> Node {
    Node::Repeat {
        node: Box::new(node),
        min,
        max,
        kind,
    }
}

/// `remaining` optional copies, as PCRE2 nests them: `(?:G(?:G(?:G)?)?)?`.
fn optional_copies(group: &Node, remaining: u32, kind: RepeatKind) -> Node {
    if remaining == 1 {
        return repeat(group.clone(), 0, Some(1), kind);
    }
    Node::Optional {
        copies: (0..remaining).map(|_| group.clone()).collect(),
        kind,
    }
}

fn group_repeat(group: Node, min: u32, max: Option<u32>, kind: RepeatKind) -> Node {
    let possessive = kind == RepeatKind::Possessive;
    let each = if kind == RepeatKind::Lazy {
        RepeatKind::Lazy
    } else {
        RepeatKind::Greedy
    };
    if min == 1 && max == Some(1) && !possessive {
        return group;
    }
    if max == Some(0) {
        return Node::Empty;
    }
    let Some(max) = max else {
        if possessive {
            // A possessive bracket (OP_BRAPOS): an atomic group around its earlier copies only.
            let last = repeat(group.clone(), min.min(1), None, RepeatKind::Possessive);
            if min < 2 {
                return last;
            }
            let mut items: Vec<Node> = (1..min).map(|_| group.clone()).collect();
            items.push(last);
            return Node::Atomic(Box::new(Node::Concat(items)));
        }
        if min == 0 {
            return repeat(group, 0, None, each);
        }
        let mut items: Vec<Node> = (1..min).map(|_| group.clone()).collect();
        items.push(repeat(group, 1, None, each));
        return if items.len() == 1 {
            items.pop().expect("a copy")
        } else {
            Node::Concat(items)
        };
    };
    let mut items: Vec<Node> = (0..min).map(|_| group.clone()).collect();
    if max > min {
        items.push(optional_copies(&group, max - min, each));
    }
    let expanded = if items.len() == 1 {
        items.pop().expect("a copy")
    } else {
        Node::Concat(items)
    };
    if possessive {
        Node::Atomic(Box::new(expanded))
    } else {
        expanded
    }
}

/// A one-byte item as PCRE2's auto-possessification sees it.
#[derive(Clone, Debug)]
enum Item {
    /// OP_CHAR, or OP_CHARI: the character and its other case.
    Chars(Vec<u8>),
    /// OP_NOT or OP_NOTI: the characters left out.
    Not(Vec<u8>),
    Type(Ty),
    Class(ByteSet),
}

/// The types of PCRE2's table of type pairs (`autoposstab`), in its order, and the end assertions
/// it also compares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ty {
    NotDigit = 0,
    Digit = 1,
    NotSpace = 2,
    Space = 3,
    NotWord = 4,
    Word = 5,
    Any = 6,
    AllAny = 7,
    AnyNewline = 11,
    NotHorizontalSpace = 12,
    HorizontalSpace = 13,
    NotVerticalSpace = 14,
    VerticalSpace = 15,
    /// `\Z`, and `$` (OP_EODN, OP_DOLL: compared alike).
    EndOrNewline = 17,
    /// `\z` (OP_EOD).
    End = 18,
    /// `$` with multiline (OP_DOLLM).
    LineEnd = 20,
}

/// pcre2_auto_possess.c's autoposstab: whether a repeat of the row's type can be possessive before
/// the column's.
const TYPE_PAIRS: [[u8; 21]; 17] = [
    [
        0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0,
    ],
    [
        1, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0, 1, 1, 1, 1,
    ],
    [
        0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0, 1, 1, 1, 1,
    ],
    [
        0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0,
    ],
    [
        0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0,
    ],
    [
        0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0, 1, 1, 1, 1,
    ],
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0,
    ],
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0,
    ],
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0,
    ],
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ],
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ],
    [
        0, 1, 0, 1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0,
    ],
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0,
    ],
    [
        0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 1, 0, 0, 1, 0, 0, 1, 0, 0,
    ],
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 1, 0, 0,
    ],
    [
        0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 1, 0, 0,
    ],
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0,
    ],
];

fn ty(kind: CharType) -> Ty {
    match kind {
        CharType::NotDigit => Ty::NotDigit,
        CharType::Digit => Ty::Digit,
        CharType::NotSpace => Ty::NotSpace,
        CharType::Space => Ty::Space,
        CharType::NotWord => Ty::NotWord,
        CharType::Word => Ty::Word,
        CharType::Any => Ty::Any,
        CharType::AllAny => Ty::AllAny,
        CharType::NotHorizontalSpace => Ty::NotHorizontalSpace,
        CharType::HorizontalSpace => Ty::HorizontalSpace,
        CharType::NotVerticalSpace => Ty::NotVerticalSpace,
        CharType::VerticalSpace => Ty::VerticalSpace,
    }
}

fn other_case(byte: u8) -> Vec<u8> {
    if byte.is_ascii_alphabetic() {
        vec![byte, byte ^ 0x20]
    } else {
        vec![byte]
    }
}

fn item(node: &Node) -> Option<Item> {
    Some(match node {
        Node::Byte(byte) => Item::Chars(vec![*byte]),
        Node::Set(_, Form::CharCaseless(byte)) => Item::Chars(other_case(*byte)),
        Node::Set(_, Form::Not(byte)) => Item::Not(vec![*byte]),
        Node::Set(_, Form::NotCaseless(byte)) => Item::Not(other_case(*byte)),
        Node::Set(_, Form::Type(kind)) => Item::Type(ty(*kind)),
        Node::Set(set, Form::Class) => Item::Class(*set),
        Node::Newline => Item::Type(Ty::AnyNewline),
        _ => return None,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Bracket {
    Bra,
    Cbra,
    /// A repeated group that can match nothing (OP_SBRA, OP_SCBRA).
    Sbra,
    Once,
    Assert,
    AssertNot,
    AssertBack,
    AssertBackNot,
    /// A possessively repeated group (OP_BRAPOS and the like).
    Pos,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ket {
    /// The end of a group that doesn't repeat (OP_KET).
    Plain,
    /// The end of a repeating group (OP_KETRMAX, OP_KETRMIN).
    Repeat,
    /// The end of a possessively repeating group (OP_KETRPOS).
    Pos,
}

#[derive(Clone, Debug)]
enum Op {
    Item {
        item: Item,
        may_be_empty: bool,
    },
    /// What PCRE2's auto-possessification can't compare: an assertion, a backreference, `\K`,
    /// OP_BRAPOSZERO.
    Other,
    Open {
        kind: Bracket,
        alts: Vec<usize>,
        ket: usize,
    },
    Alt {
        ket: usize,
    },
    Ket {
        kind: Ket,
        open: usize,
    },
    /// OP_BRAZERO or OP_BRAMINZERO: the group that follows is optional.
    Zero,
    End,
}

/// A repeat to decide: its item, whether it is greedy, and where its layout goes on.
struct Base {
    item: Item,
    greedy: bool,
    next: usize,
    node: *const Node,
}

struct Layout {
    ops: Vec<Op>,
    bases: Vec<Base>,
}

impl Layout {
    fn push(&mut self, op: Op) -> usize {
        self.ops.push(op);
        self.ops.len() - 1
    }

    fn bracket(&mut self, kind: Bracket, body: &Node, ket: Ket) {
        let open = self.push(Op::Open {
            kind,
            alts: Vec::new(),
            ket: 0,
        });
        let mut alts = Vec::new();
        if let Node::Alternate(branches) = body {
            for (index, branch) in branches.iter().enumerate() {
                if index > 0 {
                    alts.push(self.push(Op::Alt { ket: 0 }));
                }
                self.lay(branch);
            }
        } else {
            self.lay(body);
        }
        let end = self.push(Op::Ket { kind: ket, open });
        for alt in &alts {
            self.ops[*alt] = Op::Alt { ket: end };
        }
        self.ops[open] = Op::Open {
            kind,
            alts,
            ket: end,
        };
    }

    /// A group's bracket, `kind` overriding its own.
    fn group(&mut self, group: &Node, kind: Option<Bracket>, ket: Ket) {
        match group {
            Node::Group(index, inner) => self.bracket(
                kind.unwrap_or(if index.is_some() {
                    Bracket::Cbra
                } else {
                    Bracket::Bra
                }),
                inner,
                ket,
            ),
            Node::Atomic(inner) => self.bracket(kind.unwrap_or(Bracket::Once), inner, ket),
            Node::Look {
                behind,
                negate,
                node: inner,
            } => {
                let own = match (behind, negate) {
                    (false, false) => Bracket::Assert,
                    (false, true) => Bracket::AssertNot,
                    (true, false) => Bracket::AssertBack,
                    (true, true) => Bracket::AssertBackNot,
                };
                self.bracket(kind.unwrap_or(own), inner, ket);
            }
            other => self.bracket(kind.unwrap_or(Bracket::Bra), other, ket),
        }
    }

    fn lay(&mut self, node: &Node) {
        match node {
            Node::Empty => {}
            Node::Optional { copies, .. } => {
                // As PCRE2 nests them, (?:G(?:G(?:G)?)?)?: an optional bracket around each copy and
                // the ones after it, and the last copy optional on its own.
                let mut opens = Vec::with_capacity(copies.len());
                for (index, copy) in copies.iter().enumerate() {
                    self.push(Op::Zero);
                    if index + 1 == copies.len() {
                        self.group(copy, None, Ket::Plain);
                    } else {
                        opens.push(self.push(Op::Open {
                            kind: Bracket::Bra,
                            alts: Vec::new(),
                            ket: 0,
                        }));
                        self.lay(copy);
                    }
                }
                for open in opens.into_iter().rev() {
                    let ket = self.push(Op::Ket {
                        kind: Ket::Plain,
                        open,
                    });
                    self.ops[open] = Op::Open {
                        kind: Bracket::Bra,
                        alts: Vec::new(),
                        ket,
                    };
                }
            }
            Node::Byte(_) | Node::Set(..) | Node::Newline => {
                self.push(Op::Item {
                    item: item(node).expect("an item"),
                    may_be_empty: false,
                });
            }
            Node::Assert(Assertion::SubjectEnd) => {
                self.push(Op::Item {
                    item: Item::Type(Ty::End),
                    may_be_empty: false,
                });
            }
            Node::Assert(Assertion::SubjectEndOrFinalNewline) => {
                self.push(Op::Item {
                    item: Item::Type(Ty::EndOrNewline),
                    may_be_empty: false,
                });
            }
            Node::Assert(Assertion::LineEnd) => {
                self.push(Op::Item {
                    item: Item::Type(Ty::LineEnd),
                    may_be_empty: false,
                });
            }
            Node::Assert(_) | Node::Keep | Node::Backref { .. } => {
                self.push(Op::Other);
            }
            Node::Group(..) | Node::Atomic(_) | Node::Look { .. } => {
                self.group(node, None, Ket::Plain)
            }
            Node::Concat(items) => {
                for item in items {
                    self.lay(item);
                }
            }
            Node::Alternate(_) => self.bracket(Bracket::Bra, node, Ket::Plain),
            Node::Repeat {
                node: inner,
                min,
                max,
                kind,
            } => {
                if *max == Some(0) {
                    return;
                }
                if is_single(inner) {
                    let op = self.push(Op::Item {
                        item: item(inner).expect("an item"),
                        may_be_empty: *min == 0,
                    });
                    if Some(*min) != *max && *kind != RepeatKind::Possessive {
                        let Op::Item { item, .. } = &self.ops[op] else {
                            unreachable!("an item")
                        };
                        let item = item.clone();
                        self.bases.push(Base {
                            item,
                            greedy: *kind == RepeatKind::Greedy,
                            next: op + 1,
                            node: std::ptr::from_ref(node),
                        });
                    }
                    return;
                }
                if !matches!(
                    inner.as_ref(),
                    Node::Group(..) | Node::Atomic(_) | Node::Look { .. }
                ) {
                    self.push(Op::Other);
                    return;
                }
                let repeating = if can_be_empty(inner) {
                    Some(Bracket::Sbra)
                } else {
                    None
                };
                match (min, max, kind) {
                    (0, Some(1), _) => {
                        self.push(Op::Zero);
                        self.group(inner, None, Ket::Plain);
                    }
                    (_, None, RepeatKind::Possessive) => {
                        if *min == 0 {
                            self.push(Op::Other);
                        }
                        self.group(inner, Some(Bracket::Pos), Ket::Pos);
                    }
                    (0, None, _) => {
                        self.push(Op::Zero);
                        self.group(inner, repeating, Ket::Repeat);
                    }
                    (1, None, _) => self.group(inner, repeating, Ket::Repeat),
                    _ => {
                        self.push(Op::Other);
                    }
                }
            }
        }
    }

    /// compare_opcodes: whether `base` can be possessive, from the layout at `code` on.
    fn compare(&self, mut code: usize, base: &Base, budget: &mut i32) -> bool {
        *budget -= 1;
        if *budget <= 0 {
            return false;
        }
        let mut entered_a_group = false;
        loop {
            // At the end of a branch, skip to the end of the group and process it.
            if let Op::Alt { ket } = &self.ops[code] {
                code = *ket;
            }
            match &self.ops[code] {
                Op::End => return base.greedy,
                Op::Ket {
                    kind: Ket::Plain | Ket::Pos,
                    open,
                } => {
                    if !base.greedy {
                        return false;
                    }
                    let Op::Open { kind, .. } = &self.ops[*open] else {
                        unreachable!("an open bracket")
                    };
                    if matches!(
                        kind,
                        Bracket::Once
                            | Bracket::Assert
                            | Bracket::AssertNot
                            | Bracket::AssertBack
                            | Bracket::AssertBackNot
                    ) {
                        return !entered_a_group;
                    }
                    code += 1;
                }
                Op::Open {
                    kind: Bracket::Once | Bracket::Bra | Bracket::Cbra,
                    alts,
                    ..
                } => {
                    // Each branch but the last is walked on its own; the last, from here.
                    let mut branch = code + 1;
                    for alt in alts {
                        if !self.compare(branch, base, budget) {
                            return false;
                        }
                        branch = alt + 1;
                    }
                    code = branch;
                    entered_a_group = true;
                }
                Op::Zero => {
                    let Op::Open {
                        kind: Bracket::Once | Bracket::Bra | Bracket::Cbra,
                        ket,
                        ..
                    } = &self.ops[code + 1]
                    else {
                        return false;
                    };
                    if !self.compare(ket + 1, base, budget) {
                        return false;
                    }
                    code += 1;
                }
                Op::Item { item, may_be_empty } => {
                    if !accepted(&base.item, item) {
                        return false;
                    }
                    if !may_be_empty {
                        return true;
                    }
                    code += 1;
                }
                Op::Other
                | Op::Open { .. }
                | Op::Ket {
                    kind: Ket::Repeat, ..
                }
                | Op::Alt { .. } => return false,
            }
        }
    }
}

fn is_space(byte: u8) -> bool {
    ByteSet::space().contains(byte)
}

fn is_word(byte: u8) -> bool {
    byte < 255 && ByteSet::word().contains(byte)
}

/// Whether `base` and `next` share no byte, as PCRE2 compares their opcodes.
fn accepted(base: &Item, next: &Item) -> bool {
    let (chars, other) = match (base, next) {
        (Item::Chars(chars), other) | (other, Item::Chars(chars)) => (chars, other),
        _ => {
            let (set, other) = match (base, next) {
                (Item::Class(set), other) | (other, Item::Class(set)) => (set, other),
                (Item::Type(left), Item::Type(right)) => {
                    let (left, right) = (*left as usize, *right as usize);
                    return left < TYPE_PAIRS.len() && TYPE_PAIRS[left][right] == 1;
                }
                _ => return false,
            };
            let compared = match other {
                Item::Class(other) => *other,
                Item::Type(Ty::Digit) => ByteSet::digit(),
                Item::Type(Ty::NotDigit) => ByteSet::digit().negated(),
                Item::Type(Ty::Space) => ByteSet::space(),
                Item::Type(Ty::NotSpace) => ByteSet::space().negated(),
                Item::Type(Ty::Word) => ByteSet::word(),
                Item::Type(Ty::NotWord) => ByteSet::word().negated(),
                _ => return false,
            };
            return set.is_disjoint(&compared);
        }
    };
    chars.iter().all(|&byte| match other {
        Item::Chars(others) => !others.contains(&byte),
        Item::Not(left_out) => left_out.contains(&byte),
        Item::Type(Ty::Digit) => !byte.is_ascii_digit(),
        Item::Type(Ty::NotDigit) => byte.is_ascii_digit(),
        Item::Type(Ty::Space) => !is_space(byte),
        Item::Type(Ty::NotSpace) => is_space(byte),
        Item::Type(Ty::Word) => !is_word(byte),
        Item::Type(Ty::NotWord) => is_word(byte),
        Item::Type(Ty::HorizontalSpace) => !ByteSet::horizontal_space().contains(byte),
        Item::Type(Ty::NotHorizontalSpace) => ByteSet::horizontal_space().contains(byte),
        Item::Type(Ty::AnyNewline | Ty::VerticalSpace) => !ByteSet::vertical_space().contains(byte),
        Item::Type(Ty::NotVerticalSpace) => ByteSet::vertical_space().contains(byte),
        Item::Type(Ty::EndOrNewline) => !ByteSet::vertical_space().contains(byte),
        Item::Type(Ty::End) => true,
        Item::Class(set) => !set.contains(byte),
        Item::Type(Ty::Any | Ty::AllAny | Ty::LineEnd) => false,
    })
}

/// The repeats PCRE2 makes possessive in `root` (an expanded pattern), by their node.
pub(crate) fn possessive_repeats(root: &Node) -> HashMap<*const Node, bool> {
    let mut layout = Layout {
        ops: Vec::new(),
        bases: Vec::new(),
    };
    layout.bracket(Bracket::Bra, root, Ket::Plain);
    layout.push(Op::End);
    // One budget for the whole pattern, as PCRE2's: past it, nothing more is made possessive.
    let mut budget = 1000;
    layout
        .bases
        .iter()
        .map(|base| (base.node, layout.compare(base.next, base, &mut budget)))
        .collect()
}
