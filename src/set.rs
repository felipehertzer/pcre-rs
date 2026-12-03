//! A set of bytes: what one step of a pattern may consume.

#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub(crate) struct ByteSet([u64; 4]);

impl std::fmt::Debug for ByteSet {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let bytes: Vec<String> = self
            .iter()
            .map(|byte| format!("{:?}", byte as char))
            .collect();
        write!(formatter, "[{}]", bytes.join(""))
    }
}

impl ByteSet {
    pub(crate) const EMPTY: ByteSet = ByteSet([0; 4]);
    pub(crate) const FULL: ByteSet = ByteSet([u64::MAX; 4]);

    pub(crate) fn single(byte: u8) -> ByteSet {
        let mut set = ByteSet::EMPTY;
        set.insert(byte);
        set
    }

    pub(crate) fn range(low: u8, high: u8) -> ByteSet {
        let mut set = ByteSet::EMPTY;
        set.insert_range(low, high);
        set
    }

    pub(crate) fn of(bytes: &[u8]) -> ByteSet {
        let mut set = ByteSet::EMPTY;
        for &byte in bytes {
            set.insert(byte);
        }
        set
    }

    #[inline]
    pub(crate) fn contains(&self, byte: u8) -> bool {
        self.0[usize::from(byte >> 6)] >> (byte & 63) & 1 == 1
    }

    pub(crate) fn insert(&mut self, byte: u8) {
        self.0[usize::from(byte >> 6)] |= 1 << (byte & 63);
    }

    pub(crate) fn insert_range(&mut self, low: u8, high: u8) {
        for byte in low..=high {
            self.insert(byte);
        }
    }

    pub(crate) fn union(&mut self, other: &ByteSet) {
        for (word, other) in self.0.iter_mut().zip(other.0) {
            *word |= other;
        }
    }

    pub(crate) fn negated(&self) -> ByteSet {
        ByteSet(self.0.map(|word| !word))
    }

    pub(crate) fn is_disjoint(&self, other: &ByteSet) -> bool {
        self.0
            .iter()
            .zip(other.0)
            .all(|(word, other)| word & other == 0)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = u8> + '_ {
        (0..=255u8).filter(|byte| self.contains(*byte))
    }

    /// Add the other case of every ASCII letter in the set: PCRE2's default character tables, which
    /// fold ASCII letters only.
    pub(crate) fn fold_ascii_case(&mut self) {
        for byte in b'a'..=b'z' {
            if self.contains(byte) || self.contains(byte.to_ascii_uppercase()) {
                self.insert(byte);
                self.insert(byte.to_ascii_uppercase());
            }
        }
    }

    /// `\d`: the ASCII digits.
    pub(crate) fn digit() -> ByteSet {
        ByteSet::range(b'0', b'9')
    }

    /// `\s`: space, tab, line feed, vertical tab, form feed and carriage return.
    pub(crate) fn space() -> ByteSet {
        ByteSet::of(b" \t\n\x0b\x0c\r")
    }

    /// `\w`: ASCII letters, digits and the underscore.
    pub(crate) fn word() -> ByteSet {
        let mut set = ByteSet::range(b'a', b'z');
        set.insert_range(b'A', b'Z');
        set.insert_range(b'0', b'9');
        set.insert(b'_');
        set
    }

    /// `\h`: horizontal white space a byte can be (tab, space, no-break space U+00A0).
    pub(crate) fn horizontal_space() -> ByteSet {
        ByteSet::of(b"\t \xa0")
    }

    /// `\v`: vertical white space a byte can be (LF, VT, FF, CR, NEL U+0085).
    pub(crate) fn vertical_space() -> ByteSet {
        ByteSet::of(b"\n\x0b\x0c\r\x85")
    }

    /// A POSIX class, `[:name:]`, as PCRE2's default (C locale) tables define it.
    pub(crate) fn posix(name: &str) -> Option<ByteSet> {
        let mut set = ByteSet::EMPTY;
        match name {
            "alpha" => {
                set.insert_range(b'a', b'z');
                set.insert_range(b'A', b'Z');
            }
            "digit" => set = ByteSet::digit(),
            "alnum" => {
                set = ByteSet::word();
                set.0[1] &= !(1 << (b'_' - 64));
            }
            "upper" => set.insert_range(b'A', b'Z'),
            "lower" => set.insert_range(b'a', b'z'),
            "space" => set = ByteSet::space(),
            "blank" => set = ByteSet::of(b" \t"),
            "cntrl" => {
                set.insert_range(0, 31);
                set.insert(127);
            }
            "graph" => set.insert_range(33, 126),
            "print" => set.insert_range(32, 126),
            "punct" => {
                for byte in 33..=126u8 {
                    if !byte.is_ascii_alphanumeric() {
                        set.insert(byte);
                    }
                }
            }
            "xdigit" => {
                set = ByteSet::digit();
                set.insert_range(b'a', b'f');
                set.insert_range(b'A', b'F');
            }
            "word" => set = ByteSet::word(),
            "ascii" => set.insert_range(0, 127),
            _ => return None,
        }
        Some(set)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sets_hold_what_was_put_in() {
        let mut set = ByteSet::range(b'a', b'c');
        assert!(set.contains(b'b') && !set.contains(b'd'));
        set.fold_ascii_case();
        assert!(set.contains(b'B'));
        assert!(ByteSet::digit().is_disjoint(&ByteSet::space()));
        assert!(
            ByteSet::posix("alnum").unwrap().contains(b'z')
                && !ByteSet::posix("alnum").unwrap().contains(b'_')
        );
        assert_eq!(ByteSet::FULL.negated(), ByteSet::EMPTY);
    }
}
