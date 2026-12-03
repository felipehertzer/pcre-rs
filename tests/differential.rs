//! Random patterns and subjects, matched by this crate and by PCRE2 itself: the same groups at the
//! same offsets, from every start offset. PCRE2's interpreter is the reference, the system's (the
//! version PHP links, 10.49 for PHP 8.5): the JIT of 10.45 misses `c??a[a-c1]{0,2}` in "a. b",
//! which its interpreter and 10.49 find. `PCRE_RS_CASES` sets how many cases run (default 20,000)
//! and `PCRE_RS_SEED` the seed.

use pcre_rs::{ErrorKind, RegexBuilder};

/// Every group's (start, end), or None for a group that didn't take part.
type Groups = Vec<Option<(usize, usize)>>;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.below(items.len())]
    }

    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
}

const ATOMS: &[&str] = &[
    "a",
    "b",
    "c",
    "@",
    r"\.",
    " ",
    "-",
    "1",
    "A",
    ".",
    "[ab]",
    "[^a@]",
    "[a-c1]",
    "[[:alpha:]]",
    r"\d",
    r"\w",
    r"\s",
    r"\W",
    r"\D",
    r"\x41",
    r"\n",
    "[^\\n]",
];
const ASSERTIONS: &[&str] = &[r"\b", r"\B", "^", "$", r"\A", r"\z", r"\Z", r"\G"];
const QUANTIFIERS: &[&str] = &["*", "+", "?", "{0,2}", "{1,3}", "{2}", "{2,}", "{,2}"];
const SUFFIXES: &[&str] = &["", "", "?", "+"];

struct Generator {
    rng: Rng,
    groups: usize,
    /// Groups already closed, numbered and named: what a backreference may name. A reference to an
    /// open or later group is a separate test (`self_references`).
    closed: Vec<usize>,
    closed_names: Vec<String>,
    names: Vec<String>,
    self_references: bool,
}

impl Generator {
    /// A fixed-length piece for a lookbehind: atoms that each take one byte.
    fn fixed(&mut self) -> String {
        let length = 1 + self.rng.below(3);
        let branch = |generator: &mut Generator| -> String {
            (0..length)
                .map(|_| {
                    generator
                        .rng
                        .pick(&["a", "b", "@", r"\d", "[ab]", ".", r"\s"])
                        .to_owned()
                })
                .collect()
        };
        if self.rng.chance(30) {
            let first = branch(self);
            let second = branch(self);
            format!("{first}|{second}")
        } else {
            branch(self)
        }
    }

    fn atom(&mut self, depth: usize) -> String {
        let choice = self.rng.below(if depth >= 3 { 3 } else { 14 });
        match choice {
            0 | 1 => self.rng.pick(ATOMS).to_owned(),
            2 => self.rng.pick(ASSERTIONS).to_owned(),
            3 | 4 => {
                self.groups += 1;
                let number = self.groups;
                let text = format!("({})", self.alternation(depth + 1));
                self.closed.push(number);
                text
            }
            5 => format!("(?:{})", self.alternation(depth + 1)),
            6 => format!("(?>{})", self.alternation(depth + 1)),
            7 => format!("(?={})", self.alternation(depth + 1)),
            8 => format!("(?!{})", self.alternation(depth + 1)),
            9 => {
                let negate = if self.rng.chance(50) { "!" } else { "=" };
                format!("(?<{negate}{})", self.fixed())
            }
            10 if self.self_references && self.groups > 0 => {
                format!("\\{}", 1 + self.rng.below(self.groups))
            }
            10 if !self.closed.is_empty() => {
                format!("\\{}", self.closed[self.rng.below(self.closed.len())])
            }
            11 => {
                self.groups += 1;
                let number = self.groups;
                let name = format!("n{}", self.names.len());
                self.names.push(name.clone());
                let text = format!("(?<{name}>{})", self.alternation(depth + 1));
                self.closed.push(number);
                self.closed_names.push(name);
                text
            }
            12 if self.self_references && !self.names.is_empty() => {
                let name = self.names[self.rng.below(self.names.len())].clone();
                format!(r"\k<{name}>")
            }
            12 if !self.closed_names.is_empty() => {
                let name = self.closed_names[self.rng.below(self.closed_names.len())].clone();
                format!(r"\k<{name}>")
            }
            13 => format!("(?i:{})", self.alternation(depth + 1)),
            _ => self.rng.pick(ATOMS).to_owned(),
        }
    }

    fn concat(&mut self, depth: usize) -> String {
        let count = self.rng.below(4);
        let mut text = String::new();
        for _ in 0..=count {
            let atom = self.atom(depth);
            text.push_str(&atom);
            if self.rng.chance(35) && !atom.starts_with('\\') || self.rng.chance(10) {
                let quantifier = self.rng.pick(QUANTIFIERS);
                let suffix = self.rng.pick(SUFFIXES);
                text.push_str(quantifier);
                text.push_str(suffix);
            }
        }
        text
    }

    fn alternation(&mut self, depth: usize) -> String {
        let mut text = self.concat(depth);
        while self.rng.chance(25) {
            text.push('|');
            text.push_str(&self.concat(depth));
        }
        text
    }
}

fn subject(rng: &mut Rng) -> Vec<u8> {
    const BYTES: &[u8] = b"abc @.-1AB\n_";
    let length = rng.below(14);
    (0..length).map(|_| BYTES[rng.below(BYTES.len())]).collect()
}

/// Every group's (start, end) from PCRE2, or None for no match; Err for an error.
fn pcre2_captures(
    regex: &pcre2::bytes::Regex,
    subject: &[u8],
    start: usize,
) -> Result<Option<Groups>, ()> {
    let mut locations = regex.capture_locations();
    match regex.captures_read_at(&mut locations, subject, start) {
        Err(_) => Err(()),
        Ok(None) => Ok(None),
        Ok(Some(_)) => Ok(Some(
            (0..locations.len())
                .map(|index| locations.get(index))
                .collect(),
        )),
    }
}

fn ours_captures(
    regex: &pcre_rs::Regex,
    subject: &[u8],
    start: usize,
) -> Result<Option<Groups>, ()> {
    match regex.captures_at(subject, start) {
        Err(error) if error.kind() == ErrorKind::MatchLimit => Err(()),
        Err(error) => panic!("{error}"),
        Ok(None) => Ok(None),
        Ok(Some(found)) => Ok(Some(
            (0..found.len())
                .map(|index| found.get(index).map(|group| (group.start(), group.end())))
                .collect(),
        )),
    }
}

/// The version of the PCRE2 library the tests run with, as it reports itself ("10.49 2026-09-28").
fn loaded_pcre2_version() -> (u32, u32) {
    let mut text = [0u8; 64];
    // SAFETY: PCRE2_CONFIG_VERSION writes at most 24 code units, a NUL included, into the buffer.
    let written = unsafe {
        pcre2_sys::pcre2_config_8(pcre2_sys::PCRE2_CONFIG_VERSION, text.as_mut_ptr().cast())
    };
    assert!(written > 0, "PCRE2 reports no version");
    let text = std::ffi::CStr::from_bytes_until_nul(&text)
        .expect("a NUL-terminated version")
        .to_str()
        .expect("an ASCII version");
    let number = text.split(' ').next().unwrap_or_default();
    let (major, minor) = number.split_once('.').expect("major.minor");
    (
        major.parse().expect("a major version"),
        minor.parse().expect("a minor version"),
    )
}

#[test]
fn random_patterns_match_as_pcre2_matches_them() {
    let cases: usize = std::env::var("PCRE_RS_CASES")
        .ok()
        .and_then(|cases| cases.parse().ok())
        .unwrap_or(20_000);
    let seed: u64 = std::env::var("PCRE_RS_SEED")
        .ok()
        .and_then(|seed| seed.parse().ok())
        .unwrap_or(0x5eed_1234_abcd_ef01);
    let version = loaded_pcre2_version();
    assert!(
        version >= (10, 49),
        "comparing with PCRE2 {}.{}: install PCRE2 10.49 or later where pkg-config finds it",
        version.0,
        version.1
    );
    let mut rng = Rng(seed);
    let mut mismatches = Vec::new();
    let (mut compared, mut skipped, mut refused) = (0usize, 0usize, 0usize);
    for _ in 0..cases {
        let mut generator = Generator {
            rng: Rng(rng.next() | 1),
            groups: 0,
            closed: Vec::new(),
            closed_names: Vec::new(),
            names: Vec::new(),
            self_references: std::env::var("PCRE_RS_SELF_REFERENCES").is_ok(),
        };
        let pattern = generator.alternation(0);
        let (caseless, multiline, dotall) = (rng.chance(25), rng.chance(25), rng.chance(25));
        let Ok(reference) = pcre2::bytes::RegexBuilder::new()
            .caseless(caseless)
            .multi_line(multiline)
            .dotall(dotall)
            .build(&pattern)
        else {
            skipped += 1;
            continue;
        };
        let ours = match RegexBuilder::new()
            .caseless(caseless)
            .multi_line(multiline)
            .dotall(dotall)
            .build(&pattern)
        {
            Ok(ours) => ours,
            Err(error) => {
                refused += 1;
                if mismatches.len() < 20 {
                    mismatches.push(format!("{pattern:?} (i={caseless} m={multiline} s={dotall}): PCRE2 compiles it, we refuse: {error}"));
                }
                continue;
            }
        };
        for _ in 0..4 {
            let subject = subject(&mut rng);
            for start in 0..=subject.len() {
                let (Ok(expected), Ok(found)) = (
                    pcre2_captures(&reference, &subject, start),
                    ours_captures(&ours, &subject, start),
                ) else {
                    continue;
                };
                compared += 1;
                if expected != found
                    && mismatches.len() < 20
                    && !mismatches
                        .iter()
                        .any(|known: &String| known.starts_with(&format!("{pattern:?}")))
                {
                    mismatches.push(format!(
                        "{pattern:?} (i={caseless} m={multiline} s={dotall}) on {:?} from {start}: PCRE2 {expected:?}, ours {found:?}",
                        String::from_utf8_lossy(&subject)
                    ));
                }
            }
        }
    }
    eprintln!(
        "compared {compared} searches; {skipped} patterns PCRE2 refused; {refused} we refused"
    );
    assert!(
        mismatches.is_empty(),
        "{} mismatches:\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
}
