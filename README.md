# pcre-rs

`pcre-rs` matches regular expressions written in PCRE2's syntax, in pure Rust, and
gives the same answers as PHP's `preg_*` functions (PCRE2 10.49) for patterns without
the `/u` modifier: the same matches, the same groups, at the same byte offsets.

It is for moving code that leans on PCRE2 out of PHP without changing what its
patterns match: lookbehind, backreferences, atomic groups and possessive quantifiers,
over bytes, with PCRE2's own decisions where they change the answer.

## Features

- PCRE2 syntax: groups (numbered, named, non-capturing, atomic), alternation, greedy,
  lazy and possessive quantifiers, `{,n}`, classes with POSIX names, lookahead and
  fixed-length lookbehind, backreferences (`\1`, `\g{-1}`, `\k<name>`, `(?P=name)`),
  `\K`, `\R`, `\Q…\E`, inline options (`(?imnsxxU)`, `(?^)`), comments.
- Matched over bytes, as PCRE2 without UTF: `.`, `\w`, `\d`, `\s` and case folding are
  ASCII, counted repeats count bytes, offsets are byte offsets.
- `find_iter` and `captures_iter` move on as `preg_match_all` does: after an empty
  match they look for a non-empty one at the same place, then one byte on.
- PCRE2's decisions that change what matches, made as PCRE2 makes them:
  - auto-possessification, with its flaw around optional groups: `a*(?:1)?+a` never
    matches `aa`, in PHP or here;
  - the minimum subject length, which leaves out a branch that refers back to its own
    group: `(\x41|\1{0,2})x` doesn't match `x`;
  - counted repeats of groups and lookarounds run as copies, as PCRE2 compiles them, so
    `(?=(\1+|a)){2}` captures `aa` in `aacc`;
  - groups nest at most 250 deep.
- A match limit like PCRE2's (10,000,000 steps by default): a search that would run away
  stops with `ErrorKind::MatchLimit`.
- Long runs of the same bytes don't make it quadratic: a repeat's run, where to give bytes
  back to, and whether a branch can still match are each found once per search.
- No dependencies and no `unsafe`.

## Installation

```toml
[dependencies]
pcre-rs = { git = "https://github.com/felipehertzer/pcre-rs", tag = "v0.1.1" }
```

The crate is `pcre-rs`; in code it is `pcre_rs`. It uses edition 2024 and is built and
tested on stable Rust 1.100.

## Quick start

```rust
use pcre_rs::{Regex, RegexBuilder};

let status = Regex::new(r"(?<![\d.])([245])\.(\d{1,3})\.(\d{1,3})(?!\d|\.\d)")?;
let found = status.captures(b"host said 550 5.1.1 user unknown")?.unwrap();
assert_eq!(found.get(0).unwrap().as_bytes(), b"5.1.1");
assert_eq!(found.get(1).unwrap().range(), 14..15);

// The options of PHP's modifiers: i, m, s, x, xx, U, D, n.
let field = RegexBuilder::new()
    .caseless(true)
    .multi_line(true)
    .build(r"^(?<name>[a-z-]+):\s*(?<value>.*)$")?;
for found in field.captures_iter(b"Action: failed\nStatus: 5.1.1\n") {
    let found = found?;
    println!("{:?}", found.name("value").unwrap().as_bytes());
}
```

Searching returns `Result`: the only error a search gives is the match limit.

## Not supported

These compile to an error naming what isn't supported: recursion and subroutine calls,
conditional groups, branch reset groups `(?|…)`, backtracking control verbs `(*…)`,
callouts, `\p`, `\P`, `\X`, `\C`, and the UTF mode. Duplicate group names are refused,
`(?J)` or not.

PCRE2 refuses a pattern whose compiled code would pass 64 KB ("regular expression is too
large", as `(?:a){0,5000}` does); this crate compiles it.

## Parity with PCRE2 and PHP

`tests/differential.rs` builds random patterns and subjects (assertions, lookarounds,
backreferences, atomic groups, lazy and possessive quantifiers, counted repeats) and
compares every group of every match, from every start offset, with PCRE2's interpreter:
the system's PCRE2, found through pkg-config, version 10.49 or later as PHP 8.5 links.
1,000,000 patterns over ten seeds and 1,500,000 with backreferences to open and later
groups match.

`tests/php.rs` holds what PHP 8.5 answers where PCRE2's decisions show, checked with and
without its JIT. `tests/limits.rs` compiles and matches patterns as deep as PHP allows on
a thread with a test thread's stack.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

The differential tests need PCRE2 10.49 or later where pkg-config finds it
(`brew install pcre2`). `PCRE_RS_CASES` sets how many patterns they try (20,000 by
default), `PCRE_RS_SEED` the seed, and `PCRE_RS_SELF_REFERENCES=1` lets
backreferences name a group that is still open or comes later:

```bash
PCRE_RS_CASES=100000 PCRE_RS_SEED=7 cargo test --release --test differential
```

Time patterns that read bounce notices on inputs built to make a backtracking matcher
slow:

```bash
cargo run --release --example pathological
```

The pre-push hook in `.githooks` runs the checks on the commits being pushed. Turn it
on once per clone:

```bash
git config core.hooksPath .githooks
```

## License

MIT
