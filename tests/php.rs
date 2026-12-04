//! What PHP 8.5's preg_match (PCRE2 10.49) answers, with and without its JIT, where it is not what
//! the pattern says or is easy to get wrong: its auto-possessification reads a repeated group
//! inside an atomic group as one that must match; its minimum length leaves out a branch that refers
//! back to its own group; a repeated lookaround runs again. Each case is as PHP printed it.

use pcre_rs::Regex;

/// Every group's (start, end), or None for a group that didn't take part.
type Groups = Vec<Option<(usize, usize)>>;
/// A pattern, a subject, and where PHP's first match is.
type Case<'a> = (&'a str, &'a str, Option<(usize, usize)>);

#[test]
fn repeated_groups_inside_atomic_groups_are_read_as_php_reads_them() {
    let cases: &[Case] = &[
        ("a*(?:1)?+a", "aa", None),
        ("a*(?:1|b)?+a", "aa", None),
        ("a*(1)?+a", "aa", None),
        ("a*(?:1){0,2}+(?:x)?a", "aa", None),
        ("[ab]*(?:1)?+b", "ab", None),
        ("a*?(?:1)?+a", "aa", Some((0, 1))),
        ("a+(?:1)?+a", "aa", None),
        ("a{0,3}(?:1)?+a", "aa", None),
        ("(?:a)*(?:1)?+a", "aa", Some((0, 2))),
        ("(?:a*(?:1)?+)a", "aa", None),
        ("a*(?:1)?+(?:a)", "aa", None),
        ("a*(?:1){0,1}+a", "aa", None),
        ("a*(?:1)??a", "aa", Some((0, 2))),
        ("a*(?:1)*+a", "aa", Some((0, 2))),
        ("a*(?:1)++a", "aa", None),
        ("a*(?:1){0,}+a", "aa", Some((0, 2))),
        ("a*(?>(?:1)?)a", "aa", None),
        ("a*(?:(?:1)?+)a", "aa", None),
        ("a*(?:1?+)a", "aa", Some((0, 2))),
        ("a*1?+a", "aa", Some((0, 2))),
        ("a*(?:1|)?+a", "aa", Some((0, 2))),
        ("a*(?:1|a)?+a", "aa", Some((0, 2))),
        ("a*(?:a)?+a", "aa", Some((0, 2))),
        ("a*(?=1)?+a", "aa", Some((0, 2))),
        ("a*(?:1)?+[a-z]", "aa", None),
        (r"\d*(?:x)?+1", "11", None),
        ("a*b?+a", "aa", Some((0, 2))),
        ("a*(?:(?:1)?)a", "aa", Some((0, 2))),
        ("a*(?>(?:1)??)a", "aa", None),
        ("a*(?>1?)a", "aa", Some((0, 2))),
        ("a*(?>(?:1){0,2})a", "aa", None),
        ("a*(?>(?:1)?b?)a", "aa", None),
        ("a*(?>x|(?:1)?)a", "aa", None),
        ("a*(?:(?>(?:1)?))a", "aa", None),
        ("a*(?>(?:1)?)", "aa", Some((0, 2))),
        ("a*(?>(?:1)?)$", "aa", Some((0, 2))),
        ("a*(?>(?:1)?)(?:a)", "aa", None),
        ("a*(?>(?:1)*)a", "aa", None),
        ("a*(?>(?:1)?)?a", "aa", Some((0, 2))),
        ("a*(?>(?:1)?|b)a", "aa", None),
        ("a*(?>b|(?:1)?)a", "aa", None),
        (r"a*(?>(?:1)?)\w", "aa", None),
        ("a*(?>(1)?)a", "aa", None),
        ("a*(?>(?:1|2)?)a", "aa", None),
        ("a*(?>(?:12)?)a", "aa", None),
        ("a*(?>(?:1)?2?)a", "aa", None),
        ("a*(?>(?:1)?)(?:a|b)", "aa", None),
        ("a*(?>(?:(?:1)?))a", "aa", None),
        ("a*(?>(?:1)?)a+", "aa", None),
    ];
    for (pattern, subject, expected) in cases {
        let found = Regex::new(pattern)
            .unwrap()
            .find(subject.as_bytes())
            .unwrap()
            .map(|found| (found.start(), found.end()));
        assert_eq!(found, *expected, "{pattern} on {subject}");
    }
}

/// Every group's (start, end) of the first match from `start`, or None.
fn groups(pattern: &str, subject: &str, start: usize) -> Option<Groups> {
    let found = Regex::new(pattern)
        .unwrap()
        .captures_at(subject.as_bytes(), start)
        .unwrap()?;
    Some(
        (0..found.len())
            .map(|index| found.get(index).map(|group| (group.start(), group.end())))
            .collect(),
    )
}

#[test]
fn searches_give_up_where_php_finds_too_little_left() {
    // PCRE2 counts `(\x41|\1{0,2})` as at least one byte: the branch that refers back to its own
    // group is left out of the group's minimum.
    assert_eq!(groups(r"(\x41|\1{0,2})x", "x", 0), None);
    assert_eq!(
        groups(r"(\x41|\1{0,2})x", "Ax", 0),
        Some(vec![Some((0, 2)), Some((0, 1))])
    );
    assert_eq!(groups(r"\n(\s|\1?+){2,}", "\n\n", 0), None);
    assert_eq!(
        groups(r"\n(\s|\1?+){2,}", "\n\n\n", 0),
        Some(vec![Some((0, 3)), Some((3, 3))])
    );
    let pattern = r"(?m)(([^a@]?+(?:b\W.))|\1{0,2}\W[ab]?){1,3}";
    assert_eq!(
        groups(pattern, ".1b\nA", 0),
        Some(vec![Some((0, 5)), Some((1, 5)), Some((1, 5))])
    );
    assert_eq!(groups(pattern, ".1b\nA", 2), None);
}

#[test]
fn repeated_lookarounds_run_again() {
    assert_eq!(
        groups(r"(?=(\1+|a)){2}", "aacc", 0),
        Some(vec![Some((0, 0)), Some((0, 2))])
    );
    assert_eq!(
        groups(r"(?=(\1+|a)){3}", "aaaacc", 0),
        Some(vec![Some((0, 0)), Some((0, 4))])
    );
    // Unbounded: once more than the minimum.
    assert_eq!(
        groups(r"(?=(\1+|a))*", "aacc", 0),
        Some(vec![Some((0, 0)), Some((0, 1))])
    );
    assert_eq!(
        groups(r"(?=(\1+|a)){1,}+", "aacc", 0),
        Some(vec![Some((0, 0)), Some((0, 2))])
    );
}

#[test]
fn a_later_start_is_tried_when_a_lookahead_captures_what_a_backreference_reads() {
    // From 5, the attempts at 5 and 6 fail after `\w*` ran; the lookahead at 8 captures ".c",
    // which `\1` reads, as it did not from 5: 8 is tried, as PCRE2 tries it.
    let pattern = r"(?=\D+?(..)*?1)\w*\1";
    let found = Some(vec![Some((8, 11)), Some((9, 11))]);
    assert_eq!(groups(pattern, " @b\nc c1_.c1b", 5), found);
    assert_eq!(groups(pattern, " @b\nc c1_.c1b", 8), found);
    assert_eq!(
        groups(
            r"(?=\D{1,3}?((?!^)[^\n][^a@])*?1{1,3})\w*\1(?<![ab][ab]\s){2,}",
            " @b\nc c1_.c1b",
            5
        ),
        found
    );
}
