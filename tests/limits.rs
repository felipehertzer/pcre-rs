//! Patterns as deep and as large as PHP's PCRE2 takes them, compiled and matched on a thread with
//! the stack a test thread gets (2 MiB), in debug builds as well as release. The answers are PHP's.

use pcre_rs::Regex;

fn on_a_test_threads_stack(test: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(test)
        .unwrap()
        .join()
        .unwrap();
}

fn found(pattern: &str, subject: &str) -> Option<(usize, usize)> {
    let regex = Regex::new(pattern).unwrap();
    regex
        .find(subject.as_bytes())
        .unwrap()
        .map(|found| (found.start(), found.end()))
}

#[test]
fn groups_nest_as_deep_as_php_allows() {
    on_a_test_threads_stack(|| {
        for (open, subject) in [
            ("(?:", "a"),
            ("(", "a"),
            ("(?>", "a"),
            ("(?:x", &format!("{}a", "x".repeat(250))),
        ] {
            let pattern = format!("{}a{}", open.repeat(250), ")".repeat(250));
            assert_eq!(
                found(&pattern, subject).map(|(_, end)| end),
                Some(subject.len()),
                "{open}"
            );
        }
        assert_eq!(
            found(&format!("{}a{}", "(?=".repeat(250), ")".repeat(250)), "a"),
            Some((0, 0))
        );
        // One more is PHP's "parentheses are too deeply nested", just after the 251st opening.
        let error = Regex::new(&format!("{}a{}", "(?:".repeat(251), ")".repeat(251))).unwrap_err();
        assert_eq!(error.offset(), Some(753));
        assert!(
            error
                .to_string()
                .contains("parentheses are too deeply nested"),
            "{error}"
        );
    });
}

#[test]
fn counted_repeats_of_groups_stay_flat() {
    on_a_test_threads_stack(|| {
        // PCRE2 compiles these as copies of the group, nested a thousand deep.
        let subject = format!("{}c", "ab".repeat(1000));
        assert_eq!(found("(?:ab){0,1000}c", &subject), Some((0, 2001)));
        assert_eq!(found("(?:ab){0,1000}?c", &subject), Some((0, 2001)));
        assert_eq!(found("(?:ab){0,1000}+c", &subject), Some((0, 2001)));
        assert_eq!(found("(ab){1,1000}c", &subject), Some((0, 2001)));
        let domain = r"^(?:(?:(?:xn--)?[a-z0-9]+(?:-+[a-z0-9]+)*\.){1,126}){1,}[a-z]+$";
        assert_eq!(found(domain, "mail.example.com"), Some((0, 16)));
        assert_eq!(found(domain, "localhost"), None);
    });
}
