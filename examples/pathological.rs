//! Patterns that read bounce and delivery notices, on inputs built to make a backtracking matcher
//! slow (long runs of `a@`, `<img `, `; =`, …): every search that takes over 50 ms, with how
//! many matches it found. `cargo run --release --example pathological [input name]`.

use std::time::Instant;

use pcre_rs::{Regex, RegexBuilder};

const LOCAL_PART: &str = r#"[^\s<>;,()":\[\]]+"#;
const DOMAIN: &str = r#"[^\s<>;,()":\[\]']+"#;
const ALIAS_OF: &str = r"\((?:expanded|(?:ultimately )?generated) from";

fn pattern(source: &str, flags: &str) -> Regex {
    RegexBuilder::new()
        .caseless(flags.contains('i'))
        .dotall(flags.contains('s'))
        .extended(flags.contains('x'))
        .build(source)
        .unwrap()
}

fn main() {
    let patterns: Vec<(&str, Regex)> = vec![
        (
            "STATUS_CODE",
            pattern(r"(?<![\d.])([245])\.(\d{1,3})\.(\d{1,3})(?!\d|\.\d)", ""),
        ),
        (
            "AUTOMATED_SENDER",
            pattern(
                r"^(?:[\w+-]+[._+-])?(?:mailer-?daemon|mail-?daemon|postmaster)$|^microsoftexchange[0-9a-f]{0,40}$",
                "i",
            ),
        ),
        (
            "FAILURE_SUBJECT",
            pattern(
                r"^\s*(?:undeliverable|undelivered mail|delivery status notification|mail delivery (?:failed|failure|system)|delivery (?:failure|failed|has failed|problem|notification)|returned mail|failure notice|message not delivered|non-?delivery|nondeliverable|mail system error|message delivery failure|delivery delayed|delayed mail|warning: (?:delayed|message))",
                "i",
            ),
        ),
        (
            "RECEIPT_SUBJECT",
            pattern(
                r"^\s*(?:read|not read|read receipt|return receipt)\s*:",
                "i",
            ),
        ),
        (
            "RECEIPT_TEXT",
            pattern(
                r"\bwas read on\b|\bwas (?:deleted|discarded) without being read\b|\bhas been displayed\b",
                "i",
            ),
        ),
        (
            "OUTLOOK_REACTION_PICTURE",
            pattern(r"assets(?:\/|%2f)reaction(?:\/|%2f)[a-z0-9_]+\.png", "i"),
        ),
        ("IMAGE_TAG", pattern(r"<img\b[^>]*>", "i")),
        (
            "OUTLOOK_REACTION_LINE",
            pattern(
                r"\[(?:outlook-reaction|like|heart|celebrate|laugh|surprised|sad|0)\]\s*([^:\[\]]{2,100}?)\s*(?::|：)",
                "i",
            ),
        ),
        (
            "REACTED_TO_YOUR_MESSAGE",
            pattern(r" reacted to your message:", "i"),
        ),
        ("REACTED_VIA_GMAIL", pattern(r" reacted via Gmail\b", "i")),
        (
            "QUOTE_START",
            pattern(
                r"\b(?:from|sent|to|cc|subject|date):\s|\bwrote:|-{2,}\s*original message",
                "i",
            ),
        ),
        (
            "DELIVERED_SUBJECT",
            pattern(r"^\s*(?:delivered|relayed|delivery receipt)\s*:", "i"),
        ),
        (
            "DELIVERED_TEXT",
            pattern(
                r"\bdelivery to (?:these|the following) recipients?(?: or groups?)? (?:is|was|has been) complete\b|\byour message (?:has been|was) (?:successfully )?delivered\b|\bwas successfully delivered\b|\b(?:has been|was) relayed\b",
                "i",
            ),
        ),
        (
            "DELAY_TEXT",
            pattern(
                r"delivery status notification \(delay\)|\bdelivery (?:is |has been )?delayed\b|\bdelivery incomplete\b|\bwill (?:continue to )?retry\b|\bdelivery will continue to be attempted\b|\bwarning only\b|\bhas(?: not|n't) (?:yet )?been delivered yet\b|\bhas not yet been delivered\b|\bmessage (?:is|has been) delayed\b|\bstill trying\b",
                "i",
            ),
        ),
        (
            "ORIGINAL_MESSAGE",
            pattern(
                r"original message headers|-{2,}\s*original message|original message\s*-{2,}|\breturn-path:|content-type:\s*message\/rfc822|the original message was received|message headers follow|(?:below this line is|this is) a copy of the message|-{2,}\s*forwarded message|\breceived: ?from\b",
                "i",
            ),
        ),
        (
            "SERVER_REPLY",
            pattern(
                r"(?:\bsaid:|\bthe response (?:from the (?:remote|recipient)[\w ]{0,40}? (?:server|administrator) )?was:|\bremote server returned\s*'?|\bdiagnostic-code:\s*(?:smtp;)?|\bthe error that the other server returned was:|\bsmtp error from remote mail server after [\w ]{1,20}?:|\bthe following address\(es\) failed:)\s*(.{1,400})",
                "is",
            ),
        ),
        (
            "ADDRESS_MISSING",
            pattern(
                r"\b(?:does ?n[o']t|do not) exist\b|\buser unknown\b|\baddress unknown\b|\buser invalid\b|\bunknown (?:user|recipient|address|mailbox)\b|\bno such (?:user|recipient|mailbox|address|person|account)\b|\baddress (?:was )?not found\b|\brecipient ?not ?found\b|\brecip(?:ient)?notfound\b|\b(?:couldn't|could not|can't|cannot) be found\b|\bwas ?n[o']t found\b|\binvalid (?:recipient|mailbox|address|user)\b|\bmailbox (?:unavailable|not found|is unavailable)\b|\bno mailbox\b|\bnot a valid (?:recipient|mailbox|address|user)\b|\buser not found\b|\bunrouteable address\b|\baddress rejected: (?:user|undeliverable|unknown|not found|invalid)|\bno longer (?:exists|in use|valid)\b",
                "i",
            ),
        ),
        (
            "DOMAIN_MISSING",
            pattern(
                r"\bnxdomain\b|\bdomain (?:name )?not found\b|\bpermanent dns error\b|\bhost or domain name not found\b|\bdns domain\b.{0,120}?\bdoes not exist\b|\bno (?:mx|mail exchanger) (?:record|host)|\bdomain (?:does ?n[o']t|do not) exist\b|\bunrouteable (?:mail )?domain\b",
                "i",
            ),
        ),
        (
            "MAILBOX_DISABLED",
            pattern(
                r"\b(?:account|mailbox|user|recipient)(?: address)? (?:is |has been |was )?(?:disabled|deactivated|suspended|closed|inactive)\b|\bis not active\b|\bdisabled (?:account|mailbox|user)\b",
                "i",
            ),
        ),
        (
            "NOT_ABOUT_ADDRESS",
            pattern(
                r"(?<![\w.-])spam(?![\w.-])|\bblocked\b|\bblock ?list(?:ed)?\b|\bblack ?list(?:ed)?\b|\breputation\b|\bpolicy\b|\bnot authori[sz]ed\b|\bsender (?:address )?(?:rejected|denied|blocked|verify failed)\b|\brelay(?:ing)? (?:access )?denied\b|\bdmarc\b|\bspf\b|\bdkim\b|\bcontent (?:rejected|filter)\b|\b(?:your|sender(?:'s)?) account\b|\b(?:may|might) not exist\b|\bloop\b|\bmailbox (?:is )?full\b|\bover ?quota\b|\bquota exceeded\b|\bdid not accept our requests to connect\b|\bconnection (?:timed out|refused)\b|\bnetwork (?:error|is unreachable)\b|\btemporar(?:y|ily)\b|\btry again later\b",
                "i",
            ),
        ),
        (
            "SENDER_BLAME",
            pattern(
                r"\byou have reached a limit for sending mail\b|\byour message was not sent\b|\bsender verif(?:y|ication) failed\b|(?<!recipient )\bverification failed for\b|\bcould not verify (?:the )?sender\b|\bsender (?:address |domain )?(?:rejected|denied|refused|blocked)\b|\bbad (?:outbound )?sender\b|\bclient host rejected\b|\byour (?:e-?mail |sender )?address (?:has been |was |is )?(?:rejected|denied|refused|blocked)\b|\b(?:after|in reply to) mail from\b|\bmail from:?\s*(?:\S+@\S+\s*)?(?:address\s*)?(?:was |is |has been )?(?:rejected|denied|refused)\b",
                "i",
            ),
        ),
        (
            "RECIPIENT_REJECTED",
            pattern(
                r"\brecipient address rejected\b|\baccess denied\. ?as\(\d+\)",
                "i",
            ),
        ),
        (
            "FINAL_RECIPIENT",
            pattern(
                &format!(
                    r"\b(?:final|original)-recipient:\s*(?:rfc822;\s*)?<?({LOCAL_PART}@{DOMAIN})"
                ),
                "i",
            ),
        ),
        (
            "MESSAGE_TO",
            pattern(
                &format!(
                    r#"\b(?:delivering your message to|your message to|the following message to|message (?:was ?n[o']t|was not|could not be|couldn't be) delivered to|delivery has failed to these recipients or groups:|delivery is delayed to these recipients or groups:|rejected your message to the following (?:e-?mail )?addresses:|delivery to the following recipients? (?:has )?failed[.:]?|ihre nachricht an|votre message (?:à|a)|su mensaje (?:para|a)|uw bericht aan|sua mensagem para|the following addresses had permanent fatal errors\s*-*|not yet been delivered to|the following address\(es\) failed:|failed recipient:?|failed to deliver to|did not reach the following recipient\(s\):|rcpt to:)\s*(?:"[^"]{{0,80}}"\s*)?(?:[^\s<>@()]{{1,40}}\s){{0,4}}?\(?<?({LOCAL_PART}@{DOMAIN})"#
                ),
                "i",
            ),
        ),
        (
            "ADDRESS_THEN_HOST",
            pattern(
                &format!(
                    r"(?:^|[\s(<])({LOCAL_PART}@{DOMAIN})>?\s*(?:\(expanded from[^)]*\))?\s*(?:failed\s*)?:\s*(?:host|delivery|mail|recipient|unknown|user|said|dns|connect|message|conversation|failed)\b"
                ),
                "i",
            ),
        ),
        (
            "ADDRESS_THEN_REMOTE_SERVER",
            pattern(
                &format!(r"\b({LOCAL_PART}@{DOMAIN})\s+remote server returned\b"),
                "i",
            ),
        ),
        (
            "ALIAS_ADDRESS",
            pattern(
                &format!(r"{ALIAS_OF}\s*<?({LOCAL_PART}@{DOMAIN}?)>?\s*\)"),
                "i",
            ),
        ),
        (
            "DELIVERY_TO_FAILED",
            pattern(
                &format!(r"\bdelivery to\s+<?({LOCAL_PART}@{DOMAIN}?)>?\s+(?:has\s+)?failed\b"),
                "i",
            ),
        ),
        (
            "NOT_FOUND_AT",
            pattern(
                r#"(?<!\S)([^\s<>;,()":\[\]@]+) (?:wasn(?:'|’)t|was not) found at ([a-z0-9-]+(?:\.[a-z0-9-]+)+)"#,
                "i",
            ),
        ),
        (
            "INBOX_RULE_LOOP",
            pattern(
                r#"\bx-ms-exchange-inbox-rules-loop:\s*(?:<|&lt;)?([^\s<>&;,"]+@[^\s<>&;,"]+)"#,
                "i",
            ),
        ),
        ("ALIAS_OF_BEFORE", pattern(&format!(r"{ALIAS_OF}\s*$"), "i")),
        ("TEMPORARY_REPLY", pattern(r"\b4\d\d[\s-]", "")),
        (
            "ADDRESS_REJECTED",
            pattern(r"\b(?:address|recipient) rejected\b", "i"),
        ),
        ("SEVERAL_WORDS", pattern(r"\S\s+\S", "")),
        (
            "SCRIPT_OR_STYLE",
            pattern(r"<(script|style)\b[^>]*>.*?<\/\1>", "is"),
        ),
        (
            "BRACKETED_ADDRESS",
            pattern(r#"<([^\s<>"]+@[^\s<>"]+)>"#, ""),
        ),
        ("TAG", pattern(r"<[^>]*>", "")),
        ("WHITESPACE", pattern(r"\s+", "")),
        ("BLOCK_SEPARATOR", pattern(r"\n[ \t]*\n", "")),
        ("FOLDED_LINE", pattern(r"\n[ \t]+", "")),
        ("FIELD", pattern(r"^([A-Za-z-]+):\s*(.*)$", "")),
        ("ACTION", pattern(r"^[a-z]+", "i")),
        (
            "HEADER_PART",
            pattern(
                r#"
                (?!\s)
                    (?:
                        # quoted-string
                        "(?:[^"\\]|\\.)*(?:"|\\|$)
                    |
                        # token
                        [^"\s;\=]++
                    |
                        # whitespace, only when more of the value follows it, so that a value
                        # never ends on whitespace and none of it ever has to be given back
                        \s++(?![;\=]|$)
                    )++
            |
                # separator
                \s*
                (?<separator>[;\=])
                \s*
            "#,
                "x",
            ),
        ),
        ("HEADER_UNQUOTE", pattern(r#"\\(.)|""#, "")),
        (
            "VALID_EMAIL",
            pattern(
                r"^(?!(?:(?:\x22?\x5C[\x00-\x7E]\x22?)|(?:\x22?[^\x5C\x22]\x22?)){255,})(?!(?:(?:\x22?\x5C[\x00-\x7E]\x22?)|(?:\x22?[^\x5C\x22]\x22?)){65,}@)(?:(?:[\x21\x23-\x27\x2A\x2B\x2D\x2F-\x39\x3D\x3F\x5E-\x7E]+)|(?:\x22(?:[\x01-\x08\x0B\x0C\x0E-\x1F\x21\x23-\x5B\x5D-\x7F]|(?:\x5C[\x00-\x7F]))*\x22))(?:\.(?:(?:[\x21\x23-\x27\x2A\x2B\x2D\x2F-\x39\x3D\x3F\x5E-\x7E]+)|(?:\x22(?:[\x01-\x08\x0B\x0C\x0E-\x1F\x21\x23-\x5B\x5D-\x7F]|(?:\x5C[\x00-\x7F]))*\x22)))*@(?:(?:(?!.*[^.]{64,})(?:(?:(?:xn--)?[a-z0-9]+(?:-+[a-z0-9]+)*\.){1,126}){1,}(?:(?:[a-z][a-z0-9]*)|(?:(?:xn--)[a-z0-9]+))(?:-+[a-z0-9]+)*)|(?:\[(?:(?:IPv6:(?:(?:[a-f0-9]{1,4}(?::[a-f0-9]{1,4}){7})|(?:(?!(?:.*[a-f0-9][:\]]){7,})(?:[a-f0-9]{1,4}(?::[a-f0-9]{1,4}){0,5})?::(?:[a-f0-9]{1,4}(?::[a-f0-9]{1,4}){0,5})?)))|(?:(?:IPv6:(?:(?:[a-f0-9]{1,4}(?::[a-f0-9]{1,4}){5}:)|(?:(?!(?:.*[a-f0-9]:){5,})(?:[a-f0-9]{1,4}(?::[a-f0-9]{1,4}){0,3})?::(?:[a-f0-9]{1,4}(?::[a-f0-9]{1,4}){0,3}:)?)))?(?:(?:25[0-5])|(?:2[0-4][0-9])|(?:1[0-9]{2})|(?:[1-9]?[0-9]))(?:\.(?:(?:25[0-5])|(?:2[0-4][0-9])|(?:1[0-9]{2})|(?:[1-9]?[0-9]))){3}))\]))\z",
                "i",
            ),
        ),
        (
            "HTML_ENTITY",
            pattern(
                r"&(?:#(?:[xX](?:0[xX])?([0-9A-Fa-f]+)|([0-9]+))|([A-Za-z0-9]+));",
                "",
            ),
        ),
    ];
    let inputs: Vec<(&str, String)> = vec![
        (
            "@ after <",
            format!(
                "<{} Delivery to gone@example.com failed: 550 5.1.1 user unknown",
                "a@".repeat(5_000)
            ),
        ),
        (
            "@ before remote",
            format!(
                "{} remote server returned 550 5.1.1 user unknown",
                "a@".repeat(5_000)
            ),
        ),
        (
            "report field",
            format!(
                "final-recipient: rfc822; gone@example.com {} original-recipient: ",
                "a.@".repeat(70_000)
            ),
        ),
        (
            "mail from",
            format!(
                "Delivery to gone@example.com failed: 550 5.1.1 user unknown; mail from: {} rejected",
                "a@".repeat(5_000)
            ),
        ),
        (
            "dashes",
            format!(
                "Delivery to gone@example.com failed: 550 5.1.1 user unknown {} Original Message",
                "-".repeat(200_000)
            ),
        ),
        (
            "many <",
            format!(
                "Delivery to gone@example.com failed: 550 5.1.1 user unknown{}",
                " a <".repeat(50_000)
            ),
        ),
        (
            "apostrophes",
            format!(
                "{}@example.com: host mx.example.com said: 550 5.1.1 user unknown",
                "a'".repeat(9_000)
            ),
        ),
        (
            "apostrophes @",
            format!(
                "{} remote server returned 550 5.1.1 user unknown",
                "x'@".repeat(6_000)
            ),
        ),
        (
            "not found at",
            format!(
                "{} wasn't found at {}org 550 5.1.1 user unknown",
                "a".repeat(9_000),
                "b.".repeat(4_000)
            ),
        ),
        (
            "ct ff",
            format!("multipart/report; a{}", "\x0c".repeat(200_000)),
        ),
        (
            "ct ;=",
            format!("multipart/report{}", "; =".repeat(200_000)),
        ),
        (
            "ct =",
            format!("multipart/report; a{}", " = ".repeat(200_000)),
        ),
        (
            "ct \\",
            format!("multipart/report; report-type=\"{}", "\\".repeat(200_000)),
        ),
        (
            "ct \"\\",
            format!("multipart/report; report-type=\"{}", "\"\\".repeat(200_000)),
        ),
        (
            "img",
            format!("{}>{}", "<img ".repeat(40_000), " [like]".repeat(20_000)),
        ),
        ("heart", format!("[heart] {}:", "a".repeat(200_000))),
        (
            "rules loop",
            format!("X-MS-Exchange-Inbox-Rules-Loop: {}", "a@".repeat(50_000)),
        ),
    ];
    let only = std::env::args().nth(1);
    for (input_name, input) in &inputs {
        if only
            .as_deref()
            .is_some_and(|only| !input_name.contains(only))
        {
            continue;
        }
        for (name, regex) in &patterns {
            let started = Instant::now();
            let mut count = 0;
            let mut stopped = String::new();
            for found in regex.captures_iter(input.as_bytes()) {
                match found {
                    Ok(_) => count += 1,
                    Err(error) => {
                        stopped = error.to_string();
                        break;
                    }
                }
                if started.elapsed().as_secs() > 5 {
                    stopped = "stopped after 5 s".to_owned();
                    break;
                }
            }
            let elapsed = started.elapsed().as_secs_f64();
            if elapsed > 0.05 || !stopped.is_empty() {
                println!("{input_name:<16} {name:<28} {elapsed:>8.3}s matches {count} {stopped}");
            }
        }
    }
}
