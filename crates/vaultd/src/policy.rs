//! Policy file (spec § vaultctl and policy, "Policy file").
//!
//! ```text
//! # hosts and groups
//! group web { web01 web02 oci-web03 }
//!
//! secret "db/prod/password" {
//!     allow group web account "billing" app "billing-api" tier T2
//!     allow host batch01 account "reports" tier T1
//!     lease soft 30m hard 4h
//!     location onprem         # onprem | oci | any
//! }
//! ```
//!
//! A hand-written parser (no generator), with line-numbered errors. Default
//! deny: a secret with no `allow` line is unreadable by clients. Choices the
//! spec leaves open, recorded in DECISIONS N9:
//! - an `allow` line without `tier` requires T1 (the strictest);
//! - `lease` may only shorten the defaults (soft 1 h, hard 24 h), and soft
//!   must not exceed hard;
//! - `app` matches the executable path the agent reports, exactly;
//! - secret names match exactly (no wildcards);
//! - groups may be defined after use, but must be defined.

use core::fmt;
use proto::SecretName;
use std::collections::{BTreeMap, BTreeSet};

/// Largest policy file accepted.
pub const MAX_POLICY_LEN: usize = 1024 * 1024;
/// Default lease (spec § Cache rules).
pub const DEFAULT_SOFT: u64 = 3600;
/// Default hard expiry.
pub const DEFAULT_HARD: u64 = 24 * 3600;

/// Trust tier; `T1` is the strongest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tier {
    /// Hardware root of trust, boot state verified.
    T1 = 1,
    /// Virtual root of trust on an attested host, or a confidential VM.
    T2 = 2,
    /// Hardware-bound key only.
    T3 = 3,
}

impl Tier {
    /// Whether a host at `self` may read a secret requiring `required`.
    #[must_use]
    pub fn satisfies(self, required: Tier) -> bool {
        (self as u8) <= (required as u8)
    }
}

/// Where a host is enrolled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Location {
    /// On-premises.
    OnPrem,
    /// Oracle Cloud.
    Oci,
}

/// A secret's location rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocationRule {
    /// Only on-prem hosts.
    OnPrem,
    /// Only OCI hosts.
    Oci,
    /// Either.
    Any,
}

/// Who an `allow` line names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subject {
    /// One host.
    Host(String),
    /// A group of hosts.
    Group(String),
}

/// One `allow` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allow {
    /// Host or group.
    pub subject: Subject,
    /// Required OS account, if any.
    pub account: Option<String>,
    /// Required executable path, if any (advisory: same-account callers can spoof it).
    pub app: Option<String>,
    /// Lowest tier allowed.
    pub tier: Tier,
}

/// Lease in seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lease {
    /// Refresh after this.
    pub soft: u64,
    /// Stop serving after this.
    pub hard: u64,
}

/// One `secret` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretRule {
    /// Allow lines, in file order.
    pub allows: Vec<Allow>,
    /// Lease.
    pub lease: Lease,
    /// Location rule.
    pub location: LocationRule,
}

/// A parsed, validated policy.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Policy {
    /// Group name → hosts.
    pub groups: BTreeMap<String, BTreeSet<String>>,
    /// Secret name → rule.
    pub secrets: BTreeMap<SecretName, SecretRule>,
}

/// A parse or validation error, with its 1-based line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError {
    /// Line number.
    pub line: usize,
    /// What is wrong.
    pub msg: String,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.msg)
    }
}

impl std::error::Error for PolicyError {}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Word(String),
    Str(String),
    Open,
    Close,
}

fn err<T>(line: usize, msg: impl Into<String>) -> Result<T, PolicyError> {
    Err(PolicyError {
        line,
        msg: msg.into(),
    })
}

fn lex(src: &str) -> Result<Vec<(usize, Tok)>, PolicyError> {
    let mut out = Vec::new();
    for (i, raw) in src.lines().enumerate() {
        let line = i.saturating_add(1);
        let mut chars = raw.char_indices().peekable();
        while let Some(&(start, c)) = chars.peek() {
            match c {
                '#' => break,
                c if c.is_ascii_whitespace() => {
                    chars.next();
                }
                '{' => {
                    chars.next();
                    out.push((line, Tok::Open));
                }
                '}' => {
                    chars.next();
                    out.push((line, Tok::Close));
                }
                '"' => {
                    chars.next();
                    let mut s = String::new();
                    loop {
                        match chars.next() {
                            Some((_, '"')) => break,
                            Some((_, ch)) if ch.is_control() => {
                                return err(line, "control character in string");
                            }
                            Some((_, ch)) => s.push(ch),
                            None => return err(line, "unterminated string"),
                        }
                    }
                    out.push((line, Tok::Str(s)));
                }
                c if c.is_ascii_alphanumeric() || "._-/".contains(c) => {
                    let mut end = start;
                    while let Some(&(j, ch)) = chars.peek() {
                        if ch.is_ascii_alphanumeric() || "._-/".contains(ch) {
                            end = j.saturating_add(ch.len_utf8());
                            chars.next();
                        } else {
                            break;
                        }
                    }
                    out.push((
                        line,
                        Tok::Word(raw.get(start..end).unwrap_or_default().to_owned()),
                    ));
                }
                other => return err(line, format!("unexpected character {other:?}")),
            }
        }
    }
    Ok(out)
}

/// Whether `h` is an acceptable host or group name.
#[must_use]
pub fn valid_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && h.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
}

fn duration(line: usize, w: &str) -> Result<u64, PolicyError> {
    let (num, unit) = w.split_at(w.len().saturating_sub(1));
    let n: u64 = num
        .parse()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| PolicyError {
            line,
            msg: format!("bad duration {w:?} (use e.g. 30m, 4h, 1d)"),
        })?;
    let mult = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return err(line, format!("bad duration unit in {w:?} (s, m, h or d)")),
    };
    n.checked_mul(mult).ok_or(PolicyError {
        line,
        msg: format!("duration {w:?} too large"),
    })
}

struct Parser {
    toks: Vec<(usize, Tok)>,
    pos: usize,
}

impl Parser {
    fn line(&self) -> usize {
        self.toks
            .get(self.pos)
            .or_else(|| self.toks.last())
            .map_or(1, |(l, _)| *l)
    }

    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos).map(|(_, t)| t)
    }

    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).map(|(_, t)| t.clone());
        if t.is_some() {
            self.pos = self.pos.saturating_add(1);
        }
        t
    }

    fn word(&mut self, what: &str) -> Result<String, PolicyError> {
        let line = self.line();
        match self.next() {
            Some(Tok::Word(w)) => Ok(w),
            _ => err(line, format!("expected {what}")),
        }
    }

    fn string(&mut self, what: &str) -> Result<String, PolicyError> {
        let line = self.line();
        match self.next() {
            Some(Tok::Str(s)) => Ok(s),
            _ => err(line, format!("expected {what} in double quotes")),
        }
    }

    fn expect(&mut self, t: &Tok, what: &str) -> Result<(), PolicyError> {
        let line = self.line();
        if self.next().as_ref() == Some(t) {
            Ok(())
        } else {
            err(line, format!("expected {what}"))
        }
    }

    fn peek_word(&self, w: &str) -> bool {
        matches!(self.peek(), Some(Tok::Word(x)) if x == w)
    }
}

/// Parse and validate a policy file.
///
/// # Errors
/// [`PolicyError`] with the line of the first problem.
pub fn parse(src: &str) -> Result<Policy, PolicyError> {
    if src.len() > MAX_POLICY_LEN {
        return err(1, "policy file too large");
    }
    let mut p = Parser {
        toks: lex(src)?,
        pos: 0,
    };
    let mut policy = Policy::default();
    let mut group_uses: Vec<(usize, String)> = Vec::new();
    while p.peek().is_some() {
        let line = p.line();
        match p.word("`group` or `secret`")?.as_str() {
            "group" => {
                let name = p.word("group name")?;
                if !valid_host(&name) {
                    return err(line, format!("bad group name {name:?}"));
                }
                p.expect(&Tok::Open, "`{`")?;
                let mut hosts = BTreeSet::new();
                loop {
                    let l = p.line();
                    match p.next() {
                        Some(Tok::Close) => break,
                        Some(Tok::Word(h)) if valid_host(&h) => {
                            hosts.insert(h);
                        }
                        Some(Tok::Word(h)) => return err(l, format!("bad host name {h:?}")),
                        _ => return err(l, "expected a host name or `}`"),
                    }
                }
                if policy.groups.insert(name.clone(), hosts).is_some() {
                    return err(line, format!("group {name} defined twice"));
                }
            }
            "secret" => {
                let raw = p.string("secret name")?;
                let name = SecretName::new(&raw).map_err(|_| PolicyError {
                    line,
                    msg: format!("bad secret name {raw:?}"),
                })?;
                p.expect(&Tok::Open, "`{`")?;
                let rule = parse_secret_body(&mut p, &mut group_uses)?;
                if policy.secrets.insert(name, rule).is_some() {
                    return err(line, format!("secret {raw:?} defined twice"));
                }
            }
            other => return err(line, format!("unknown statement {other:?}")),
        }
    }
    for (line, g) in group_uses {
        if !policy.groups.contains_key(&g) {
            return err(line, format!("group {g} is not defined"));
        }
    }
    Ok(policy)
}

fn parse_allow(
    p: &mut Parser,
    line: usize,
    group_uses: &mut Vec<(usize, String)>,
) -> Result<Allow, PolicyError> {
    let kind = p.word("`host` or `group`")?;
    let who = p.word("host or group name")?;
    let subject = match kind.as_str() {
        "host" if valid_host(&who) => Subject::Host(who),
        "group" => {
            group_uses.push((line, who.clone()));
            Subject::Group(who)
        }
        "host" => return err(line, format!("bad host name {who:?}")),
        _ => return err(line, "expected `host` or `group` after `allow`"),
    };
    let mut allow = Allow {
        subject,
        account: None,
        app: None,
        tier: Tier::T1,
    };
    let mut saw_tier = false;
    loop {
        if p.peek_word("account") && allow.account.is_none() {
            p.next();
            let a = p.string("account")?;
            if a.is_empty() {
                return err(line, "empty account");
            }
            allow.account = Some(a);
        } else if p.peek_word("app") && allow.app.is_none() {
            p.next();
            let a = p.string("app path")?;
            if a.is_empty() {
                return err(line, "empty app");
            }
            allow.app = Some(a);
        } else if p.peek_word("tier") && !saw_tier {
            p.next();
            allow.tier = match p.word("T1, T2 or T3")?.as_str() {
                "T1" => Tier::T1,
                "T2" => Tier::T2,
                "T3" => Tier::T3,
                t => return err(line, format!("unknown tier {t:?}")),
            };
            saw_tier = true;
        } else {
            break;
        }
    }
    Ok(allow)
}

fn parse_secret_body(
    p: &mut Parser,
    group_uses: &mut Vec<(usize, String)>,
) -> Result<SecretRule, PolicyError> {
    let mut rule = SecretRule {
        allows: Vec::new(),
        lease: Lease {
            soft: DEFAULT_SOFT,
            hard: DEFAULT_HARD,
        },
        location: LocationRule::Any,
    };
    let (mut saw_lease, mut saw_location) = (false, false);
    loop {
        let line = p.line();
        match p.next() {
            Some(Tok::Close) => break,
            Some(Tok::Word(w)) if w == "allow" => {
                rule.allows.push(parse_allow(p, line, group_uses)?);
            }
            Some(Tok::Word(w)) if w == "lease" => {
                if saw_lease {
                    return err(line, "lease given twice");
                }
                saw_lease = true;
                let mut any = false;
                if p.peek_word("soft") {
                    p.next();
                    rule.lease.soft = duration(line, &p.word("duration")?)?;
                    any = true;
                }
                if p.peek_word("hard") {
                    p.next();
                    rule.lease.hard = duration(line, &p.word("duration")?)?;
                    any = true;
                }
                if !any {
                    return err(line, "lease needs `soft` and/or `hard`");
                }
                if rule.lease.soft > DEFAULT_SOFT || rule.lease.hard > DEFAULT_HARD {
                    return err(
                        line,
                        "a lease may only shorten the defaults (soft 1h, hard 24h)",
                    );
                }
                if rule.lease.soft > rule.lease.hard {
                    return err(line, "soft expiry is after hard expiry");
                }
            }
            Some(Tok::Word(w)) if w == "location" => {
                if saw_location {
                    return err(line, "location given twice");
                }
                saw_location = true;
                rule.location = match p.word("onprem, oci or any")?.as_str() {
                    "onprem" => LocationRule::OnPrem,
                    "oci" => LocationRule::Oci,
                    "any" => LocationRule::Any,
                    l => return err(line, format!("unknown location {l:?}")),
                };
            }
            Some(Tok::Word(w)) => return err(line, format!("unknown statement {w:?} in secret")),
            Some(_) => return err(line, "expected a statement or `}`"),
            None => return err(line, "missing `}` at end of secret"),
        }
    }
    Ok(rule)
}

/// What the vault knows about the requester.
#[derive(Debug, Clone)]
pub struct Requester<'a> {
    /// Enrolled hostname.
    pub host: &'a str,
    /// Current tier.
    pub tier: Tier,
    /// Enrollment location.
    pub location: Location,
    /// OS account the agent reports for the caller.
    pub account: &'a str,
    /// Executable path the agent reports, if any.
    pub app: Option<&'a str>,
}

impl Policy {
    /// Decide a fetch: the lease if allowed, `None` if denied (default deny).
    #[must_use]
    pub fn authorize(&self, name: &SecretName, who: &Requester<'_>) -> Option<Lease> {
        let rule = self.secrets.get(name)?;
        let loc_ok = matches!(
            (rule.location, who.location),
            (LocationRule::Any, _)
                | (LocationRule::OnPrem, Location::OnPrem)
                | (LocationRule::Oci, Location::Oci)
        );
        if !loc_ok {
            return None;
        }
        let matches = |a: &Allow| {
            let subject_ok = match &a.subject {
                Subject::Host(h) => h == who.host,
                Subject::Group(g) => self.groups.get(g).is_some_and(|hs| hs.contains(who.host)),
            };
            subject_ok
                && who.tier.satisfies(a.tier)
                && a.account.as_deref().is_none_or(|acc| acc == who.account)
                && a.app.as_deref().is_none_or(|app| Some(app) == who.app)
        };
        rule.allows.iter().any(matches).then_some(rule.lease)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC_EXAMPLE: &str = r#"
# hosts and groups
group web { web01 web02 oci-web03 }

secret "db/prod/password" {
    allow group web account "billing" app "billing-api" tier T2
    allow host batch01 account "reports" tier T1
    lease soft 30m hard 4h
    location onprem         # onprem | oci | any
}

secret "api/stripe/key" {
    allow host pay01 account "payments" tier T1
}
"#;

    fn n(s: &str) -> SecretName {
        SecretName::new(s).unwrap()
    }

    #[test]
    fn windows_accounts_keep_their_backslash() {
        // No escapes in strings: a backslash is an ordinary character, so a
        // Windows account is written as Windows prints it.
        let p = parse("secret \"a\" { allow host h1 account \"HOST\\svc\" }").unwrap();
        let rule = p.secrets.values().next().unwrap();
        assert_eq!(rule.allows[0].account.as_deref(), Some("HOST\\svc"));
    }

    fn who<'a>(host: &'a str, tier: Tier, account: &'a str, app: Option<&'a str>) -> Requester<'a> {
        Requester {
            host,
            tier,
            location: Location::OnPrem,
            account,
            app,
        }
    }

    #[test]
    fn spec_example_parses_and_decides() {
        let p = parse(SPEC_EXAMPLE).unwrap();
        assert_eq!(p.groups["web"].len(), 3);
        let db = n("db/prod/password");
        let lease = p
            .authorize(&db, &who("web01", Tier::T2, "billing", Some("billing-api")))
            .unwrap();
        assert_eq!((lease.soft, lease.hard), (1800, 14_400));
        // Wrong account, wrong app, too weak a tier, unknown host: denied.
        assert!(
            p.authorize(&db, &who("web01", Tier::T2, "root", Some("billing-api")))
                .is_none()
        );
        assert!(
            p.authorize(&db, &who("web01", Tier::T2, "billing", Some("sh")))
                .is_none()
        );
        assert!(
            p.authorize(&db, &who("web01", Tier::T3, "billing", Some("billing-api")))
                .is_none()
        );
        assert!(
            p.authorize(&db, &who("evil", Tier::T1, "billing", Some("billing-api")))
                .is_none()
        );
        // T1 satisfies a T2 requirement.
        assert!(
            p.authorize(&db, &who("web02", Tier::T1, "billing", Some("billing-api")))
                .is_some()
        );
        // Location rule.
        let mut oci = who("web01", Tier::T1, "billing", Some("billing-api"));
        oci.location = Location::Oci;
        assert!(p.authorize(&db, &oci).is_none());
        // Default lease, and default deny for unknown secrets.
        let stripe = p
            .authorize(
                &n("api/stripe/key"),
                &who("pay01", Tier::T1, "payments", None),
            )
            .unwrap();
        assert_eq!((stripe.soft, stripe.hard), (DEFAULT_SOFT, DEFAULT_HARD));
        assert!(
            p.authorize(&n("nope"), &who("pay01", Tier::T1, "payments", None))
                .is_none()
        );
    }

    #[test]
    fn missing_tier_means_t1_and_no_allow_means_deny() {
        let p = parse("secret \"a\" { allow host h1 }\nsecret \"b\" { }").unwrap();
        assert!(
            p.authorize(&n("a"), &who("h1", Tier::T1, "x", None))
                .is_some()
        );
        assert!(
            p.authorize(&n("a"), &who("h1", Tier::T3, "x", None))
                .is_none()
        );
        assert!(
            p.authorize(&n("b"), &who("h1", Tier::T1, "x", None))
                .is_none()
        );
    }

    #[test]
    fn errors_carry_line_numbers() {
        let cases: &[(&str, usize, &str)] = &[
            (
                "secret \"a\" {\n  allow host h1 tier T4\n}",
                2,
                "unknown tier",
            ),
            ("group g { h1 }\ngroup g { h2 }", 2, "defined twice"),
            ("secret \"a\" {\n allow group nope\n}", 2, "not defined"),
            ("secret \"a\" {\n lease soft 2h\n}", 2, "only shorten"),
            (
                "secret \"a\" {\n lease soft 3h hard 2h\n}",
                2,
                "only shorten",
            ),
            (
                "secret \"a\" {\n lease soft 30m hard 10m\n}",
                2,
                "after hard",
            ),
            ("secret \"a\" {\n lease soft 10x\n}", 2, "unit"),
            ("secret \"A B\" { }", 1, "bad secret name"),
            ("secret \"a\" {\n allow host h1\n", 2, "missing"),
            ("secret \"a\" { allow host Bad }", 1, "bad host"),
            ("\n\nfoo", 3, "unknown statement"),
            ("secret \"a\" { location mars }", 1, "unknown location"),
            ("secret \"unterminated { }", 1, "unterminated"),
            ("secret \"a\" { } secret \"a\" { }", 1, "defined twice"),
            (
                "secret \"a\" { allow host h1 account \"\" }",
                1,
                "empty account",
            ),
            (
                "secret \"a\" { allow host h1 } ;",
                1,
                "unexpected character",
            ),
        ];
        for (src, line, needle) in cases {
            let e = parse(src).unwrap_err();
            assert_eq!(e.line, *line, "{src:?}: {e}");
            assert!(e.msg.contains(needle), "{src:?}: {e}");
        }
    }

    #[test]
    fn group_may_be_defined_after_use() {
        let p = parse("secret \"a\" { allow group g tier T3 }\ngroup g { h1 }").unwrap();
        assert!(
            p.authorize(&n("a"), &who("h1", Tier::T3, "x", None))
                .is_some()
        );
    }

    proptest::proptest! {
        #[test]
        fn parser_never_panics(s in "\\PC{0,400}") {
            let _ = parse(&s);
        }

        #[test]
        fn parser_never_panics_on_policy_like_input(
            s in "(group|secret|allow|host|tier|T1|T3|lease|soft|hard|30m|location|any|\\{|\\}|\"a\"|h1| |\n){0,60}"
        ) {
            let _ = parse(&s);
        }
    }
}
