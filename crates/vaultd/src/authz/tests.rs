use super::*;
use std::os::unix::net::UnixStream;

const POLICY: &[u8] = b"group web { web01 web02 }
secret \"db/pw\" {
    allow group web account \"billing\" app \"/usr/bin/billing\" tier T3
    lease soft 30m hard 4h
    location any
}
secret \"t1/only\" {
    allow host web01 account \"ops\" tier T1
}
";

fn n(s: &str) -> SecretName {
    SecretName::new(s).unwrap()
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

/// Requests whose answers must agree between `Local` and the process.
fn cases() -> Vec<(SecretName, Requester<'static>)> {
    vec![
        (
            n("db/pw"),
            who("web01", Tier::T3, "billing", Some("/usr/bin/billing")),
        ),
        (
            n("db/pw"),
            who("web02", Tier::T1, "billing", Some("/usr/bin/billing")),
        ),
        (
            n("db/pw"),
            who("web03", Tier::T1, "billing", Some("/usr/bin/billing")),
        ),
        (n("db/pw"), who("web01", Tier::T3, "billing", None)),
        (
            n("db/pw"),
            who("web01", Tier::T3, "other", Some("/usr/bin/billing")),
        ),
        (n("t1/only"), who("web01", Tier::T1, "ops", None)),
        (n("t1/only"), who("web01", Tier::T3, "ops", None)),
        (n("nope"), who("web01", Tier::T1, "ops", None)),
    ]
}

#[test]
fn policy_process_answers_like_local() {
    let (k, p) = UnixStream::pair().unwrap();
    let server = std::thread::spawn(move || {
        let mut chan = crate::ipc::Channel::new(p);
        serve_policy(&mut chan).unwrap();
    });
    let mut remote = AuthzClient::new(k);
    let mut local = Local::default();
    // Both start empty: everything is denied.
    for (name, w) in cases() {
        assert_eq!(remote.authorize(&name, &w), Ok(None));
    }
    // Checking reports the changes but applies nothing.
    assert_eq!(remote.check(POLICY), Ok(vec![n("db/pw"), n("t1/only")]));
    assert_eq!(remote.check(b"secret {"), Err(Reject::Invalid));
    assert_eq!(remote.authorize(&cases()[0].0, &cases()[0].1), Ok(None));
    let changed = remote.load(POLICY).unwrap();
    assert_eq!(changed, vec![n("db/pw"), n("t1/only")]);
    assert_eq!(local.load(POLICY).unwrap(), changed);
    let mut granted = 0;
    for (name, w) in cases() {
        let got = remote.authorize(&name, &w);
        assert_eq!(got, local.authorize(&name, &w));
        granted += usize::from(matches!(got, Ok(Some(_))));
    }
    assert_eq!(granted, 3);
    assert_eq!(
        remote.authorize(&cases()[0].0, &cases()[0].1),
        Ok(Some(Lease {
            soft: 1800,
            hard: 4 * 3600
        }))
    );
    // A bad or reserved policy is refused and the current one stays.
    assert_eq!(remote.load(b"secret {"), Err(Reject::Invalid));
    assert_eq!(remote.load(b"secret \"sys/x\" { }"), Err(Reject::Invalid));
    assert_eq!(remote.load(b"\xff"), Err(Reject::Invalid));
    assert!(matches!(
        remote.authorize(&cases()[0].0, &cases()[0].1),
        Ok(Some(_))
    ));
    // Only t1/only's grant changes.
    let next = b"group web { web01 web02 }
secret \"db/pw\" {
    allow group web account \"billing\" app \"/usr/bin/billing\" tier T3
    lease soft 30m hard 4h
    location any
}
";
    assert_eq!(remote.load(next), Ok(vec![n("t1/only")]));
    // The empty policy denies everything again.
    assert_eq!(remote.load(b""), Ok(vec![n("db/pw")]));
    for (name, w) in cases() {
        assert_eq!(remote.authorize(&name, &w), Ok(None));
    }
    drop(remote);
    server.join().unwrap();
}

#[test]
fn junk_requests_and_a_dead_process_fail_closed() {
    let (k, p) = UnixStream::pair().unwrap();
    let server = std::thread::spawn(move || {
        let mut chan = crate::ipc::Channel::new(p);
        serve_policy(&mut chan).unwrap();
    });
    let mut chan = crate::ipc::Channel::new(k);
    // Unknown op, truncated authorize, bad tier code: all R_ERR, and the
    // process keeps serving.
    for (op, body) in [(9u8, &b""[..]), (P_AUTHORIZE, &b"\x00"[..])] {
        chan.send(op, body).unwrap();
        let (code, out) = chan.recv().unwrap().unwrap();
        assert_eq!((code, out.len()), (R_ERR, 0));
    }
    let mut req = encode_request(&n("a"), &who("h", Tier::T1, "x", None)).unwrap();
    let tier_at = 2 + 1 + 2 + 1;
    *req.get_mut(tier_at).unwrap() = 7;
    chan.send(P_AUTHORIZE, &req).unwrap();
    assert_eq!(chan.recv().unwrap().unwrap().0, R_ERR);
    drop(chan);
    server.join().unwrap();

    let (k, p) = UnixStream::pair().unwrap();
    drop(p);
    let mut dead = AuthzClient::new(k);
    assert_eq!(dead.load(POLICY), Err(Reject::Unavailable));
    assert_eq!(
        dead.authorize(&cases()[0].0, &cases()[0].1),
        Err(Reject::Unavailable)
    );
}
