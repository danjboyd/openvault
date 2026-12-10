use super::*;
use crate::root::RootBody;
use crypto::sign::DualSigningKey;

struct Fixed(Seen);

impl Witness for Fixed {
    fn name(&self) -> String {
        "w".into()
    }
    fn latest(&mut self) -> Seen {
        self.0.clone()
    }
}

fn root(k: &DualSigningKey, counter: u64, tag: u8) -> SignedRoot {
    RootBody {
        tree_size: counter,
        merkle_root: [tag; 32],
        counter,
        timestamp: 1,
    }
    .sign(k)
    .unwrap()
}

fn check(seen: Vec<Seen>, local: &SignedRoot, pk: &DualPublicKey) -> Result<(), Refusal> {
    let list = seen
        .into_iter()
        .map(|s| Box::new(Fixed(s)) as Box<dyn Witness>)
        .collect();
    Witnesses::new(list, false).check(local, pk, |_| {})
}

#[test]
fn witnesses_decide_as_the_spec_says() {
    let k = DualSigningKey::generate().unwrap();
    let pk = k.public();
    let local = root(&k, 5, 1);
    let ok = |s: Vec<Seen>| check(s, &local, pk);

    // Behind, equal, or a new witness: serve.
    assert_eq!(ok(vec![Seen::Root(root(&k, 4, 1))]), Ok(()));
    assert_eq!(ok(vec![Seen::Root(local.clone())]), Ok(()));
    assert_eq!(ok(vec![Seen::Nothing]), Ok(()));
    assert_eq!(ok(vec![Seen::Counter(5)]), Ok(()));
    // One reachable is enough.
    assert_eq!(
        ok(vec![Seen::Unreachable("x".into()), Seen::Nothing]),
        Ok(())
    );

    // Ahead of us, or a different root at our counter: rolled back.
    assert!(matches!(
        ok(vec![Seen::Root(root(&k, 6, 1))]),
        Err(Refusal::RolledBack(_))
    ));
    assert!(matches!(
        ok(vec![Seen::Root(root(&k, 5, 2))]),
        Err(Refusal::RolledBack(_))
    ));
    assert!(matches!(
        ok(vec![Seen::Counter(6)]),
        Err(Refusal::RolledBack(_))
    ));
    // Any one witness ahead refuses, whatever the others say.
    assert!(matches!(
        ok(vec![Seen::Nothing, Seen::Root(root(&k, 9, 1))]),
        Err(Refusal::RolledBack(_))
    ));

    // A root signed by another key is not counted: it can't refuse, and
    // it doesn't count as reached.
    let other = DualSigningKey::generate().unwrap();
    assert!(matches!(
        ok(vec![Seen::Root(root(&other, 9, 1))]),
        Err(Refusal::NoWitness(_))
    ));

    // None reachable: refused (N40), unless approved once.
    assert!(matches!(
        ok(vec![Seen::Unreachable("down".into())]),
        Err(Refusal::NoWitness(_))
    ));
    let mut w = Witnesses::new(
        vec![Box::new(Fixed(Seen::Unreachable("down".into())))],
        false,
    );
    w.allow_once_without();
    assert_eq!(w.check(&local, pk, |_| {}), Ok(()));
    assert!(
        w.check(&local, pk, |_| {}).is_err(),
        "the approval is used once"
    );

    // None configured: refused unless allowed (-N).
    assert!(matches!(ok(vec![]), Err(Refusal::NoWitness(_))));
    assert_eq!(Witnesses::none_needed().check(&local, pk, |_| {}), Ok(()));
}
