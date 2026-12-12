//! A vault with an HSM, end to end against [`Simulated`].

use super::{Device, HsmError, Simulated};
use crate::keeper::KeeperError;
use crate::service::{self, SealedVault, ServiceError};
use crate::storage::Storage;
use proto::SecretName;

const NOW: u64 = 1_800_000_000;
const PIN: &[u8] = b"0001password";

fn n(s: &str) -> SecretName {
    SecretName::new(s).unwrap()
}

fn dir() -> std::path::PathBuf {
    let r: [u8; 8] = crypto::rng::array();
    std::env::temp_dir().join(format!("ov-hsm-{}", u64::from_be_bytes(r)))
}

#[test]
fn pin_unseal_keeps_mk_in_the_hsm_and_quorum_reads_the_same_records() {
    let d = dir();
    let mut dev = Simulated::default();
    let (shares, mut v) =
        service::initialise_hsm(&d, 2, 3, NOW - 10, &["v.test".into()], &mut dev, PIN).unwrap();
    assert!(d.join(service::KEYS_HSM).exists());
    v.put(&n("db/pw"), b"one", [0; 32], NOW).unwrap();
    drop(v);

    // A format 2 record on disk.
    let mut sv = SealedVault::open(&d).unwrap();
    let rec = crate::storage::Storage::latest(sv_storage(&mut sv), &n("db/pw"))
        .unwrap()
        .unwrap();
    assert_eq!(rec.format(), crate::store::record::RECORD_FORMAT_HSM);
    drop(sv);

    // PIN unseal: wrong PIN refused; right PIN unseals with MK in the HSM.
    let sv = SealedVault::open(&d)
        .unwrap()
        .with_hsm(Box::new(dev.clone()));
    let (sv, e) = *sv.unseal_pin(b"wrong").err().unwrap();
    assert_eq!(
        e,
        ServiceError::Keeper(KeeperError::Hsm(HsmError::WrongPin))
    );
    let mut v = sv.unseal_pin(PIN).ok().unwrap();
    assert!(v.mk_in_hsm());
    assert_eq!(v.get(&n("db/pw"), None).unwrap().value.as_slice(), b"one");
    v.put(&n("db/pw"), b"two", [0; 32], NOW).unwrap();
    v.scrub(NOW).unwrap();
    drop(v);

    // Quorum (recovery, a standby): the same records, in software.
    let mut sv = SealedVault::open(&d).unwrap();
    sv.submit(shares[0].as_slice()).unwrap();
    sv.submit(shares[1].as_slice()).unwrap();
    let mut v = sv.unseal().ok().unwrap();
    assert!(!v.mk_in_hsm());
    assert_eq!(
        v.get(&n("db/pw"), Some(1)).unwrap().value.as_slice(),
        b"one"
    );
    assert_eq!(v.get(&n("db/pw"), None).unwrap().value.as_slice(), b"two");
    v.put(&n("db/pw"), b"three", [0; 32], NOW).unwrap();
    drop(v);

    // Another vault's HSM doesn't open this one.
    let mut other = Simulated::default();
    other.put_mk(PIN, &[5; 32]).unwrap();
    let sv = SealedVault::open(&d).unwrap().with_hsm(Box::new(other));
    let (_, e) = *sv.unseal_pin(PIN).err().unwrap();
    assert_eq!(e, ServiceError::Keeper(KeeperError::WrongKey));
    // No HSM configured: refused.
    let sv = SealedVault::open(&d).unwrap();
    let (_, e) = *sv.unseal_pin(PIN).err().unwrap();
    assert_eq!(e, ServiceError::Policy);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_vault_without_an_hsm_is_unchanged() {
    let d = dir();
    let (_shares, mut v) = service::initialise(&d, 2, 3, NOW - 10, &["v.test".into()]).unwrap();
    assert!(!d.join(service::KEYS_HSM).exists());
    v.put(&n("a"), b"x", [0; 32], NOW).unwrap();
    assert!(!v.mk_in_hsm());
    drop(v);
    let mut sv = SealedVault::open(&d).unwrap();
    let rec = sv_storage(&mut sv).latest(&n("a")).unwrap().unwrap();
    assert_eq!(rec.format(), crate::store::record::RECORD_FORMAT);
    std::fs::remove_dir_all(&d).unwrap();
}

fn sv_storage(sv: &mut SealedVault) -> &mut crate::store::Store {
    sv.storage_mut()
}

#[test]
fn the_pin_comes_sealed_to_the_keeper_and_unseals_over_the_admin_protocol() {
    use crate::admin::State;
    use crate::agents::Agents;
    use proto::vault::{ErrorCode, VaultMsg};
    let d = dir();
    let mut dev = Simulated::default();
    let (shares, v) =
        service::initialise_hsm(&d, 2, 3, NOW - 10, &["v.test".into()], &mut dev, PIN).unwrap();
    drop(v);
    let kp = crate::adminseal::KeeperPub::load(&d).unwrap();
    let sv = SealedVault::open(&d).unwrap().with_hsm(Box::new(dev));
    let mut st = State::Sealed(sv, Agents::new());
    let nonce = |st: &State| match st {
        State::Sealed(sv, _) => sv.unseal_nonce(),
        _ => panic!("not sealed"),
    };
    let pin_msg = |nonce: [u8; 16], pin: &[u8]| {
        VaultMsg::AdminUnseal(
            crate::adminseal::unseal_pin_message(&kp, crypto::rng::array(), &nonce, pin).unwrap(),
        )
    };
    // A wrong PIN: denied, still sealed.
    let m = pin_msg(nonce(&st), b"wrong");
    assert!(
        matches!(st.handle("alice", m, NOW), VaultMsg::Error(e) if e.code == ErrorCode::DENIED)
    );
    assert!(!st.is_unsealed());
    // A share sent as a PIN, or the PIN sealed as a share: refused.
    let as_share = VaultMsg::AdminUnseal(
        crate::adminseal::unseal_message(&kp, crypto::rng::array(), &nonce(&st), PIN).unwrap(),
    );
    assert!(matches!(
        st.handle("alice", as_share, NOW),
        VaultMsg::Error(_)
    ));
    let mut flipped = crate::adminseal::unseal_message(
        &kp,
        crypto::rng::array(),
        &nonce(&st),
        shares[0].as_slice(),
    )
    .unwrap();
    flipped.kind = proto::vault::UnsealKind::HsmPin;
    assert!(matches!(
        st.handle("alice", VaultMsg::AdminUnseal(flipped), NOW),
        VaultMsg::Error(e) if e.code == ErrorCode::DENIED
    ));
    // The right PIN unseals, MK in the HSM.
    let m = pin_msg(nonce(&st), PIN);
    assert!(matches!(st.handle("alice", m, NOW), VaultMsg::AdminStatusInfo(s) if !s.sealed));
    assert!(st.vault_mut().unwrap().mk_in_hsm());
    // The daily restart (N60): due a day after the unseal, not before.
    let day = crate::service::RESTART_EVERY;
    assert!(!st.tick(NOW + day - 1));
    assert!(st.tick(NOW + day));
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_vault_without_an_hsm_does_not_restart_daily() {
    use crate::admin::State;
    use crate::agents::Agents;
    use proto::vault::VaultMsg;
    let d = dir();
    let (shares, v) = service::initialise(&d, 2, 3, NOW - 10, &["v.test".into()]).unwrap();
    drop(v);
    let kp = crate::adminseal::KeeperPub::load(&d).unwrap();
    let mut st = State::Sealed(SealedVault::open(&d).unwrap(), Agents::new());
    for s in &shares[..2] {
        let State::Sealed(sv, _) = &st else { panic!() };
        let m = crate::adminseal::unseal_message(
            &kp,
            crypto::rng::array(),
            &sv.unseal_nonce(),
            s.as_slice(),
        )
        .unwrap();
        st.handle("alice", VaultMsg::AdminUnseal(m), NOW);
    }
    assert!(st.is_unsealed());
    assert!(!st.tick(NOW + 10 * crate::service::RESTART_EVERY));
    std::fs::remove_dir_all(&d).unwrap();
}
