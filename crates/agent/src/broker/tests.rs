use super::*;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};

/// A TPM that records what it was asked.
#[derive(Default)]
struct Fake {
    pcrs_seen: Arc<Mutex<Vec<Vec<u8>>>>,
    fail_sign: bool,
}

impl TpmOps for Fake {
    fn ident_point(&self) -> platform_tpm::Result<[u8; 65]> {
        Ok([4; 65])
    }
    fn unseal_seed(&mut self) -> platform_tpm::Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(vec![7; 32]))
    }
    fn sign_digest(&mut self, d: &[u8; 32]) -> platform_tpm::Result<([u8; 32], [u8; 32])> {
        if self.fail_sign {
            return Err(platform_tpm::Error::Tpm);
        }
        Ok((*d, [9; 32]))
    }
    fn quote(&mut self, n: &[u8], p: &[u8]) -> platform_tpm::Result<platform_tpm::Signed> {
        self.pcrs_seen.lock().unwrap().push(p.to_vec());
        Ok(platform_tpm::Signed {
            attest: n.to_vec(),
            signature: b"sig".to_vec(),
        })
    }
    fn activate(&mut self, i: &[u8], s: &[u8]) -> platform_tpm::Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new([b"ak:", i, s].concat()))
    }
    fn activate_ident(&mut self, i: &[u8], s: &[u8]) -> platform_tpm::Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new([b"id:", i, s].concat()))
    }
}

const PCRS: [u8; 3] = [0, 7, 9];

fn start(fake: Fake) -> (UnixStream, std::thread::JoinHandle<io::Result<()>>) {
    let (child, broker) = UnixStream::pair().unwrap();
    let h = std::thread::spawn(move || {
        let mut f = fake;
        let r = broker.try_clone().unwrap();
        serve(&mut f, &PCRS, r, broker)
    });
    (child, h)
}

fn client(s: &UnixStream) -> Client<UnixStream, UnixStream> {
    Client::new(s.try_clone().unwrap(), s.try_clone().unwrap())
}

#[test]
fn every_operation_round_trips_and_the_broker_picks_the_pcrs() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (s, h) = start(Fake {
        pcrs_seen: seen.clone(),
        fail_sign: false,
    });
    let mut c = client(&s);
    assert_eq!(c.ident_point().unwrap(), [4; 65]);
    assert_eq!(c.unseal_seed().unwrap().as_slice(), &[7; 32]);
    assert_eq!(c.sign_digest(&[1; 32]).unwrap(), ([1; 32], [9; 32]));
    let q = c.quote(b"nonce", &[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
    assert_eq!(
        (q.attest.as_slice(), q.signature.as_slice()),
        (&b"nonce"[..], &b"sig"[..])
    );
    assert_eq!(
        *seen.lock().unwrap(),
        vec![PCRS.to_vec()],
        "the child can't choose the PCRs"
    );
    assert_eq!(c.activate(b"obj", b"sec").unwrap().as_slice(), b"ak:objsec");
    assert_eq!(c.activate_ident(b"", b"s").unwrap().as_slice(), b"id:s");
    drop((c, s));
    h.join().unwrap().unwrap();
}

#[test]
fn a_tpm_failure_is_an_answer_not_the_end() {
    let (s, h) = start(Fake {
        fail_sign: true,
        ..Fake::default()
    });
    let mut c = client(&s);
    assert_eq!(c.sign_digest(&[0; 32]), Err(platform_tpm::Error::Tpm));
    assert_eq!(c.ident_point().unwrap(), [4; 65]);
    drop((c, s));
    h.join().unwrap().unwrap();
}

#[test]
fn the_seed_is_given_once() {
    let (s, h) = start(Fake::default());
    let mut c = client(&s);
    c.unseal_seed().unwrap();
    assert_eq!(c.unseal_seed(), Err(platform_tpm::Error::Connect));
    assert!(
        h.join().unwrap().is_err(),
        "a second SEED ends the connection"
    );
}

/// Send raw bytes; the broker must end the connection with an error.
fn refused(raw: &[u8]) {
    let (mut s, h) = start(Fake::default());
    s.write_all(raw).unwrap();
    // Nothing more is coming: a frame cut short must not wait forever.
    s.shutdown(std::net::Shutdown::Write).unwrap();
    assert!(h.join().unwrap().is_err(), "{raw:02x?}");
}

#[test]
fn malformed_requests_end_the_connection() {
    refused(&[0x7f, 0, 0, 0, 0]); // an unknown op
    refused(&[OP_SIGN, 0, 0, 0, 3, 1, 2, 3]); // a short digest
    refused(&[OP_POINT, 0, 0, 0, 1, 0]); // a body where none belongs
    refused(&[OP_QUOTE, 0, 0, 0, 0]); // an empty nonce
    refused(&[OP_SIGN, 0xff, 0xff, 0xff, 0xff]); // over MAX_FRAME
    refused(&[OP_ACTIVATE, 0, 0, 0, 4, 0, 0, 0, 9]); // id_object longer than the body
    refused(&[OP_SIGN, 0, 0]); // cut short in the header
}
