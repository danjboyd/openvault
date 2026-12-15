//! Unseal shares: the decoder and `combine` never panic on any input, and
//! a combine that succeeds always gives back the original key. The second
//! part edits real shares of a fixed 3-of-5 split and re-seals their
//! checksum (computed here as the format says), so edits get past the
//! checksum and reach the reconstruction and its set-ID check.
#![no_main]

use crypto::keys::Key32;
use crypto::shamir::{SHARE_LEN, check_share, combine, split};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

const CHECKSUM_LEN: usize = 4;

fn reseal(share: &mut [u8]) {
    let (head, sum) = share.split_at_mut(SHARE_LEN - CHECKSUM_LEN);
    let domain: &[u8] = b"openvault/share-checksum/v1";
    let h = crypto::hash::sha512_256(&[domain, &*head]);
    sum.copy_from_slice(&h[..CHECKSUM_LEN]);
}

fn fixed() -> &'static (Vec<u8>, Vec<Vec<u8>>) {
    static S: OnceLock<(Vec<u8>, Vec<Vec<u8>>)> = OnceLock::new();
    S.get_or_init(|| {
        let rk = Key32::from_slice(&[0x5a; 32]).expect("key");
        let shares = split(&rk, 3, 5).expect("split");
        (
            rk.expose().to_vec(),
            shares.iter().map(|s| s.as_slice().to_vec()).collect(),
        )
    })
}

fuzz_target!(|data: &[u8]| {
    // Raw input: one share, and as many shares as it holds.
    let _ = check_share(data);
    let raw: Vec<&[u8]> = data.chunks(SHARE_LEN).take(8).collect();
    let _ = combine(&raw);

    // Real shares, chosen and edited by the input.
    let Some((&pick, edits)) = data.split_first() else {
        return;
    };
    let (rk, shares) = fixed();
    let mut chosen: Vec<Vec<u8>> = (0..5)
        .filter(|i| pick & (1 << i) != 0)
        .map(|i| shares[i].clone())
        .collect();
    if pick & 0x80 != 0 && !chosen.is_empty() {
        let again = chosen[0].clone();
        chosen.push(again); // a share given twice
    }
    // Each edit: (share, offset, xor byte).
    for e in edits.chunks_exact(3).take(16) {
        if chosen.is_empty() {
            break;
        }
        let s = usize::from(e[0]) % chosen.len();
        let off = usize::from(e[1]) % (SHARE_LEN - CHECKSUM_LEN);
        chosen[s][off] ^= e[2];
    }
    for s in &mut chosen {
        reseal(s);
    }
    let views: Vec<&[u8]> = chosen.iter().map(Vec::as_slice).collect();
    if let Ok(k) = combine(&views) {
        assert_eq!(k.expose(), rk.as_slice(), "combine accepted shares that give another key");
    }
});
