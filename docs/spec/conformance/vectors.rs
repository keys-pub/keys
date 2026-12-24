//! Independent checks of the Swift fixtures, not a general-purpose protocol implementation.
use base64::{engine::general_purpose::STANDARD, Engine};
use bech32::{Bech32m, Hrp};
use chacha20poly1305::{
    aead::{Aead, Payload},
    ChaCha20Poly1305, KeyInit,
};
use hpke::{
    aead::AesGcm256, kdf::HkdfSha256, kem::XWingRejectNonContrib as Wing, Deserializable, Kem,
    OpModeR, Serializable,
};
use ml_dsa::{Keypair, MlDsa65, Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

type Public = VerifyingKey<MlDsa65>;
type Roots = [Public; 3];
const SIG: usize = 3309;
const SLOT: usize = 1200;
const VERSION: u8 = 1;

fn fixtures() -> Value {
    serde_json::from_str(include_str!("vectors.json")).unwrap()
}
fn bytes(field: &Value) -> Vec<u8> {
    STANDARD.decode(field.as_str().unwrap()).unwrap()
}
fn hash(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}
fn input(role: &str, p: &[u8]) -> Vec<u8> {
    [b"keys.pub/", role.as_bytes(), &[0], p].concat()
}
fn signing(n: u8) -> Public {
    SigningKey::<MlDsa65>::from_seed(&[n; 32].into()).verifying_key()
}
fn roots(start: u8) -> Roots {
    let mut keys = [signing(start), signing(start + 1), signing(start + 2)];
    keys.sort_by_key(|k| k.encode());
    keys
}
fn descriptor(keys: &Roots) -> Vec<u8> {
    keys.iter().flat_map(|k| k.encode().to_vec()).collect()
}
fn identity(keys: &Roots) -> [u8; 32] {
    hash(&input(
        "identity",
        &[&[VERSION][..], &descriptor(keys)].concat(),
    ))
}
fn wing(n: u8) -> <Wing as Kem>::PrivateKey {
    <Wing as Kem>::PrivateKey::from_bytes(&[n; 32]).unwrap()
}
fn working(n: u8) -> Vec<u8> {
    [
        signing(n).encode().as_slice(),
        Wing::sk_to_pk(&wing(n + 1)).to_bytes().as_slice(),
    ]
    .concat()
}
fn verify(key: &Public, role: &str, p: &[u8], raw: &[u8]) -> bool {
    Signature::<MlDsa65>::try_from(raw).is_ok_and(|sig| key.verify(&input(role, p), &sig).is_ok())
}

// The callback must never see the body on a failed check.
fn receive<T>(
    frame: &[u8],
    id: &[u8; 32],
    keys: &Roots,
    decode: impl FnOnce(&[u8]) -> T,
) -> Option<T> {
    if !(6693..=16384).contains(&frame.len()) || frame[..32] != *id || frame[32] != VERSION {
        return None;
    }
    let (i, j) = match frame[33] {
        3 => (0, 1),
        5 => (0, 2),
        6 => (1, 2),
        _ => return None,
    };
    let (p, signatures) = frame.split_at(frame.len() - 2 * SIG);
    if !verify(&keys[i], "history", p, &signatures[..SIG])
        || !verify(&keys[j], "history", p, &signatures[SIG..])
    {
        return None;
    }
    Some(decode(&p[34..]))
}

#[test]
fn verify_history_and_recovery() {
    let v = fixtures();
    let mut keys = roots(1);
    let id = identity(&keys);
    assert_eq!(bytes(&v["identity"]), id);
    let display = bech32::encode::<Bech32m>(Hrp::parse("keys").unwrap(), &id).unwrap();
    assert_eq!(
        display,
        "keys1qxwlfrrc77dxwv4jdmkyl7l2g52r3a8vcy7dhpu9plccsy0q4ljqlzrasn"
    );
    let replacement = roots(6);
    let events = [
        (5, working(4)),
        (2, b"example.org".to_vec()),
        (3, 2u64.to_be_bytes().to_vec()),
        (1, (0..16).chain(*b"alice").collect()),
        (7, [descriptor(&replacement), working(9)].concat()),
        (6, working(19)),
        (4, vec![]),
    ];
    assert_eq!(v["history"].as_array().unwrap().len(), events.len());
    let mut prev = [0; 32];
    for (i, (op, arg)) in events.into_iter().enumerate() {
        let f = bytes(&v["history"][i]);
        if i == 5 {
            assert!(receive(&f, &id, &roots(1), |_| ()).is_none());
        }
        receive(&f, &id, &keys, |b| {
            assert_eq!(b[..8], (i as u64 + 1).to_be_bytes());
            assert_eq!(b[8..40], prev);
            assert_eq!(b[40], op);
            assert_eq!(b[41..], arg);
        })
        .unwrap();
        prev = hash(&input("head", &f[..f.len() - 2 * SIG]));
        assert_eq!(bytes(&v["heads"][i]), prev);
        if op == 7 {
            keys = replacement.clone();
        }
    }
}

#[test]
fn any_two_current_admins_can_recover() {
    let mut admins = [1, 2, 3].map(|n| SigningKey::<MlDsa65>::from_seed(&[n; 32].into()));
    admins.sort_by_key(|k| k.verifying_key().encode());
    let keys = roots(1);
    let id = identity(&keys);
    let recovery = bytes(&fixtures()["history"][4]);
    let end = recovery.len() - 2 * SIG;
    for (mask, lo, hi) in [(3, 0, 1), (5, 0, 2), (6, 1, 2)] {
        // Alternative proposals at the same checkpoint. Only one can be published.
        let mut f = recovery[..end].to_vec();
        f[33] = mask;
        let msg = input("history", &f);
        for slot in [lo, hi] {
            // Deterministic signing for test data only.
            let sig: Signature<MlDsa65> = admins[slot].sign(&msg);
            f.extend_from_slice(&sig.encode());
        }
        assert_eq!(receive(&f, &id, &keys, |body| body[40]), Some(7));
        assert!(receive(&f, &id, &roots(6), |_| ()).is_none());
        f.copy_within(end..end + SIG, end + SIG);
        assert!(receive(&f, &id, &keys, |_| ()).is_none());
    }
}

#[test]
fn reject_before_decoding() {
    let v = fixtures();
    let keys = roots(1);
    let id = identity(&keys);
    let frame = bytes(&v["history"][0]);
    let reject = |f: &[u8]| {
        assert_eq!(
            receive(f, &id, &keys, |_| panic!("unverified body")),
            None::<()>
        )
    };
    for size in [0, 32, 33, 6692, frame.len() - 1] {
        reject(&frame[..size]);
    }
    reject(&[0; 16385]);
    for i in [
        0,
        32,
        33,
        34,
        42,
        74,
        75,
        frame.len() - SIG - 1,
        frame.len() - 1,
    ] {
        let mut f = frame.clone();
        f[i] ^= 1;
        reject(&f);
    }
    let mut duplicate = frame.clone();
    let end = frame.len();
    duplicate.copy_within(end - 2 * SIG..end - SIG, end - SIG);
    reject(&duplicate);
    assert!(receive(&frame, &id, &roots(6), |_| ()).is_none());
}

fn authenticated<'a>(f: &'a [u8], size: usize, role: &str, key: &Public) -> Option<&'a [u8]> {
    if f.len() != size || f[32] != VERSION || f[..32] != hash(&input("signer", &key.encode())) {
        return None;
    }
    let (p, sig) = f.split_at(f.len() - SIG);
    verify(key, role, p, sig).then_some(&p[33..])
}

#[test]
fn witness_challenge_and_threshold() {
    let v = fixtures();
    let receipt = bytes(&v["witness"]);
    let key = signing(11);
    assert!(authenticated(&receipt, 3446, "content", &key).is_none());
    let votes_for = |challenge: [u8; 32], seq: u64, head: &[u8]| {
        let expected = [
            bytes(&v["identity"]).as_slice(),
            &challenge,
            &seq.to_be_bytes(),
            head,
        ]
        .concat();
        authenticated(&receipt, 3446, "witness", &key) == Some(expected.as_slice())
    };
    let head = bytes(&v["heads"][0]);
    assert!(votes_for([21; 32], 1, &head));
    assert!(!votes_for([22; 32], 1, &head));
    assert!(!votes_for([21; 32], 2, &head));
    assert!(!votes_for([21; 32], 1, &bytes(&v["heads"][1])));
    // Exhaust every possible set of seven voters. Repeats cannot set a second bit.
    let quorum = |votes: u8| votes.count_ones() >= 5;
    for a in 0u8..128 {
        assert_eq!(quorum(a), 7 - a.count_ones() <= 2);
        for b in 0u8..128 {
            if quorum(a) && quorum(b) {
                assert!((a & b).count_ones() >= 3);
            }
        }
    }
}

fn check_signature(v: &Value, signed: &[u8], mode: u8, binding: [u8; 32]) {
    let key = signing(4);
    let body = authenticated(signed, 5431, "content", &key).unwrap();
    let text = v["message"].as_str().unwrap().as_bytes();
    assert_eq!(
        body,
        [
            key.encode().as_slice(),
            &bytes(&v["identity"]),
            &bytes(&v["heads"][0]),
            &[mode],
            &binding,
            &(text.len() as u64).to_be_bytes(),
            &hash(text)
        ]
        .concat()
    );
}

#[test]
fn detached_signature() {
    let v = fixtures();
    check_signature(&v, &bytes(&v["detached"]), 0, [0; 32]);
}

fn check_offer(v: &Value, i: usize) -> [u8; 32] {
    let offer = bytes(&v["offers"][i]);
    let alice = bytes(&v["identity"]);
    let epoch = bytes(&v["heads"][0]);
    let (signer, owner, owner_epoch) = if i == 0 {
        let keys = roots(14);
        let bob = identity(&keys);
        let create = bytes(&v["bobCreate"]);
        receive(&create, &bob, &keys, |b| assert_eq!(b[41..], working(17))).unwrap();
        (
            17,
            bob.to_vec(),
            hash(&input("head", &create[..create.len() - 2 * SIG])).to_vec(),
        )
    } else {
        (4, alice.clone(), epoch.clone())
    };
    let body = authenticated(&offer, 4718, "offer", &signing(signer)).unwrap();
    assert_eq!(
        body,
        [
            owner,
            owner_epoch,
            alice,
            epoch,
            vec![22 + i as u8; 32],
            Wing::sk_to_pk(&wing(12 + i as u8)).to_bytes().to_vec()
        ]
        .concat()
    );
    hash(&input("handle", &offer[..offer.len() - SIG]))
}

#[test]
fn open_live_and_archive_envelopes() {
    let v = fixtures();
    let text = v["message"].as_str().unwrap().as_bytes();
    assert_eq!(Wing::KEM_ID, 0x647a);
    for (name, flags, seeds) in [("live", 3, &[12u8, 13][..]), ("archive", 1, &[18u8][..])] {
        let object = bytes(&v[name]);
        let (header, ciphertext) = object.split_at(15 + seeds.len() * SLOT);
        let (a, slots) = header.split_at(15);
        assert_eq!(
            a,
            [
                b"KEYS".as_slice(),
                &[VERSION, flags, seeds.len() as u8],
                &(text.len() as u64).to_be_bytes()
            ]
            .concat()
        );
        let binding = hash(header);
        let aad = input(
            "chunk",
            &[binding.as_slice(), &0u64.to_be_bytes(), &[1]].concat(),
        );
        for (i, &seed) in seeds.iter().enumerate() {
            let slot = &slots[i * SLOT..(i + 1) * SLOT];
            let handle = if flags == 3 {
                check_offer(&v, i)
            } else {
                [24; 32]
            };
            assert_eq!(slot[..32], handle);
            let enc = <Wing as Kem>::EncappedKey::from_bytes(&slot[32..1152]).unwrap();
            let unwrap = |n, index| {
                let info = input("wrap", &[a, &[index], &handle].concat());
                hpke::single_shot_open::<AesGcm256, HkdfSha256, Wing>(
                    &OpModeR::Base,
                    &wing(n),
                    &enc,
                    &info,
                    &slot[1152..],
                    a,
                )
            };
            assert!(unwrap(seed, 1 - i as u8).is_err());
            if flags == 3 {
                // A later copy of the recipient's archive key cannot open this slot.
                assert!(unwrap(if i == 0 { 18 } else { 5 }, i as u8).is_err());
            }
            let k = unwrap(seed, i as u8).unwrap();
            let cipher = ChaCha20Poly1305::new_from_slice(&k).unwrap();
            let open = |msg: &[u8]| cipher.decrypt(&[0; 12].into(), Payload { msg, aad: &aad });
            assert!(open(&ciphertext[..ciphertext.len() - 1]).is_err());
            let plain = open(ciphertext).unwrap();
            assert_eq!(&plain[..text.len()], text);
            check_signature(
                &v,
                &plain[text.len()..],
                if flags == 3 { 2 } else { 1 },
                binding,
            );
        }
    }
}
