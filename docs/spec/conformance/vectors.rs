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

mod chat;

type Public = VerifyingKey<MlDsa65>;
type Roots = [Public; 3];
const SIG: usize = 3309;
const SLOT: usize = 1168;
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

fn valid_signature(v: &Value, signed: &[u8], mode: u8, binding: [u8; 32]) -> bool {
    let key = signing(4);
    let Some(body) = authenticated(signed, 5431, "content", &key) else {
        return false;
    };
    let text = v["message"].as_str().unwrap().as_bytes();
    body == [
        key.encode().as_slice(),
        &bytes(&v["identity"]),
        &bytes(&v["heads"][0]),
        &[mode],
        &binding,
        &(text.len() as u64).to_be_bytes(),
        &hash(text),
    ]
    .concat()
}

#[test]
fn detached_signature() {
    let v = fixtures();
    assert!(valid_signature(&v, &bytes(&v["detached"]), 0, [0; 32]));
}

fn bob_at_creation(v: &Value) -> ([u8; 32], [u8; 32]) {
    let keys = roots(14);
    let bob = identity(&keys);
    let create = bytes(&v["bobCreate"]);
    receive(&create, &bob, &keys, |b| {
        assert_eq!(b[..8], 1u64.to_be_bytes());
        assert_eq!(b[8..40], [0; 32]);
        assert_eq!(b[40], 5);
        assert_eq!(b[41..], working(17));
    })
    .unwrap();
    (bob, hash(&input("head", &create[..create.len() - 2 * SIG])))
}

const CHUNK: usize = 1_048_576;
const CREATED: u64 = 1_800_000_000;
const DAY: u64 = 86_400;

fn chunk_context(binding: &[u8; 32], i: usize, last: bool) -> ([u8; 12], Vec<u8>) {
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&(i as u64).to_be_bytes());
    let aad = input(
        "chunk",
        &[binding.as_slice(), &nonce[4..], &[u8::from(last)]].concat(),
    );
    (nonce, aad)
}

// The same chunk decoder serves both objects. These examples fit in memory.
fn unseal(blob: &[u8], key: &[u8], binding: &[u8; 32], n: usize) -> Option<Vec<u8>> {
    let count = n.div_ceil(CHUNK).max(1);
    if blob.len() != n.checked_add(count.checked_mul(16)?)? {
        return None;
    }
    let cipher = ChaCha20Poly1305::new_from_slice(key).ok()?;
    let mut plain = Vec::new();
    for (i, part) in blob.chunks(CHUNK + 16).enumerate() {
        let (nonce, aad) = chunk_context(binding, i, i + 1 == count);
        plain.extend(
            cipher
                .decrypt(
                    &nonce.into(),
                    Payload {
                        msg: part,
                        aad: &aad,
                    },
                )
                .ok()?,
        );
    }
    Some(plain)
}

fn unwrap_slot(
    a: &[u8],
    slot: &[u8],
    index: u8,
    recipient: &<Wing as Kem>::PrivateKey,
) -> Option<Vec<u8>> {
    let enc = <Wing as Kem>::EncappedKey::from_bytes(&slot[..1120]).ok()?;
    hpke::single_shot_open::<AesGcm256, HkdfSha256, Wing>(
        &OpModeR::Base,
        recipient,
        &enc,
        &input("wrap", &[a, &[index]].concat()),
        &slot[1120..],
        a,
    )
    .ok()
}

#[test]
fn archive_reopens_with_original_key_after_rotation() {
    let v = fixtures();
    let object = bytes(&v["archive"]);
    let text = v["message"].as_str().unwrap().as_bytes();
    // Each call starts with just the signed fixture and one private key.
    // No saved file key, slot number or chat state crosses calls.
    let open = |recipient: &<Wing as Kem>::PrivateKey| {
        let (header, blob) = object.split_at(15 + usize::from(object[6]) * SLOT);
        let (a, slots) = header.split_at(15);
        let mut matches = slots
            .chunks_exact(SLOT)
            .enumerate()
            .filter_map(|(i, slot)| unwrap_slot(a, slot, i as u8, recipient));
        let key = matches.next()?;
        assert!(matches.next().is_none());
        let binding = hash(header);
        let plain = unseal(blob, &key, &binding, text.len() + 5431)?;
        let (original, trailer) = plain.split_at(text.len());
        assert!(valid_signature(&v, trailer, 1, binding));
        Some(original.to_vec())
    };
    let saved = wing(5).to_bytes();
    assert_eq!(open(&wing(5)).as_deref(), Some(text));
    assert!(open(&wing(10)).is_none()); // Alice's recovery key pair
    assert!(open(&wing(20)).is_none()); // subsequent rotation
    let restored = <Wing as Kem>::PrivateKey::from_bytes(&saved).unwrap();
    assert_eq!(open(&restored).as_deref(), Some(text));
}

#[test]
fn archive_export() {
    let v = fixtures();
    let message = v["message"].as_str().unwrap().as_bytes();
    assert_eq!(Wing::KEM_ID, 0x647a);
    for (name, flags, seeds, text) in [
        ("archive", 1, &[18u8, 5][..], message),
        ("emptyArchive", 0, &[18u8][..], &[][..]),
    ] {
        let object = bytes(&v[name]);
        let (header, blob) = object.split_at(15 + seeds.len() * SLOT);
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
        for (i, slot) in slots.chunks_exact(SLOT).enumerate() {
            let recipient = wing(seeds[i]);
            assert!(unwrap_slot(a, slot, 1 - i as u8, &recipient).is_none());
            assert!(unwrap_slot(a, slot, i as u8, &wing(10)).is_none());
            let key = unwrap_slot(a, slot, i as u8, &recipient).unwrap();
            let n = text.len() + if flags == 1 { 5431 } else { 0 };
            assert!(unseal(&blob[..blob.len() - 1], &key, &binding, n).is_none());
            let plain = unseal(blob, &key, &binding, n).unwrap();
            let (original, trailer) = plain.split_at(text.len());
            assert_eq!(original, text);
            if flags == 1 {
                assert!(valid_signature(&v, trailer, 1, binding));
            } else {
                assert!(trailer.is_empty());
            }
        }
    }
}

// Only call after MLS authentication. The application gets the group, epoch and
// sender from the verified event, never from the storage service.
#[derive(Clone, Copy)]
struct Context {
    group: [u8; 32],
    epoch: u64,
    sender: [u8; 32],
}

fn context(v: &Value) -> Context {
    let alice: [u8; 32] = bytes(&v["identity"]).try_into().unwrap();
    let mut admins = [alice, bob_at_creation(v).0];
    admins.sort();
    let policy = [&[1, 0][..], &[22; 32], &[2], &admins[0], &admins[1]].concat();
    Context {
        group: hash(&input("mls-group", &policy)),
        epoch: 7,
        sender: alice,
    }
}

impl Context {
    fn binding(&self, prefix: &[u8]) -> [u8; 32] {
        hash(&input(
            "attachment",
            &[
                self.group.as_slice(),
                &self.epoch.to_be_bytes(),
                &self.sender,
                prefix,
            ]
            .concat(),
        ))
    }

    fn open(&self, d: &[u8], blob: &[u8], now: u64) -> Option<Vec<u8>> {
        if d.len() != 114 || d[..2] != [VERSION, 4] {
            return None;
        }
        let len = u64::from_be_bytes(d[34..42].try_into().ok()?);
        let created = u64::from_be_bytes(d[42..50].try_into().ok()?);
        if len > 1 << 36
            || created > now.checked_add(300)?
            || now >= created.checked_add(30 * DAY)?
        {
            return None;
        }
        let binding = self.binding(&d[..50]);
        if hash(blob) != d[82..] {
            return None;
        }
        unseal(blob, &d[50..82], &binding, len.try_into().ok()?)
    }
}

#[test]
fn attachment_binds_authenticated_mls_context() {
    let v = fixtures();
    let ctx = context(&v);
    let d = bytes(&v["attachment"]);
    let blob = bytes(&v["blob"]);
    let text = v["message"].as_str().unwrap().as_bytes();
    assert_eq!(d[2..34], [23; 32]);
    assert_eq!(ctx.open(&d, &blob, CREATED + 29 * DAY).unwrap(), text);
    for wrong in [
        Context {
            group: [0; 32],
            ..ctx
        },
        Context { epoch: 8, ..ctx },
        Context {
            sender: [0; 32],
            ..ctx
        },
    ] {
        assert!(wrong.open(&d, &blob, CREATED).is_none());
    }
    for i in [0, 1, 2, 41, 49, 50, 82, 113] {
        let mut bad = d.clone();
        bad[i] ^= 1;
        assert!(ctx.open(&bad, &blob, CREATED).is_none());
    }
    assert!(ctx.open(&d[..113], &blob, CREATED).is_none());
    assert!(ctx.open(&d, &blob, CREATED - 301).is_none());
    assert!(ctx.open(&d, &blob, CREATED + 30 * DAY).is_none());
    let mut tampered = blob.clone();
    tampered[0] ^= 1;
    assert!(ctx.open(&d, &tampered, CREATED).is_none());
    let mut forged = d.clone();
    forged[82..].copy_from_slice(&hash(&tampered));
    assert!(ctx.open(&forged, &tampered, CREATED).is_none());
}

#[test]
fn file_chunk_boundaries_match_cryptokit() {
    let v = fixtures();
    let ctx = context(&v);
    for (i, size) in [0, CHUNK - 1, CHUNK, CHUNK + 1].into_iter().enumerate() {
        let d = bytes(&v["boundaries"][i]);
        assert_eq!(d[2..34], [24 + i as u8; 32]);
        assert_eq!(d[34..42], (size as u64).to_be_bytes());
        let binding = ctx.binding(&d[..50]);
        let cipher = ChaCha20Poly1305::new_from_slice(&d[50..82]).unwrap();
        let mut blob = Vec::new();
        let text = vec![0xA5; size];
        let count = size.div_ceil(CHUNK).max(1);
        for j in 0..count {
            let (nonce, aad) = chunk_context(&binding, j, j + 1 == count);
            let part = &text[j * CHUNK..size.min((j + 1) * CHUNK)];
            blob.extend(
                cipher
                    .encrypt(
                        &nonce.into(),
                        Payload {
                            msg: part,
                            aad: &aad,
                        },
                    )
                    .unwrap(),
            );
        }
        assert_eq!(hash(&blob), d[82..]);
        assert_eq!(ctx.open(&d, &blob, CREATED).unwrap(), text);
        assert!(unseal(&blob[1..], &d[50..82], &binding, size).is_none());
        if count > 1 {
            blob.rotate_left(CHUNK + 16);
            assert!(unseal(&blob, &d[50..82], &binding, size).is_none());
        }
    }
}
