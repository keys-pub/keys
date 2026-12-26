//! Independent checks of the Swift fixtures, not a general-purpose protocol implementation.
use base64::{engine::general_purpose::STANDARD, Engine};
use bech32::{Bech32m, Hrp};
use chacha20poly1305::{
    aead::{Aead, Payload},
    ChaCha20Poly1305, KeyInit,
};
use hpke::{
    aead::{Aead as _, ChaCha20Poly1305 as HpkeAead},
    kdf::{HkdfSha384, Kdf},
    kem::XWingRejectNonContrib as Wing,
    Deserializable, Kem, OpModeR, Serializable,
};
use ml_dsa::{Keypair, MlDsa44, Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha384};

mod chat;

type Public = VerifyingKey<MlDsa44>;
type Roots = [Public; 3];
const HASH_LEN: usize = 48;
type HashBytes = [u8; HASH_LEN];
const SIG: usize = 2420;
const PUBLIC_KEY: usize = 1312;
const SIGNED_HEADER: usize = HASH_LEN + 1;
const HISTORY_HEADER: usize = SIGNED_HEADER + 1;
const HISTORY_OP: usize = 8 + HASH_LEN; // in the authenticated body
const MIN_FRAME: usize = HISTORY_HEADER + HISTORY_OP + 1 + 2 * SIG;
const ENTRY: usize = 8 + HASH_LEN;
const RECEIPT_BASE: usize = SIGNED_HEADER + HASH_LEN + 2 + SIG;
const SLOT: usize = 1168;
const TRAILER: usize = 5 * HASH_LEN + 1 + PUBLIC_KEY + 1 + 8 + SIG;
const VERSION: u8 = 1;

fn fixtures() -> Value {
    serde_json::from_str(include_str!("vectors.json")).unwrap()
}
fn bytes(field: &Value) -> Vec<u8> {
    STANDARD.decode(field.as_str().unwrap()).unwrap()
}
fn hash(data: &[u8]) -> HashBytes {
    Sha384::digest(data).into()
}
fn input(role: &str, p: &[u8]) -> Vec<u8> {
    [b"keys.pub/", role.as_bytes(), &[0], p].concat()
}
fn signing(n: u8) -> Public {
    SigningKey::<MlDsa44>::from_seed(&[n; 32].into()).verifying_key()
}
fn roots(start: u8) -> Roots {
    let mut keys = [signing(start), signing(start + 1), signing(start + 2)];
    keys.sort_by_key(|k| k.encode());
    keys
}
fn descriptor(keys: &Roots) -> Vec<u8> {
    keys.iter().flat_map(|k| k.encode().to_vec()).collect()
}
fn identity(keys: &Roots) -> HashBytes {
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
    Signature::<MlDsa44>::try_from(raw).is_ok_and(|sig| key.verify(&input(role, p), &sig).is_ok())
}

// The callback must never see the body on a failed check.
fn receive<T>(
    frame: &[u8],
    id: &HashBytes,
    keys: &Roots,
    decode: impl FnOnce(&[u8]) -> T,
) -> Option<T> {
    if !(MIN_FRAME..=16384).contains(&frame.len())
        || frame[..HASH_LEN] != *id
        || frame[HASH_LEN] != VERSION
    {
        return None;
    }
    let (i, j) = match frame[SIGNED_HEADER] {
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
    Some(decode(&p[HISTORY_HEADER..]))
}

#[test]
fn verify_history_and_recovery() {
    let v = fixtures();
    let mut keys = roots(1);
    let id = identity(&keys);
    assert_eq!(bytes(&v["identity"]), id);
    assert_eq!(descriptor(&keys).len(), 3936);
    assert_eq!(working(4).len(), 2528);
    let display = bech32::encode::<Bech32m>(Hrp::parse("keys").unwrap(), &id).unwrap();
    assert_eq!(
        display,
        "keys1gwduqw29hkax29c5ngs9krtlstdmg99mxp5f6epmknvt88s37cfyqd3jjs0q8tzhd9g77h4966g5k4yh3xw"
    );
    assert_eq!(display.len(), 88);
    let (hrp, raw) = bech32::decode(&display).unwrap();
    assert_eq!(hrp, Hrp::parse("keys").unwrap());
    assert_eq!(raw, id);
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
    let sizes = [7475, 4958, 4955, 4968, 11411, 7475, 4947];
    let mut prev = [0; HASH_LEN];
    for (i, (op, arg)) in events.into_iter().enumerate() {
        let f = bytes(&v["history"][i]);
        assert_eq!(f.len(), sizes[i]);
        if i == 5 {
            assert!(receive(&f, &id, &roots(1), |_| ()).is_none());
        }
        receive(&f, &id, &keys, |b| {
            assert_eq!(b[..8], (i as u64 + 1).to_be_bytes());
            assert_eq!(b[8..HISTORY_OP], prev);
            assert_eq!(b[HISTORY_OP], op);
            assert_eq!(b[HISTORY_OP + 1..], arg);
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
fn identity_and_proof_use_the_entire_digest() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let v = fixtures();
    let keys = roots(1);
    let id = identity(&keys);
    let display = bech32::encode::<Bech32m>(Hrp::parse("keys").unwrap(), &id).unwrap();
    let head = bytes(&v["heads"][1]);
    let commitment = URL_SAFE_NO_PAD.encode(&head);
    assert_eq!(
        commitment,
        "5OexVrMKZtJyJO_S7q_NwkI54iBPzLBiducBI9o9eKuPdnZT2H6xY05AnDpEG1UE"
    );
    let proof = format!("keys.pub/1 {display} {commitment}");
    assert_eq!(proof.len(), 164);

    // A matching prefix is insufficient, even with an otherwise valid frame.
    let mut other = id;
    other[HASH_LEN - 1] ^= 1;
    assert!(receive(&bytes(&v["history"][0]), &other, &keys, |_| ()).is_none());
}

#[test]
fn any_two_current_admins_can_recover() {
    let mut admins = [1, 2, 3].map(|n| SigningKey::<MlDsa44>::from_seed(&[n; 32].into()));
    admins.sort_by_key(|k| k.verifying_key().encode());
    let keys = roots(1);
    let id = identity(&keys);
    let v = fixtures();
    let recovery = bytes(&v["history"][4]);
    let original_head = bytes(&v["heads"][4]);
    let end = recovery.len() - 2 * SIG;
    for (mask, lo, hi) in [(3, 0, 1), (5, 0, 2), (6, 1, 2)] {
        // Alternative proposals at the same checkpoint. Only one can be published.
        let mut f = recovery[..end].to_vec();
        f[SIGNED_HEADER] = mask;
        let msg = input("history", &f);
        for slot in [lo, hi] {
            // Deterministic signing for test data only.
            let sig: Signature<MlDsa44> = admins[slot].sign(&msg);
            f.extend_from_slice(&sig.encode());
        }
        assert_eq!(receive(&f, &id, &keys, |body| body[HISTORY_OP]), Some(7));
        // Re-signing the same prefix preserves its head. Changing the signer mask does not.
        let head = hash(&input("head", &f[..end]));
        assert_eq!(head.as_slice() == original_head, mask == 3);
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
    for size in [0, HASH_LEN, SIGNED_HEADER, MIN_FRAME - 1, frame.len() - 1] {
        reject(&frame[..size]);
    }
    reject(&[0; 16385]);
    for i in [
        0,
        HASH_LEN - 1,
        HASH_LEN,
        SIGNED_HEADER,
        HISTORY_HEADER,
        HISTORY_HEADER + 8,
        HISTORY_HEADER + HISTORY_OP,
        HISTORY_HEADER + HISTORY_OP + 1,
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
    if f.len() != size
        || f[HASH_LEN] != VERSION
        || f[..HASH_LEN] != hash(&input("signer", &key.encode()))
    {
        return None;
    }
    let (p, sig) = f.split_at(f.len() - SIG);
    verify(key, role, p, sig).then_some(&p[SIGNED_HEADER..])
}

// Compute the expected response length from the local request, never the receipt.
fn witness_entries<'a>(request: &[u8], receipt: &'a [u8], key: &Public) -> Option<&'a [u8]> {
    let count = u16::from_be_bytes(request.get(33..35)?.try_into().ok()?) as usize;
    if request[0] != VERSION
        || !(1..=256).contains(&count)
        || request.len() != 35 + count * HASH_LEN
        || !request[35..]
            .chunks_exact(HASH_LEN)
            .is_sorted_by(|a, b| a < b)
    {
        return None;
    }
    let body = authenticated(receipt, RECEIPT_BASE + ENTRY * count, "witness-batch", key)?;
    if body[..HASH_LEN] != hash(&input("batch-request", request))
        || body[HASH_LEN..HASH_LEN + 2] != request[33..35]
    {
        return None;
    }
    let entries = &body[HASH_LEN + 2..];
    entries
        .chunks_exact(ENTRY)
        .all(|e| e[..8] != [0; 8] || e[8..] == [0; HASH_LEN])
        .then_some(entries)
}

#[test]
fn witness_challenge_and_threshold() {
    let v = fixtures();
    let receipt = bytes(&v["witness"]);
    let key = signing(11);
    assert_eq!(receipt.len(), 2575);
    assert!(authenticated(&receipt, 2575, "content", &key).is_none());
    let votes_for = |challenge: [u8; 32], seq: u64, head: &[u8]| {
        let request = [
            &[VERSION][..],
            &challenge,
            &1u16.to_be_bytes(),
            &bytes(&v["identity"]),
        ]
        .concat();
        assert_eq!(request.len(), 83);
        let expected = [seq.to_be_bytes().as_slice(), head].concat();
        witness_entries(&request, &receipt, &key) == Some(expected.as_slice())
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

fn valid_signature(v: &Value, text: &[u8], signed: &[u8], mode: u8, binding: HashBytes) -> bool {
    let key = signing(4);
    let Some(body) = authenticated(signed, TRAILER, "content", &key) else {
        return false;
    };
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
    let message = v["message"].as_str().unwrap().as_bytes();
    let signature = bytes(&v["detached"]);
    assert_eq!(signature.len(), 3982);
    assert!(valid_signature(&v, message, &signature, 0, [0; HASH_LEN]));
    assert!(!valid_signature(&v, b"other", &signature, 0, [0; HASH_LEN]));
}

fn bob_at_creation(v: &Value) -> (HashBytes, HashBytes) {
    let keys = roots(14);
    let bob = identity(&keys);
    let create = bytes(&v["bobCreate"]);
    receive(&create, &bob, &keys, |b| {
        assert_eq!(b[..8], 1u64.to_be_bytes());
        assert_eq!(b[8..HISTORY_OP], [0; HASH_LEN]);
        assert_eq!(b[HISTORY_OP], 5);
        assert_eq!(b[HISTORY_OP + 1..], working(17));
    })
    .unwrap();
    (bob, hash(&input("head", &create[..create.len() - 2 * SIG])))
}

const CHUNK: usize = 1_048_576;
const CREATED: u64 = 1_800_000_000;
const DAY: u64 = 86_400;

fn chunk_context(binding: &HashBytes, i: usize, last: bool) -> ([u8; 12], Vec<u8>) {
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&(i as u64).to_be_bytes());
    let aad = input(
        "chunk",
        &[binding.as_slice(), &nonce[4..], &[u8::from(last)]].concat(),
    );
    (nonce, aad)
}

fn encrypted_length(n: usize) -> Option<usize> {
    n.checked_add(n.div_ceil(CHUNK).max(1).checked_mul(16)?)
}

// The same chunk decoder serves both objects. These examples fit in memory.
fn unseal(blob: &[u8], key: &[u8], binding: &HashBytes, n: usize) -> Option<Vec<u8>> {
    let count = n.div_ceil(CHUNK).max(1);
    if blob.len() != encrypted_length(n)? {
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

#[test]
fn hpke_matches_mls_suite_0020() {
    // draft-ietf-mls-pq-ciphersuites-09, Table 2. The MLS code is separate.
    assert_eq!(
        (Wing::KEM_ID, HkdfSha384::KDF_ID, HpkeAead::AEAD_ID),
        (0x647a, 0x0002, 0x0003)
    );
    assert_eq!(<Wing as Kem>::PublicKey::size(), 1216);
    assert_eq!(<Wing as Kem>::EncappedKey::size(), 1120);
    assert_eq!(SLOT, <Wing as Kem>::EncappedKey::size() + 32 + 16);
}

#[test]
fn hpke_hybrid_key_derivation() {
    // draft-ietf-hpke-pq-05 Appendix A.5.1, ikmR and skRm, encoded as Base64.
    // Only the KEM derivation is shared with that example. Its outer KDF differs.
    let ikm = STANDARD
        .decode("yFddE33quZrJj7CHMEjIPDofR+9bQJ9gnAymUvWMg+A=")
        .unwrap();
    let (sk, _) = Wing::derive_keypair(&ikm);
    assert_eq!(
        STANDARD.encode(sk.to_bytes()),
        "tr+gKZuVXoUiTfLkaPKe6rN3/zuW1EYrOUR6ItMrkb4="
    );
}

fn unwrap_slot(
    a: &[u8],
    slot: &[u8],
    index: u8,
    recipient: &<Wing as Kem>::PrivateKey,
) -> Option<Vec<u8>> {
    let (enc, ct) = slot.split_at_checked(1120)?;
    let enc = <Wing as Kem>::EncappedKey::from_bytes(enc).ok()?;
    hpke::single_shot_open::<HpkeAead, HkdfSha384, Wing>(
        &OpModeR::Base,
        recipient,
        &enc,
        &input("wrap", &[a, &[index]].concat()),
        ct,
        a,
    )
    .ok()
}

// Test-only reader for the Swift examples. Verify the embedded signature against
// Alice's pinned fixture identity. Reopening needs no chat state or saved slot index.
fn open_archive(
    v: &Value,
    object: &[u8],
    recipient: &<Wing as Kem>::PrivateKey,
) -> Option<Vec<u8>> {
    let a = object.get(..15)?;
    let (flags, count) = (a[5], usize::from(a[6]));
    let len = u64::from_be_bytes(a[7..].try_into().ok()?);
    if &a[..4] != b"KEYS"
        || a[4] != VERSION
        || flags > 1
        || !(1..=32).contains(&count)
        || len > 1 << 36
    {
        return None;
    }
    let len = usize::try_from(len).ok()?;
    let n = len.checked_add(usize::from(flags) * TRAILER)?;
    let (header, blob) = object.split_at_checked(15 + count * SLOT)?;
    if blob.len() != encrypted_length(n)? {
        return None;
    }
    let keys: Vec<_> = header[15..]
        .chunks_exact(SLOT)
        .enumerate()
        .filter_map(|(i, slot)| unwrap_slot(a, slot, i as u8, recipient))
        .collect();
    let [key] = keys.as_slice() else { return None };
    let binding = hash(header);
    let mut plain = unseal(blob, key, &binding, n)?;
    let (original, trailer) = plain.split_at(len);
    if flags == 1 && !valid_signature(v, original, trailer, 1, binding) {
        return None;
    }
    plain.truncate(len);
    Some(plain)
}

#[test]
fn archive_reopens_with_original_key_after_rotation() {
    let v = fixtures();
    let object = bytes(&v["archive"]);
    let text = v["message"].as_str().unwrap().as_bytes();
    let saved = wing(5).to_bytes();
    assert_eq!(open_archive(&v, &object, &wing(5)).as_deref(), Some(text));
    assert!(open_archive(&v, &object, &wing(10)).is_none());
    assert!(open_archive(&v, &object, &wing(20)).is_none());
    let restored = <Wing as Kem>::PrivateKey::from_bytes(&saved).unwrap();
    assert_eq!(open_archive(&v, &object, &restored).as_deref(), Some(text));
}

#[test]
fn archive_export() {
    let v = fixtures();
    let message = v["message"].as_str().unwrap().as_bytes();
    for (name, flags, seeds, text) in [
        ("archive", 1, &[18u8, 5][..], message),
        ("emptyArchive", 0, &[18u8][..], &[][..]),
    ] {
        let object = bytes(&v[name]);
        assert_eq!(object[5..7], [flags, seeds.len() as u8]);
        let (a, rest) = object.split_at(15);
        for (i, seed) in seeds.iter().enumerate() {
            let slot = &rest[i * SLOT..(i + 1) * SLOT];
            let recipient = wing(*seed);
            assert!(unwrap_slot(a, slot, i as u8, &recipient).is_some());
            assert!(unwrap_slot(a, slot, 1 - i as u8, &recipient).is_none());
            assert!(unwrap_slot(a, slot, i as u8, &wing(10)).is_none());
            assert_eq!(open_archive(&v, &object, &recipient).as_deref(), Some(text));
            assert!(open_archive(&v, &object[..object.len() - 1], &recipient).is_none());
        }
    }
}

#[test]
fn archive_authenticates_header_slots_and_payload() {
    let v = fixtures();
    let object = bytes(&v["archive"]);
    let recipients = [wing(18), wing(5)];
    let reject = |f: &[u8]| {
        for key in &recipients {
            assert!(open_archive(&v, f, key).is_none());
        }
    };
    for size in [0, 14, 15, 15 + SLOT, object.len() - 1] {
        reject(&object[..size]);
    }
    for (i, byte) in [(0, 0), (4, 2), (5, 2), (6, 0), (6, 33), (7, 255)] {
        let mut bad = object.clone();
        bad[i] = byte;
        reject(&bad);
    }
    // A change to either slot must also invalidate the other recipient's copy.
    for i in [
        15,
        15 + 1120,
        15 + SLOT,
        15 + 2 * SLOT - 1,
        15 + 2 * SLOT,
        object.len() - 1,
    ] {
        let mut bad = object.clone();
        bad[i] ^= 1;
        reject(&bad);
    }
    let mut swapped = object.clone();
    swapped[15..15 + 2 * SLOT].rotate_left(SLOT);
    reject(&swapped);
    let mut trailing = object;
    trailing.push(0);
    reject(&trailing);
}

// Only call after MLS authentication. The application gets the group, epoch and
// sender from the verified event, never from the storage service.
#[derive(Clone, Copy)]
struct Context {
    group: HashBytes,
    epoch: u64,
    sender: HashBytes,
}

fn context(v: &Value) -> Context {
    let alice: HashBytes = bytes(&v["identity"]).try_into().unwrap();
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
    fn binding(&self, prefix: &[u8]) -> HashBytes {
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
        if d.len() != 82 + HASH_LEN || d[..2] != [VERSION, 4] {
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
    assert_eq!(d.len(), 130);
    assert_eq!(d[2..34], [23; 32]);
    assert_eq!(ctx.open(&d, &blob, CREATED + 29 * DAY).unwrap(), text);
    for wrong in [
        Context {
            group: [0; HASH_LEN],
            ..ctx
        },
        Context { epoch: 8, ..ctx },
        Context {
            sender: [0; HASH_LEN],
            ..ctx
        },
    ] {
        assert!(wrong.open(&d, &blob, CREATED).is_none());
    }
    for i in [0, 1, 2, 41, 49, 50, 82, 113, 129] {
        let mut bad = d.clone();
        bad[i] ^= 1;
        assert!(ctx.open(&bad, &blob, CREATED).is_none());
    }
    for n in [82, 114, d.len() - 1] {
        assert!(ctx.open(&d[..n], &blob, CREATED).is_none());
    }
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
