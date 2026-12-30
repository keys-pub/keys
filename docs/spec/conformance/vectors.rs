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
use ml_dsa::{Keypair, MlDsa65, Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha384};
use std::io::Read;

mod chat;
mod claims;
mod delivery;
mod devices;
mod history;
mod introductions;
mod ordering;
mod permissions;
mod registry;
mod transition;
mod writer;

type Public = VerifyingKey<MlDsa65>;
const HASH_LEN: usize = 48;
type HashBytes = [u8; HASH_LEN];
const ID_LEN: usize = HASH_LEN;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IdentityId(HashBytes);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SignerId(HashBytes);
const SIG: usize = 3309;
const PUBLIC_KEY: usize = 1952;
const SIGNED_HEADER: usize = ID_LEN + 1;
const SLOT: usize = 1168;
const TYPED_HEADER: usize = SIGNED_HEADER + 1;
const DOCUMENT_HEADER: usize = TYPED_HEADER + PUBLIC_KEY + ID_LEN + 3 * HASH_LEN + 1 + 8 + SIG;
const CREDENTIAL: usize = TYPED_HEADER + ID_LEN + 2 * HASH_LEN + SIG;
// Independent registries. Do not treat equal codes as interchangeable.
const I3: u8 = 3;
const S3: u8 = 3;
const D2: u8 = 2;
const A2: u8 = 2;
const C2: u8 = 2;
const MAX_FILE: u64 = 1 << 36;

fn fixtures() -> Value {
    serde_json::from_str(include_str!("vectors.json")).unwrap()
}
fn bytes(field: &Value) -> Vec<u8> {
    STANDARD.decode(field.as_str().unwrap()).unwrap()
}
// The emergency rehearsal disables the application hash on its test thread.
thread_local! {
    static HASH_UNAVAILABLE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
fn hash(data: &[u8]) -> HashBytes {
    assert!(!HASH_UNAVAILABLE.get(), "application hash unavailable");
    Sha384::digest(data).into()
}
fn input(role: &str, p: &[u8]) -> Vec<u8> {
    [b"keys.pub/2/", role.as_bytes(), &[0], p].concat()
}
fn signing(n: u8) -> Public {
    SigningKey::<MlDsa65>::from_seed(&[n; 32].into()).verifying_key()
}
fn identity_id(owner: &Public) -> IdentityId {
    IdentityId(hash(&input(
        "identity",
        &[&[I3][..], owner.encode().as_slice()].concat(),
    )))
}
fn signer_id(key: &Public) -> SignerId {
    SignerId(hash(&input(
        "signer",
        &[&[I3][..], key.encode().as_slice()].concat(),
    )))
}
fn display_id(hrp: &str, id: &HashBytes) -> String {
    bech32::encode::<Bech32m>(Hrp::parse(hrp).unwrap(), id).unwrap()
}
fn parse_id(expected_hrp: &str, text: &str) -> Option<HashBytes> {
    if text.len() != 88 {
        return None;
    }
    let (_, raw) = bech32::decode(text).ok()?;
    let id: HashBytes = raw.try_into().ok()?;
    // Exact re-encoding checks the role, case, checksum variant and padding.
    (display_id(expected_hrp, &id) == text).then_some(id)
}
fn parse_identity(text: &str) -> Option<IdentityId> {
    parse_id("keys", text).map(IdentityId)
}
fn parse_signer(text: &str) -> Option<SignerId> {
    parse_id("ksig", text).map(SignerId)
}
fn wing(n: u8) -> <Wing as Kem>::PrivateKey {
    <Wing as Kem>::PrivateKey::from_bytes(&[n; 32]).unwrap()
}
fn verify(key: &Public, role: &str, p: &[u8], raw: &[u8]) -> bool {
    Signature::<MlDsa65>::try_from(raw).is_ok_and(|sig| key.verify(&input(role, p), &sig).is_ok())
}

#[test]
fn full_ids_are_typed_and_canonical() {
    let v = fixtures();
    let id = identity_id(&signing(1));
    let signer = signer_id(&signing(4));
    assert_eq!(bytes(&v["signerID"]), signer.0);
    let identity_text =
        "keys1e23c6zv6vpme3gmrk67j9rmqel66vgtrck5cxphdv09nuf00l5hkaa7jyr2xqsdrxla5hz7rz5l0jknp3nn";
    let signer_text =
        "ksig1vrpwcj2sxql53n788zlv2aqrm9x2fr8pur0lcet40m93gjy7fev0skd04d5gsup2pfq8300phxwzkf7hjce";
    assert_eq!(parse_identity(identity_text), Some(id));
    assert_eq!(parse_signer(signer_text), Some(signer));
    assert_eq!(parse_signer(identity_text), None);
    assert_eq!(parse_identity(signer_text), None);
    let hrp = Hrp::parse("keys").unwrap();
    let legacy_checksum = bech32::encode::<bech32::Bech32>(hrp, &id.0).unwrap();
    let shortened = bech32::encode::<Bech32m>(hrp, &id.0[..32]).unwrap();
    for invalid in [
        &identity_text[..87],
        &identity_text.to_uppercase(),
        &legacy_checksum,
        &shortened,
        // Valid Bech32m checksum over nonzero padding.
        "keys1e23c6zv6vpme3gmrk67j9rmqel66vgtrck5cxphdv09nuf00l5hkaa7jyr2xqsdrxla5hz7rz5l0nt94ywp",
    ] {
        assert_eq!(parse_identity(invalid), None);
    }
}

// Deterministic signing here uses published test seeds only.
fn sign_test(seed: u8, role: &str, prefix: &[u8]) -> Vec<u8> {
    let key = SigningKey::<MlDsa65>::from_seed(&[seed; 32].into());
    let sig: Signature<MlDsa65> = key.sign(&input(role, prefix));
    [prefix, sig.encode().as_slice()].concat()
}

fn authenticated<'a>(
    f: &'a [u8],
    size: usize,
    format: u8,
    role: &str,
    key: &Public,
) -> Option<&'a [u8]> {
    if f.len() != size || f[ID_LEN..TYPED_HEADER] != [format, I3] || f[..ID_LEN] != signer_id(key).0
    {
        return None;
    }
    let (p, sig) = f.split_at(f.len() - SIG);
    verify(key, role, p, sig).then_some(&p[TYPED_HEADER..])
}

// An Archive can still be read with an old key. Check historical authority at the
// fixture's selected checkpoint, without claiming a signing time or live approval.
fn valid_signature(v: &Value, text: &[u8], signed: &[u8], mode: u8, binding: HashBytes) -> bool {
    let bundle = bytes(&v["contact"]);
    let state = permissions::sample(v, &bundle, 2, &["mac"]);
    authorized_signature(&state, text, signed, mode, binding)
}

fn authorized_signature(
    state: &permissions::Authority,
    text: &[u8],
    signed: &[u8],
    mode: u8,
    binding: HashBytes,
) -> bool {
    permitted_header(state, signed, mode, binding).is_some_and(|manifest| manifest.matches(text))
}

// A successful header authorizes a bounded read. It says nothing yet about
// the bytes provided as the original. No parser for the content runs here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Manifest {
    len: u64,
    digest: HashBytes,
}

impl Manifest {
    // One object per bounded stream. A real reader also stages under a
    // separate quota and imposes the transport deadline on every read.
    fn matches(self, mut reader: impl Read) -> bool {
        self.matches_after(&[], &mut reader)
    }

    fn matches_after(self, prefix: &[u8], mut reader: impl Read) -> bool {
        let mut hash = Sha384::new();
        hash.update(prefix);
        let mut buf = [0; 8192];
        let Some(mut left) = self.len.checked_sub(prefix.len() as u64) else {
            return false;
        };
        while left > 0 {
            let n = left.min(buf.len() as u64) as usize;
            if reader.read_exact(&mut buf[..n]).is_err() {
                return false;
            }
            hash.update(&buf[..n]);
            left -= n as u64;
        }
        matches!(reader.read(&mut buf[..1]), Ok(0))
            && HashBytes::from(hash.finalize()) == self.digest
    }
}

fn permitted_header(
    state: &permissions::Authority,
    signed: &[u8],
    mode: u8,
    binding: HashBytes,
) -> Option<Manifest> {
    if signed.len() != DOCUMENT_HEADER || mode > 1 || (mode == 0 && binding != [0; HASH_LEN]) {
        return None;
    }
    let raw = &signed[TYPED_HEADER..TYPED_HEADER + PUBLIC_KEY];
    let key = Public::decode(&raw.try_into().ok()?);
    let body = authenticated(signed, DOCUMENT_HEADER, S3, "content", &key)?;
    let (context, commitment) = body.split_at(body.len() - 8 - HASH_LEN);
    let grant: HashBytes = context[PUBLIC_KEY + ID_LEN..PUBLIC_KEY + ID_LEN + HASH_LEN]
        .try_into()
        .ok()?;
    if state.signer(&grant, permissions::DOCUMENT) != Some(raw)
        || context != [raw, &state.contact.pin.id, &grant, &[mode], &binding].concat()
    {
        return None;
    }
    let len = u64::from_be_bytes(commitment[..8].try_into().ok()?);
    (len <= MAX_FILE).then_some(Manifest {
        len,
        digest: commitment[8..].try_into().ok()?,
    })
}

fn attached(
    state: &permissions::Authority,
    mut stream: impl Read,
    allowance: u64,
    still_allowed: impl FnOnce() -> bool,
) -> bool {
    let mut header = [0; DOCUMENT_HEADER];
    if stream.read_exact(&mut header).is_err() {
        return false;
    }
    permitted_header(state, &header, 0, [0; HASH_LEN]).is_some_and(|approved| {
        approved.len <= allowance && approved.matches(stream) && still_allowed()
    })
}

#[test]
fn direct_and_delegated_documents_use_distinct_grants() {
    let v = fixtures();
    let bundle = bytes(&v["contact"]);
    let msg = v["message"].as_str().unwrap().as_bytes();
    let direct = bytes(&v["firstSignature"]);
    let mac = bytes(&v["detached"]);
    assert_eq!(DOCUMENT_HEADER, 5512);
    for (n, names, owner_ok, mac_ok) in [
        (1, &[][..], true, false),
        (1, &["mac"], true, false),
        (2, &["mac"], true, true),
        (2, &["mac", "phone"], true, true),
        (2, &["mac", "withdrawMac"], true, false),
        (3, &["withdrawMac", "mac", "replacement"], true, false),
        (4, &["mac"], true, false),
        (5, &["mac"], false, false),
    ] {
        let state = permissions::sample(&v, &bundle, n, names);
        assert_eq!(
            authorized_signature(&state, msg, &direct, 0, [0; 48]),
            owner_ok
        );
        assert_eq!(authorized_signature(&state, msg, &mac, 0, [0; 48]), mac_ok);
    }
    assert!(!valid_signature(&v, b"other", &mac, 0, [0; 48]));
    assert!(!valid_signature(&v, msg, &mac, 1, [0; 48]));
}

#[test]
fn document_routing_context_and_original_bytes_are_covered() {
    let v = fixtures();
    let msg = v["message"].as_str().unwrap().as_bytes();
    let original = bytes(&v["detached"]);
    let check = |s: &[u8]| valid_signature(&v, msg, s, 0, [0; 48]);
    for i in [0, 48, 49, 50, 2002, 2050, 2098, 2099, 2154, 2202, 5511] {
        let mut damaged = original.clone();
        damaged[i] ^= 1;
        assert!(!check(&damaged));
    }
    assert!(!check(&original[..5511]));
    // A correctly signed record from the retired suffix format is still wrong.
    let mut legacy = original[..DOCUMENT_HEADER - SIG].to_vec();
    legacy[ID_LEN] = 2;
    assert!(!check(&sign_test(4, "content", &legacy)));
    // Even with a good signature the signer cannot borrow another device's grant.
    let mut prefix = original[..DOCUMENT_HEADER - SIG].to_vec();
    prefix[2050..2098].copy_from_slice(&permissions::reference(&v, "phone"));
    assert!(!check(&sign_test(4, "content", &prefix)));
    assert!(!check(&sign_test(
        4,
        "mls-leaf",
        &original[..DOCUMENT_HEADER - SIG]
    )));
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
    if blob.len() != encrypted_length(n)? {
        return None;
    }
    read_chunks(blob, key, binding, n, None)
}

fn read_chunks(
    mut reader: impl Read,
    key: &[u8],
    binding: &HashBytes,
    n: usize,
    signed: Option<&permissions::Authority>,
) -> Option<Vec<u8>> {
    let count = n.div_ceil(CHUNK).max(1);
    let cipher = ChaCha20Poly1305::new_from_slice(key).ok()?;
    let mut read_part = |index, last, len: usize| {
        let mut part = vec![0; len + 16];
        reader.read_exact(&mut part).ok()?;
        let (nonce, aad) = chunk_context(binding, index, last);
        cipher
            .decrypt(
                &nonce.into(),
                Payload {
                    msg: &part,
                    aad: &aad,
                },
            )
            .ok()
    };
    let approved = if let Some(state) = signed {
        let header = read_part(0, false, DOCUMENT_HEADER)?;
        let manifest = permitted_header(state, &header, 1, *binding)?;
        if manifest.len != n as u64 {
            return None;
        }
        Some(manifest)
    } else {
        None
    };
    let start = usize::from(approved.is_some());
    let mut plain = Vec::new();
    for i in 0..count {
        plain.extend(read_part(
            start + i,
            i + 1 == count,
            (n - plain.len()).min(CHUNK),
        )?);
    }
    (reader.read(&mut [0]).ok()? == 0
        && approved.is_none_or(|manifest| manifest.matches(plain.as_slice())))
    .then_some(plain)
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
        || a[4] != A2
        || !matches!(flags, 0 | S3)
        || !(1..=32).contains(&count)
        || len > 1 << 36
    {
        return None;
    }
    let len = usize::try_from(len).ok()?;
    let overhead = usize::from(flags == S3) * (DOCUMENT_HEADER + 16);
    let (header, blob) = object.split_at_checked(15 + count * SLOT)?;
    if blob.len() != encrypted_length(len)?.checked_add(overhead)? {
        return None;
    }
    let keys: Vec<_> = header[15..]
        .chunks_exact(SLOT)
        .enumerate()
        .filter_map(|(i, slot)| unwrap_slot(a, slot, i as u8, recipient))
        .collect();
    let [key] = keys.as_slice() else { return None };
    let binding = hash(&input("archive", header));
    if flags == 0 {
        return unseal(blob, key, &binding, len);
    }
    let contact = bytes(&v["contact"]);
    let state = permissions::sample(v, &contact, 2, &["mac"]);
    read_chunks(blob, key, &binding, len, Some(&state))
}

#[test]
fn archive_reopens_with_original_key_after_rotation() {
    let v = fixtures();
    let object = bytes(&v["archive"]);
    let text = v["message"].as_str().unwrap().as_bytes();
    let saved = wing(5).to_bytes();
    assert_eq!(open_archive(&v, &object, &wing(5)).as_deref(), Some(text));
    assert!(open_archive(&v, &object, &wing(27)).is_none());
    let restored = <Wing as Kem>::PrivateKey::from_bytes(&saved).unwrap();
    assert_eq!(open_archive(&v, &object, &restored).as_deref(), Some(text));
}

#[test]
fn archive_export() {
    let v = fixtures();
    let message = v["message"].as_str().unwrap().as_bytes();
    for (name, flags, seeds, text) in [
        ("archive", S3, &[18u8, 5, 20][..], message),
        ("emptyArchive", 0, &[18u8][..], &[][..]),
        ("signedEmpty", S3, &[18u8][..], &[][..]),
    ] {
        let object = bytes(&v[name]);
        assert_eq!(
            object.len(),
            match name {
                "archive" => 9076,
                "signedEmpty" => 6727,
                _ => 1199,
            }
        );
        assert_eq!(object[5..7], [flags, seeds.len() as u8]);
        let (a, rest) = object.split_at(15);
        for (i, seed) in seeds.iter().enumerate() {
            let slot = &rest[i * SLOT..(i + 1) * SLOT];
            let recipient = wing(*seed);
            assert!(unwrap_slot(a, slot, i as u8, &recipient).is_some());
            assert!(unwrap_slot(a, slot, (i + 1) as u8, &recipient).is_none());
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
    let recipients = [wing(18), wing(5), wing(20)];
    let reject = |f: &[u8]| {
        for key in &recipients {
            assert!(open_archive(&v, f, key).is_none());
        }
    };
    for size in [0, 14, 15, 15 + SLOT, object.len() - 1] {
        reject(&object[..size]);
    }
    for (i, byte) in [
        (0, 0),
        (4, 1),
        (5, 1),
        (5, 2),
        (5, 0),
        (6, 0),
        (6, 33),
        (7, 255),
    ] {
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
        15 + 3 * SLOT,
        15 + 3 * SLOT + DOCUMENT_HEADER + 15,
        15 + 3 * SLOT + DOCUMENT_HEADER + 16,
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
// sender from the verified event, never from the transport.
#[derive(Clone, Copy)]
struct Context {
    group: HashBytes,
    epoch: u64,
    sender: HashBytes,
    grant: HashBytes,
    transcript: HashBytes,
}

fn context(v: &Value) -> Context {
    let alice: HashBytes = bytes(&v["identity"]).try_into().unwrap();
    let mut admins = [alice, identity_id(&signing(14)).0];
    admins.sort();
    let policy = [&[C2, I3, 0][..], &[22; 32], &[2], &admins[0], &admins[1]].concat();
    Context {
        group: hash(&input("mls-group", &policy)),
        epoch: 7,
        sender: alice,
        grant: permissions::reference(v, "phone"),
        transcript: [87; 48],
    }
}

impl Context {
    fn binding(&self, prefix: &[u8]) -> HashBytes {
        hash(&input(
            "attachment",
            &[
                self.group.as_slice(),
                &self.epoch.to_be_bytes(),
                &self.transcript,
                &self.sender,
                &self.grant,
                prefix,
            ]
            .concat(),
        ))
    }

    // Only after C2 authenticates the descriptor and the sending leaf.
    fn plan(&self, d: &[u8], now: u64) -> Option<Manifest> {
        if d.len() != 82 + HASH_LEN || d[..2] != [C2, 4] {
            return None;
        }
        let len = u64::from_be_bytes(d[34..42].try_into().ok()?);
        let created = u64::from_be_bytes(d[42..50].try_into().ok()?);
        if len > MAX_FILE
            || created > now.checked_add(300)?
            || now >= created.checked_add(30 * DAY)?
        {
            return None;
        }
        Some(Manifest {
            len: len.checked_add(16 * len.div_ceil(CHUNK as u64).max(1))?,
            digest: d[82..].try_into().ok()?,
        })
    }

    fn open(&self, d: &[u8], blob: &[u8], now: u64) -> Option<Vec<u8>> {
        if !self.plan(d, now)?.matches(blob) {
            return None;
        }
        let binding = self.binding(&d[..50]);
        let len = u64::from_be_bytes(d[34..42].try_into().ok()?);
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
    let mut wrong_sender = ctx.sender;
    wrong_sender[HASH_LEN - 1] ^= 1;
    for wrong in [
        Context {
            group: [0; HASH_LEN],
            ..ctx
        },
        Context { epoch: 8, ..ctx },
        Context {
            grant: [12; 48],
            ..ctx
        },
        Context {
            transcript: [12; 48],
            ..ctx
        },
        Context {
            sender: wrong_sender,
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

// Build variant headers with published fixture keys so that a policy rejection
// cannot be mistaken for detecting an invalid signature.
fn header_for(v: &Value, mode: u8, binding: HashBytes, len: u64, digest: HashBytes) -> Vec<u8> {
    let original = bytes(&v["detached"]);
    let prefix = [
        &original[..2098],
        &[mode],
        &binding,
        &len.to_be_bytes(),
        &digest,
    ]
    .concat();
    sign_test(4, "content", &prefix)
}

#[test]
fn attached_refusal_never_reads_the_document_or_trusts_an_old_trailer() {
    let v = fixtures();
    let contact = bytes(&v["contact"]);
    let live = permissions::sample(&v, &contact, 2, &["mac"]);
    let closed = permissions::sample(&v, &contact, 2, &["mac", "withdrawMac"]);
    let msg = v["message"].as_str().unwrap().as_bytes();
    let header = bytes(&v["detached"]);
    let mut damaged = header.clone();
    damaged[DOCUMENT_HEADER - 1] ^= 1;
    let oversized = header_for(&v, 0, [0; 48], MAX_FILE + 1, hash(msg));
    let wrong_context = header_for(&v, 1, [1; 48], msg.len() as u64, hash(msg));
    for (state, signed, cap) in [
        (&closed, &header, MAX_FILE),
        (&live, &header, 12),
        (&live, &oversized, u64::MAX),
        (&live, &wrong_context, MAX_FILE),
        (&live, &damaged, MAX_FILE),
    ] {
        let file = [signed.as_slice(), msg].concat();
        let mut stream = file.as_slice();
        assert!(!attached(state, &mut stream, cap, || panic!(
            "unauthorized release"
        )));
        assert_eq!(stream, msg);
    }
    let old = [msg, &header].concat();
    assert!(!attached(&live, old.as_slice(), MAX_FILE, || true));
    assert!(!attached(&live, &header[..5511], MAX_FILE, || true));
}

#[test]
fn signed_length_digest_eof_and_final_authority_all_gate_release() {
    let v = fixtures();
    let contact = bytes(&v["contact"]);
    let state = permissions::sample(&v, &contact, 2, &["mac"]);
    let msg = v["message"].as_str().unwrap().as_bytes();
    let header = bytes(&v["detached"]);
    let check = |body: &[u8], permitted| {
        let file = [header.as_slice(), body].concat();
        attached(&state, file.as_slice(), msg.len() as u64, || permitted)
    };
    assert!(check(msg, true));
    assert!(!check(msg, false));
    assert!(!check(&msg[..12], true));
    assert!(!check(&[0; 13], true));
    assert!(!check(&[msg, b"x"].concat(), true));
    let empty = header_for(&v, 0, [0; 48], 0, hash(&[]));
    assert!(attached(&state, empty.as_slice(), 0, || true));
    let max = header_for(&v, 0, [0; 48], MAX_FILE, hash(msg));
    assert_eq!(
        permitted_header(&state, &max, 0, [0; 48]).unwrap().len,
        MAX_FILE
    );
    assert!(!attached(&state, max.as_slice(), MAX_FILE, || true)); // No 64 GiB allocation.
}

#[test]
fn signed_archive_checks_the_private_header_in_the_first_authenticated_chunk() {
    let v = fixtures();
    let contact = bytes(&v["contact"]);
    let live = permissions::sample(&v, &contact, 2, &["mac"]);
    let withdrawn = permissions::sample(&v, &contact, 1, &["withdrawMac", "mac"]);
    let binding = [77; 48];
    let msg = vec![7; CHUNK + 1];
    let seal = |key: &[u8], len, digest| {
        let cipher = ChaCha20Poly1305::new_from_slice(key).unwrap();
        let header = header_for(&v, 1, binding, len, digest);
        let mut blob = Vec::new();
        for (i, part) in std::iter::once(header.as_slice())
            .chain(msg.chunks(CHUNK))
            .enumerate()
        {
            let (nonce, aad) = chunk_context(&binding, i, i == 2);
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
        blob
    };
    let len = msg.len() as u64;
    let blob = seal(&[88; 32], len, hash(&msg));
    let wrong_len = seal(&[89; 32], len + 1, hash(&msg));
    for (state, body, key) in [(&withdrawn, &blob, [88; 32]), (&live, &wrong_len, [89; 32])] {
        let mut reader = body.as_slice();
        assert!(read_chunks(&mut reader, &key, &binding, msg.len(), Some(state)).is_none());
        assert_eq!(reader, &body[DOCUMENT_HEADER + 16..]);
    }
    let wrong_digest = seal(&[90; 32], len, hash(b"not the original"));
    assert!(read_chunks(
        wrong_digest.as_slice(),
        &[90; 32],
        &binding,
        msg.len(),
        Some(&live)
    )
    .is_none());
    assert_eq!(
        read_chunks(blob.as_slice(), &[88; 32], &binding, msg.len(), Some(&live)),
        Some(msg)
    );
}

#[test]
fn short_signed_archive_can_be_declined_before_even_one_original_byte() {
    let v = fixtures();
    let contact = bytes(&v["contact"]);
    let state = permissions::sample(&v, &contact, 1, &["withdrawMac"]);
    let object = bytes(&v["archive"]);
    let (header, mut unread) = object.split_at(15 + 3 * SLOT);
    let key = unwrap_slot(&header[..15], &header[15..15 + SLOT], 0, &wing(18)).unwrap();
    let binding = hash(&input("archive", header));
    assert!(read_chunks(&mut unread, &key, &binding, 13, Some(&state)).is_none());
    assert_eq!(unread.len(), 13 + 16);
}
