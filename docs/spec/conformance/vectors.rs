//! Executable examples for the proposal. No product code or network access.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use bech32::{Bech32m, Hrp};
use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

const DOMAIN: &[u8] = b"keys.pub/history\0";
const VERSION: u8 = 1;

fn fixtures() -> Value {
    serde_json::from_str(include_str!("vectors.json")).unwrap()
}

fn bytes(field: &Value) -> Vec<u8> {
    hex::decode(field.as_str().unwrap()).unwrap()
}

fn message(prefix: &[u8]) -> Vec<u8> {
    [DOMAIN, prefix].concat()
}

fn valid_point(encoded: &[u8; 32]) -> bool {
    CompressedEdwardsY(*encoded).decompress().is_some_and(|p| {
        p.compress().as_bytes() == encoded && !p.is_small_order() && p.is_torsion_free()
    })
}

// The only route to the decoder is through successful authentication.
fn receive<T>(
    frame: &[u8],
    expected: Option<&[u8; 32]>,
    decode: impl FnOnce(&[u8]) -> T,
) -> Option<T> {
    if !(138..=512).contains(&frame.len()) || frame[32] != VERSION {
        return None;
    }
    let id: &[u8; 32] = frame[..32].try_into().ok()?;
    if expected.is_some_and(|key| key != id) || !valid_point(id) {
        return None;
    }
    let key = VerifyingKey::from_bytes(id).ok()?;
    let (prefix, trailer) = frame.split_at(frame.len() - 64);
    let sig = Signature::from_slice(trailer).ok()?;
    if !valid_point(sig.r_bytes()) {
        return None;
    }
    key.verify_strict(&message(prefix), &sig).ok()?;
    Some(decode(&prefix[33..]))
}

#[test]
fn reproduce_deterministic_chain() {
    let data = fixtures();
    let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
    let signer = SigningKey::from_bytes(&seed);
    let key = signer.verifying_key().to_bytes();
    let kid = bech32::encode::<Bech32m>(Hrp::parse("keys").unwrap(), &key).unwrap();
    assert_eq!(bytes(&data["seed"]), seed);
    assert_eq!(bytes(&data["domain"]), DOMAIN);
    assert_eq!(bytes(&data["publicKey"]), key);
    assert_eq!(data["kid"], kid);

    let pair = |offset: u8| {
        let seed = std::array::from_fn(|i| offset + i as u8);
        let signing = SigningKey::from_bytes(&seed);
        let private = std::array::from_fn(|i| offset + 32 + i as u8);
        let encryption = curve25519_dalek::montgomery::MontgomeryPoint::mul_base_clamped(private);
        [signing.verifying_key().to_bytes(), encryption.to_bytes()].concat()
    };
    let events = [
        ("create", 5, pair(32)),
        ("example.org@https", 2, b"example.org".to_vec()),
        ("revoke 2", 3, 2u64.to_be_bytes().to_vec()),
        ("alice@github", 1, (0..16).chain(*b"alice").collect()),
        ("rotate", 6, pair(96)),
        ("retire", 4, vec![]),
    ];
    let chain = data["chain"].as_array().unwrap();
    assert_eq!(chain.len(), events.len());
    let mut prev = [0u8; 32];
    for (i, (label, op, arg)) in events.into_iter().enumerate() {
        let item = &chain[i];
        let frame = bytes(&item["frame"]);
        assert_eq!(item["event"], label);
        let mut body = (i as u64 + 1).to_be_bytes().to_vec();
        body.extend(prev);
        body.push(op);
        body.extend(arg);
        let mut prefix = key.to_vec();
        prefix.push(VERSION);
        prefix.extend(&body);
        let sig = signer.sign(&message(&prefix));
        prefix.extend(sig.to_bytes());
        assert_eq!(prefix, frame);
        assert_eq!(receive(&frame, Some(&key), |b| b.to_vec()), Some(body));
        prev = Sha256::digest(&frame).into();
        assert_eq!(bytes(&item["sha256"]), prev);
        if matches!(op, 1 | 2) {
            assert_eq!(
                item["proof"],
                format!("keys.pub/1 {}", URL_SAFE_NO_PAD.encode(frame))
            );
        } else {
            assert!(item.get("proof").is_none());
        }
    }
}

#[test]
fn rejected_frames_never_reach_decoder() {
    let data = fixtures();
    let frame = bytes(&data["chain"][0]["frame"]);
    let reject = |f: &[u8], expected| {
        assert_eq!(
            receive(f, expected, |_| panic!("decoded unauthenticated body")),
            None::<()>
        );
    };
    assert_eq!(receive(&frame, None, |body| body.len()), Some(105));
    reject(&frame, Some(&[0; 32]));
    for n in [0, 32, 33, 137, 138, frame.len() - 1] {
        reject(&frame[..n], None);
    }
    for index in [0, 32, 33, 41, 73, 74, 138, frame.len() - 1] {
        let mut changed = frame.clone();
        changed[index] ^= 1;
        reject(&changed, None);
    }
    let signer = SigningKey::from_bytes(&bytes(&data["seed"]).try_into().unwrap());
    let mut prefix = frame[..frame.len() - 64].to_vec();
    // Valid Ed25519 signature, but missing the domain.
    let wrong = signer.sign(&prefix);
    reject(&[prefix.as_slice(), &wrong.to_bytes()].concat(), None);
    // Sign deliberately invalid envelopes to isolate the version and size checks.
    for (version, size) in [(2, 202), (1, 137), (1, 513)] {
        prefix[32] = version;
        prefix.resize(size - 64, 0);
        let sig = signer.sign(&message(&prefix));
        reject(&[prefix.as_slice(), &sig.to_bytes()].concat(), None);
    }
}

#[test]
fn different_valid_signatures_do_not_make_identical_retries() {
    let data = fixtures();
    let root = bytes(&data["chain"][0]["frame"]);
    let mut other = root.clone();
    let end = root.len() - 64;
    other[end..].copy_from_slice(&bytes(&data["alternateRootSignature"]));
    let body = receive(&root, None, |b| b.to_vec()).unwrap();
    assert_eq!(receive(&other, None, |b| b.to_vec()), Some(body));
    assert_ne!(Sha256::digest(&root), Sha256::digest(&other));
}

#[test]
fn content_and_witness_signatures_bind_their_contexts() {
    let data = fixtures();
    let root = bytes(&data["publicKey"]);
    let head = bytes(&data["chain"][0]["sha256"]);
    let text = data["message"]["text"].as_str().unwrap().as_bytes();
    let content = [
        root.as_slice(),
        &head,
        &[0; 33], // Standalone mode, zero envelope binding.
        &(text.len() as u64).to_be_bytes(),
        &Sha256::digest(text),
    ]
    .concat();
    let challenge = bytes(&data["witness"]["challenge"]);
    let observation = [root.as_slice(), &challenge, &1u64.to_be_bytes(), &head].concat();
    for (offset, domain, body, frame) in [
        (
            32u8,
            b"keys.pub/content\0".as_slice(),
            content,
            bytes(&data["message"]["signature"]),
        ),
        (
            160,
            b"keys.pub/witness\0".as_slice(),
            observation,
            bytes(&data["witness"]["receipt"]),
        ),
    ] {
        let signer = SigningKey::from_bytes(&std::array::from_fn(|i| offset + i as u8));
        let key = signer.verifying_key();
        let prefix = [key.as_bytes().as_slice(), &[VERSION], &body].concat();
        let input = [domain, &prefix].concat();
        let signature = signer.sign(&input);
        assert_eq!([prefix.as_slice(), &signature.to_bytes()].concat(), frame);
        key.verify_strict(&input, &signature).unwrap();
        assert!(key.verify_strict(&message(&prefix), &signature).is_err());
    }
}

// Fixed, single-chunk example from CryptoKit. Check both slots independently.
#[test]
fn open_signed_envelope() {
    use chacha20poly1305::{
        aead::{Aead, Payload},
        ChaCha20Poly1305, KeyInit,
    };
    use hpke::{
        aead::ChaCha20Poly1305 as Wrap, kdf::HkdfSha256, kem::X25519HkdfSha256 as Kem,
        Deserializable, Kem as KemTrait, OpModeR,
    };
    let data = fixtures();
    let message = &data["message"];
    let object = bytes(&message["encrypted"]);
    let text = message["text"].as_str().unwrap().as_bytes();
    let (header, ciphertext) = object.split_at(175);
    let (a, slots) = header.split_at(15);
    assert_eq!(
        a,
        [
            b"KEYS\x01\x01\x02".as_slice(),
            &(text.len() as u64).to_be_bytes()
        ]
        .concat()
    );
    let binding = Sha256::digest(header);
    let aad = [
        b"keys.pub/chunk\0".as_slice(),
        &binding,
        &0u64.to_be_bytes(),
        &[1],
    ]
    .concat();
    let root = bytes(&data["publicKey"]);
    let epoch = bytes(&data["chain"][0]["sha256"]);
    let create = bytes(&data["chain"][0]["frame"]);
    let signing_key = VerifyingKey::from_bytes(create[74..106].try_into().unwrap()).unwrap();

    for (i, start) in [64, 224].into_iter().enumerate() {
        let secret =
            <Kem as KemTrait>::PrivateKey::from_bytes(&(start..=start + 31).collect::<Vec<u8>>())
                .unwrap();
        let slot = &slots[i * 80..(i + 1) * 80];
        let enc = <Kem as KemTrait>::EncappedKey::from_bytes(&slot[..32]).unwrap();
        let unwrap = |index| {
            let info = [b"keys.pub/wrap\0".as_slice(), a, &[index]].concat();
            hpke::single_shot_open::<Wrap, HkdfSha256, Kem>(
                &OpModeR::Base,
                &secret,
                &enc,
                &info,
                &slot[32..],
                a,
            )
        };
        assert!(unwrap(1 - i as u8).is_err());
        let key = unwrap(i as u8).unwrap();
        let cipher = ChaCha20Poly1305::new_from_slice(&key).unwrap();
        let open = |msg: &[u8]| cipher.decrypt(&[0; 12].into(), Payload { msg, aad: &aad });
        assert!(open(&ciphertext[..ciphertext.len() - 1]).is_err());
        let plain = open(ciphertext).unwrap();
        let (m, signed) = plain.split_at(plain.len() - 234);
        let (prefix, trailer) = signed.split_at(170);
        let input = [b"keys.pub/content\0".as_slice(), prefix].concat();
        signing_key
            .verify_strict(&input, &Signature::from_slice(trailer).unwrap())
            .unwrap();
        assert_eq!(m, text);
        assert_eq!(
            prefix,
            [
                signing_key.as_bytes().as_slice(),
                &[1],
                &root,
                &epoch,
                &[1],
                &binding,
                &(m.len() as u64).to_be_bytes(),
                &Sha256::digest(m)
            ]
            .concat()
        );
    }
}
