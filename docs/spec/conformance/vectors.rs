//! Executable examples for the proposal. No product code or network access.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use bech32::{Bech32, Hrp};
use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

const DOMAIN: &[u8] = b"keys.pub/sigchain\0";
const VERSION: u8 = 2;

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
    let kid = bech32::encode::<Bech32>(Hrp::parse("kex").unwrap(), &key).unwrap();
    assert_eq!(bytes(&data["seed"]), seed);
    assert_eq!(bytes(&data["domain"]), DOMAIN);
    assert_eq!(bytes(&data["publicKey"]), key);
    assert_eq!(data["kid"], kid);

    let events = [
        ("example.org@https", 2, b"example.org".to_vec()),
        ("revoke 1", 3, 1u64.to_be_bytes().to_vec()),
        ("alice@github", 1, (0..16).chain(*b"alice").collect()),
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
                format!("keys.pub/v2 {}", URL_SAFE_NO_PAD.encode(frame))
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
    assert_eq!(receive(&frame, None, |body| body.len()), Some(52));
    reject(&frame, Some(&[0; 32]));
    for n in [0, 32, 33, 137, 138, frame.len() - 1] {
        reject(&frame[..n], None);
    }
    for index in [0, 32, 33, 41, 73, 74, 85, frame.len() - 1] {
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
    for (version, size) in [(3, 149), (2, 137), (2, 513)] {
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
