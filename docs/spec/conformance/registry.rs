//! I3 device snapshot shared by the test writer and OpenMLS trials.
//! All inputs are synthetic. Swift generates the saved vectors independently.
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha384;
use std::collections::BTreeSet;
use subtle::ConstantTimeEq;

pub(super) type Value = [u8; 48];
pub(super) const CAPACITY: usize = 8;
pub(super) const NONCE: usize = 32;
pub(super) const BYTES: usize = NONCE + CAPACITY * 48;
pub(super) const CONTEXT: usize = 48 + 1 + 8 + 48;

fn tag(context: &[u8], nonce: &[u8], grant: &Value, secret: &Value) -> Value {
    let mut mac = Hmac::<Sha384>::new_from_slice(secret).unwrap();
    mac.update(b"keys.pub/2/device-slot\0");
    mac.update(context);
    mac.update(nonce);
    mac.update(grant);
    mac.finalize().into_bytes().into()
}

// Entropy injection is for tests only. In particular, real nonces, check
// secrets and padding never come from the public context or slot number.
pub(super) fn build_with(
    context: &[u8],
    devices: &[(Value, Value)],
    mut fill: impl FnMut(&mut [u8]) -> Option<()>,
) -> Option<[u8; BYTES]> {
    if context.len() != CONTEXT || devices.len() > CAPACITY {
        return None;
    }
    let mut out = [0; BYTES];
    let (nonce, body) = out.split_at_mut(NONCE);
    fill(nonce)?;
    let mut grants = BTreeSet::new();
    let mut secrets = BTreeSet::new();
    let mut slots = [[0; 48]; CAPACITY];
    for (slot, (grant, secret)) in slots.iter_mut().zip(devices) {
        if !grants.insert(grant) || !secrets.insert(secret) {
            return None;
        }
        *slot = tag(context, nonce, grant, secret);
    }
    for slot in &mut slots[devices.len()..] {
        fill(slot)?;
    }
    // Sorting fresh, unpredictable values removes device ordering and any
    // persistent distinction between active slots and padding.
    slots.sort_unstable();
    if slots.windows(2).any(|w| w[0] == w[1]) {
        return None;
    }
    for (chunk, slot) in body.chunks_exact_mut(48).zip(slots) {
        chunk.copy_from_slice(&slot);
    }
    Some(out)
}

pub(super) fn build(context: &[u8], devices: &[(Value, Value)]) -> Option<[u8; BYTES]> {
    build_with(context, devices, |bytes| getrandom::fill(bytes).ok())
}

// Call only on an already authenticated event, for a verified private grant.
// Compare all eight full tags. No per-slot network requests or published index.
pub(super) fn contains(context: &[u8], registry: &[u8], grant: &Value, secret: &Value) -> bool {
    if context.len() != CONTEXT || registry.len() != BYTES {
        return false;
    }
    let (nonce, slots) = registry.split_at(NONCE);
    let expected = tag(context, nonce, grant, secret);
    slots
        .chunks_exact(48)
        .map(|s| s.ct_eq(&expected).unwrap_u8())
        .sum::<u8>()
        == 1
}
