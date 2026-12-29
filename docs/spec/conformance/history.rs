//! Single-owner contact examples. No live lookup or trust decision is made here.
use super::*;
use std::collections::BTreeSet;

const OP: usize = 8 + HASH_LEN; // offset in the authenticated body
const TERMINAL: usize = SIGNED_HEADER + OP + 1 + SIG;
const CLAIM: usize = TERMINAL + HASH_LEN;
const INSTALL: usize = TERMINAL + PUBLIC_KEY + 1216;
const HEADER: usize = SIGNED_HEADER + PUBLIC_KEY;
const MAX_FRAMES: usize = 1024;
pub(super) const MAX_BUNDLE: usize = HEADER + (INSTALL + 2) * (MAX_FRAMES - 1) + 2 + TERMINAL;
pub(super) const CREATED_END: usize = HEADER + 2 + INSTALL;
pub(super) const ONE_KEY_END: usize = HEADER + 2 + TERMINAL;
pub(super) const ROTATED_END: usize = CREATED_END + 2 + INSTALL;

// A failed check must never reach the decoder.
fn receive<T>(
    frame: &[u8],
    id: &IdentityId,
    owner: &Public,
    decode: impl FnOnce(&[u8]) -> T,
) -> Option<T> {
    if !matches!(frame.len(), INSTALL | CLAIM | TERMINAL)
        || frame[..ID_LEN] != id.0
        || frame[ID_LEN] != VERSION
        || identity_id(owner) != *id
    {
        return None;
    }
    let (prefix, signature) = frame.split_at(frame.len() - SIG);
    if !verify(owner, "history", prefix, signature) {
        return None;
    }
    Some(decode(&prefix[SIGNED_HEADER..]))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Checkpoint {
    pub profile: u8,
    pub id: HashBytes,
    pub sequence: u64,
    pub head: HashBytes,
}

pub(super) struct History<'a> {
    pub owner: &'a [u8],
    prefixes: Vec<&'a [u8]>,
    pub(super) installed_keys: BTreeSet<&'a [u8]>,
    pub pin: Checkpoint,
    pub working_epoch: HashBytes,
    pub working_keys: Option<(&'a [u8], &'a [u8])>,
    pub active: BTreeSet<HashBytes>,
    pub revoked: BTreeSet<HashBytes>,
    pub retired: bool,
}

impl History<'_> {
    // Authorized to sign documents or certify a fresh leaf. Never the MLS leaf itself.
    pub(super) fn active_signer(&self) -> Option<&[u8]> {
        if self.retired {
            return None;
        }
        Some(self.working_keys.map_or(self.owner, |(signer, _)| signer))
    }

    pub(super) fn signer(&self, mode: u8) -> Option<&[u8]> {
        match mode {
            0 => self.active_signer(),
            1 if self.working_keys.is_some() => self.active_signer(),
            _ => None,
        }
    }
}

// Leave room for each outstanding withdrawal and a final retirement.
fn room_to_close(sequence: u64, active: usize) -> bool {
    sequence
        .checked_add(active as u64)
        .is_some_and(|total| total < MAX_FRAMES as u64)
}

// Production code also needs the provider and component checks in the spec.
// Here we exercise exact framing, authorization, role separation and replay.
pub(super) fn replay(bundle: &[u8]) -> Option<History<'_>> {
    if bundle.len() > MAX_BUNDLE {
        return None;
    }
    let (header, mut rest) = bundle.split_at_checked(HEADER)?;
    let raw = &header[SIGNED_HEADER..];
    let owner = Public::decode(&raw.try_into().ok()?);
    let id = identity_id(&owner);
    if header[..ID_LEN] != id.0 || header[ID_LEN] != VERSION || raw != owner.encode().as_slice() {
        return None;
    }
    let mut state = History {
        owner: raw,
        prefixes: Vec::new(),
        installed_keys: BTreeSet::from([raw]),
        pin: Checkpoint {
            profile: VERSION,
            id: id.0,
            sequence: 0,
            head: id.0,
        },
        working_epoch: id.0,
        working_keys: None,
        active: BTreeSet::new(),
        revoked: BTreeSet::new(),
        retired: false,
    };
    while !rest.is_empty() {
        if state.retired || state.prefixes.len() == MAX_FRAMES {
            return None;
        }
        let (size, suffix) = rest.split_at_checked(2)?;
        let (frame, tail) =
            suffix.split_at_checked(u16::from_be_bytes(size.try_into().ok()?) as usize)?;
        let next = state.pin.sequence.checked_add(1)?;
        let op = receive(frame, &id, &owner, |body| {
            (body[..8] == next.to_be_bytes() && body[8..OP] == state.pin.head).then_some(body[OP])
        })??;
        let prefix = &frame[..frame.len() - SIG];
        let arg = &prefix[SIGNED_HEADER + OP + 1..];
        let head = hash(&input("head", prefix));
        match op {
            1 if next == 1 && arg.is_empty() => state.working_epoch = head,
            1 | 2 | 6 if (next == 1) == (op == 1) && frame.len() == INSTALL => {
                let (content, archive) = arg.split_at(PUBLIC_KEY);
                let (ml_kem, x25519) = archive.split_at(1184);
                if !state.installed_keys.insert(content)
                    || !state.installed_keys.insert(ml_kem)
                    || !state.installed_keys.insert(x25519)
                {
                    return None;
                }
                state.working_epoch = head;
                state.working_keys = Some((content, archive));
            }
            3 if next > 1 && arg.is_empty() => {
                state.retired = true;
                state.working_keys = None;
            }
            4 | 5 if next > 1 => {
                let c: HashBytes = arg.try_into().ok()?;
                let valid = if op == 4 {
                    !state.revoked.contains(&c) && state.active.insert(c)
                } else {
                    state.active.remove(&c) && state.revoked.insert(c)
                };
                if !valid {
                    return None;
                }
            }
            _ => return None,
        }
        if !state.retired && !room_to_close(next, state.active.len()) {
            return None;
        }
        state.prefixes.push(prefix);
        state.pin.sequence = next;
        state.pin.head = head;
        rest = tail;
    }
    (!state.prefixes.is_empty()).then_some(state)
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Change {
    Unrelated,
    Identical,
    Older,
    ClaimsOnly,
    ReviewRotation,
    Retire,
    Conflict,
}

pub(super) fn compare(saved: &History, incoming: &History) -> Change {
    if saved.owner != incoming.owner || saved.pin.id != incoming.pin.id {
        return Change::Unrelated;
    }
    if saved.prefixes == incoming.prefixes {
        Change::Identical
    } else if saved.prefixes.starts_with(&incoming.prefixes) {
        Change::Older
    } else if !incoming.prefixes.starts_with(&saved.prefixes) || saved.retired {
        Change::Conflict
    } else if incoming.retired {
        Change::Retire
    } else if incoming.working_epoch == saved.working_epoch {
        Change::ClaimsOnly
    } else {
        Change::ReviewRotation
    }
}

// A later planned change cannot hide a device replacement on the path.
pub(super) fn planned_successor(parent: &History, proposed: &History) -> bool {
    compare(parent, proposed) == Change::ReviewRotation
        && proposed.prefixes[parent.prefixes.len()..]
            .iter()
            .all(|p| matches!(p[SIGNED_HEADER + OP], 4..=6))
}

#[test]
fn one_owner_creates_rotates_and_retires() {
    let v = fixtures();
    let bundle = bytes(&v["contact"]);
    assert_eq!((INSTALL, TERMINAL, MAX_BUNDLE), (5054, 2526, 5176177));
    assert_eq!(
        (CREATED_END, ROTATED_END, bundle.len()),
        (6417, 11473, 14001)
    );
    let first = replay(&bundle[..CREATED_END]).unwrap();
    let second = replay(&bundle[..ROTATED_END]).unwrap();
    let last = replay(&bundle).unwrap();
    assert_eq!(first.owner, signing(1).encode().as_slice());
    assert_eq!(first.pin.id.as_slice(), bytes(&v["identity"]));
    assert_eq!(last.pin.id, first.pin.id);
    for (i, state) in [&first, &second, &last].iter().enumerate() {
        let frame = bytes(&v["history"][i]);
        assert_eq!(state.prefixes[i], &frame[..frame.len() - SIG]);
        assert_eq!(state.pin.head.as_slice(), bytes(&v["heads"][i]));
        assert_eq!(state.pin.sequence, (i + 1) as u64);
        assert_eq!(state.retired, i == 2);
    }
    for (i, seed) in [(0, 4), (1, 19)] {
        assert_eq!(last.prefixes[i][SIGNED_HEADER + OP + 1..], working(seed));
    }
    assert_eq!(compare(&first, &second), Change::ReviewRotation);
    assert_eq!(compare(&second, &first), Change::Older);
    assert_eq!(compare(&first, &last), Change::Retire);
    assert_eq!(compare(&last, &second), Change::Older);
    assert_eq!(compare(&last, &last), Change::Identical);
}

pub(super) fn append(bundle: &[u8], frame: &[u8]) -> Vec<u8> {
    [bundle, &(frame.len() as u16).to_be_bytes(), frame].concat()
}

fn bob_bundle(v: &Value) -> Vec<u8> {
    let owner = signing(14);
    let header = [
        identity_id(&owner).0.as_slice(),
        &[VERSION],
        owner.encode().as_slice(),
    ]
    .concat();
    append(&header, &bytes(&v["bobCreate"]))
}

pub(super) fn bob_at_creation(v: &Value) -> Checkpoint {
    let raw = bob_bundle(v);
    let bob = replay(&raw).unwrap();
    assert_eq!(bob.pin.sequence, 1);
    assert_eq!(bob.prefixes[0][SIGNED_HEADER + OP + 1..], working(17));
    bob.pin
}

#[test]
fn a_valid_unrelated_contact_cannot_freeze_a_pin() {
    let v = fixtures();
    let first = bytes(&v["contact"]);
    let alice = replay(&first[..CREATED_END]).unwrap();
    let other = bob_bundle(&v);
    let bob = replay(&other).unwrap();
    assert_eq!(compare(&alice, &bob), Change::Unrelated);
    let mut mismatched = other;
    mismatched[..ID_LEN].copy_from_slice(&alice.pin.id);
    assert!(replay(&mismatched).is_none());
}

#[test]
fn reject_before_decoding() {
    let v = fixtures();
    let owner = signing(1);
    let id = identity_id(&owner);
    let frame = bytes(&v["history"][0]);
    let reject = |f: &[u8]| {
        assert_eq!(
            receive(f, &id, &owner, |_| panic!("unverified body")),
            None::<()>
        )
    };
    for size in [0, ID_LEN, SIGNED_HEADER, TERMINAL, CLAIM, frame.len() - 1] {
        reject(&frame[..size]);
    }
    for i in [
        0,
        ID_LEN - 1,
        ID_LEN,
        SIGNED_HEADER,
        SIGNED_HEADER + 8,
        SIGNED_HEADER + OP,
        SIGNED_HEADER + OP + 1,
        frame.len() - SIG - 1,
        frame.len() - 1,
    ] {
        let mut bad = frame.clone();
        bad[i] ^= 1;
        reject(&bad);
    }
    let prefix = &frame[..frame.len() - SIG];
    let wrong_key = sign_test(4, "history", prefix);
    reject(&wrong_key);
    // A valid signature by the supplied key is insufficient if its ID differs.
    assert_eq!(
        receive(&wrong_key, &id, &signing(4), |_| panic!("wrong owner")),
        None::<()>
    );
    reject(&sign_test(1, "content", prefix));
    let mut extra = frame.clone();
    extra.extend_from_slice(&frame[prefix.len()..]);
    reject(&extra);
}

#[test]
fn one_key_can_retire_but_cannot_reuse_the_owner_or_revert() {
    let contact = bytes(&fixtures()["oneKey"]["contact"]);
    let simple = &contact[..ONE_KEY_END];
    let event = |base: &[u8], op: u8, arg: &[u8]| {
        let pin = replay(base).unwrap().pin;
        let p = [
            pin.id.as_slice(),
            &[VERSION],
            &(pin.sequence + 1).to_be_bytes(),
            &pin.head,
            &[op],
            arg,
        ]
        .concat();
        append(base, &sign_test(60, "history", &p))
    };
    let keys = working(61);
    for bad in [
        event(simple, 1, &[]),
        event(simple, 1, &keys),
        event(simple, 2, &[]),
        event(simple, 2, &working(60)),
        event(simple, 6, &[]),
        event(simple, 6, &working(60)),
    ] {
        assert!(replay(&bad).is_none());
    }
    let extended = event(simple, 2, &keys);
    for op in [1, 2, 6] {
        assert!(replay(&event(&extended, op, &[])).is_none());
    }
    let closed = event(simple, 3, &[]);
    let retired = replay(&closed).unwrap();
    assert!(retired.retired);
    assert!(retired.active_signer().is_none());
    assert!(retired.signer(0).is_none());
    assert!(retired.signer(1).is_none());
    assert!(replay(&event(&closed, 2, &keys)).is_none());
    assert_eq!(compare(&replay(simple).unwrap(), &retired), Change::Retire);
    assert_eq!(
        compare(&replay(&extended).unwrap(), &retired),
        Change::Conflict
    );
}

#[test]
fn outstanding_claims_always_leave_space_for_withdrawals() {
    assert_eq!(CLAIM, 2574);
    assert!(room_to_close(512, 511));
    assert!(!room_to_close(513, 511));
    for n in 0..=511 {
        assert!(room_to_close(512 + n, 511 - n as usize));
    }
    assert!(!room_to_close(1023, 1));
    assert!(!room_to_close(1024, 0));
    assert!(!room_to_close(u64::MAX, 1));
}

#[test]
fn no_partial_import_on_bad_framing_or_signature() {
    let good = bytes(&fixtures()["contact"]);
    for n in [
        0,
        ID_LEN,
        HEADER,
        HEADER + 1,
        CREATED_END - 1,
        CREATED_END + 1,
        ROTATED_END - 1,
        good.len() - 1,
    ] {
        assert!(replay(&good[..n]).is_none());
    }
    for i in [
        ID_LEN - 1,
        ID_LEN,
        HEADER - 1,
        HEADER,
        CREATED_END - 1,
        CREATED_END,
        ROTATED_END,
        good.len() - 1,
    ] {
        let mut bad = good.clone();
        bad[i] ^= 1;
        assert!(replay(&bad).is_none());
    }
    let mut extra = good;
    extra.push(0);
    assert!(replay(&extra).is_none());
}

#[test]
fn valid_signature_alone_does_not_authorize_a_transition() {
    let v = fixtures();
    let bundle = bytes(&v["contact"]);
    let base = &bundle[..CREATED_END];
    let pin = replay(base).unwrap().pin;
    let frame = |seq: u64, prev: HashBytes, op: u8, args: &[u8]| {
        let p = [
            pin.id.as_slice(),
            &[VERSION],
            &seq.to_be_bytes(),
            &prev,
            &[op],
            args,
        ]
        .concat();
        sign_test(1, "history", &p)
    };
    let keys = working(19);
    let mut wrong = pin.id;
    wrong[HASH_LEN - 1] ^= 1;
    for f in [
        frame(1, wrong, 1, &keys),
        frame(1, [0; HASH_LEN], 1, &keys),
        frame(1, pin.id, 2, &keys),
        frame(1, pin.id, 6, &keys),
        frame(1, pin.id, 3, &[]),
        frame(1, pin.id, 4, &pin.head),
        frame(1, pin.id, 5, &pin.head),
        frame(1, pin.id, 1, &pin.head),
    ] {
        assert!(replay(&append(&bundle[..HEADER], &f)).is_none());
    }
    for f in [
        frame(2, pin.head, 1, &keys),
        frame(2, pin.head, 4, &keys),
        frame(2, pin.head, 5, &pin.head),
        frame(2, pin.head, 6, &pin.head),
        frame(2, pin.head, 7, &keys),
        frame(2, pin.head, 3, &keys),
        frame(2, pin.head, 2, &[]),
        frame(3, pin.head, 2, &keys),
        frame(2, pin.id, 2, &keys),
        frame(2, pin.head, 2, &working(1)),
    ] {
        assert!(replay(&append(base, &f)).is_none());
    }
    for range in [
        0..PUBLIC_KEY,
        PUBLIC_KEY..PUBLIC_KEY + 1184,
        PUBLIC_KEY + 1184..keys.len(),
    ] {
        let mut reused = keys.clone();
        reused[range.clone()].copy_from_slice(&working(4)[range]);
        assert!(replay(&append(base, &frame(2, pin.head, 2, &reused))).is_none());
    }
    let retired = replay(&bundle).unwrap();
    assert!(replay(&append(
        &bundle,
        &frame(4, retired.pin.head, 2, &working(7))
    ))
    .is_none());
}

#[test]
fn a_later_planned_rotation_cannot_bridge_a_missed_device_replacement() {
    let contact = bytes(&fixtures()["contact"]);
    let initial = replay(&contact[..CREATED_END]).unwrap();
    let replaced = replay(&contact[..ROTATED_END]).unwrap();
    assert!(!planned_successor(&initial, &replaced));
    let step = |bundle: &[u8], op: u8, arg: &[u8]| {
        let pin = replay(bundle).unwrap().pin;
        let p = [
            pin.id.as_slice(),
            &[VERSION],
            &(pin.sequence + 1).to_be_bytes(),
            &pin.head,
            &[op],
            arg,
        ]
        .concat();
        append(bundle, &sign_test(1, "history", &p))
    };
    let claim = step(&contact[..ROTATED_END], 4, &[7; HASH_LEN]);
    let next = step(&claim, 6, &working(51));
    let newer = step(&next, 6, &working(53));
    let latest = replay(&newer).unwrap();
    assert!(planned_successor(&replaced, &latest));
    assert!(!planned_successor(&initial, &latest));
    assert!(!planned_successor(&latest, &replaced));
    assert!(!planned_successor(&latest, &latest));
    assert!(replay(&step(&newer, 6, &working(19))).is_none());
    let fork = step(&contact[..ROTATED_END], 6, &working(55));
    assert!(!planned_successor(&replay(&fork).unwrap(), &latest));
}

#[test]
fn identical_prefix_is_idempotent_and_a_longer_fork_is_not_an_update() {
    let bundle = bytes(&fixtures()["contact"]);
    let first = &bundle[..CREATED_END];
    let second = replay(&bundle[..ROTATED_END]).unwrap();
    let prefix = second.prefixes[1];
    let retry = append(first, &sign_test(1, "history", prefix));
    let resigned = replay(&retry).unwrap();
    assert_ne!(retry, bundle[..ROTATED_END]); // Different signatures on exactly the same prefix.
    assert_eq!(compare(&second, &resigned), Change::Identical);
    assert_eq!(second.pin.id, resigned.pin.id);
    assert_eq!(second.working_epoch, resigned.working_epoch);
    assert_eq!(second.pin.head, resigned.pin.head);
    let mut changed = prefix.to_vec();
    changed[SIGNED_HEADER + OP + 1..].copy_from_slice(&working(7));
    let other = append(first, &sign_test(1, "history", &changed));
    let fork = replay(&other).unwrap();
    assert_eq!(compare(&second, &fork), Change::Conflict);
    let mut end = replay(&bundle).unwrap().prefixes[2].to_vec();
    end[SIGNED_HEADER + 8..SIGNED_HEADER + OP].copy_from_slice(&fork.pin.head);
    let longer = append(&other, &sign_test(1, "history", &end));
    assert_eq!(
        compare(&second, &replay(&longer).unwrap()),
        Change::Conflict
    );
}
