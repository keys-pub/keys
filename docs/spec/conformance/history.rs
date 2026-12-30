//! Single-owner contact examples. No live lookup or trust decision is made here.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

#[path = "registry_tests.rs"]
mod registry_tests;
const OP: usize = 8 + HASH_LEN; // offset in the authenticated body
const SHORT: usize = SIGNED_HEADER + OP + 1 + registry::BYTES + SIG;
const PROOF: usize = SHORT + HASH_LEN;
const HEADER: usize = SIGNED_HEADER + PUBLIC_KEY;
const MAX_FRAMES: usize = 1024;
pub(super) const MAX_BUNDLE: usize = HEADER + 2 * (SHORT + 2) + (PROOF + 2) * (MAX_FRAMES - 2);
pub(super) const CREATED_END: usize = HEADER + 2 + SHORT;
// Create, Introduce, WithdrawIntroduction, Update and Retire.
pub(super) const ENDS: [usize; 5] = [5834, 9715, 13596, 17429, 21262];
pub(super) fn alice(bundle: &[u8], seq: usize) -> History<'_> {
    replay(&bundle[..ENDS[seq - 1]]).unwrap()
}

// A failed check must never reach the decoder.
fn receive<T>(
    frame: &[u8],
    id: &IdentityId,
    owner: &Public,
    decode: impl FnOnce(&[u8]) -> T,
) -> Option<T> {
    if !matches!(frame.len(), SHORT | PROOF)
        || frame[..ID_LEN] != id.0
        || frame[ID_LEN] != I3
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

// A shared replay table. The opening decoder and the permitted use stay typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Proof {
    Claim,
    Introduction,
}
impl Proof {
    pub(super) fn commitment(self, owner: &HashBytes, opening: &[u8]) -> HashBytes {
        let domain = match self {
            Self::Claim => "claim",
            Self::Introduction => "introduction",
        };
        hash(&input(domain, &[owner.as_slice(), &[I3], opening].concat()))
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ProofStatus {
    Active,
    Withdrawn,
}
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Proofs(BTreeMap<HashBytes, (Proof, ProofStatus)>);
impl Proofs {
    pub(super) fn status(&self, kind: Proof, id: &HashBytes) -> Option<ProofStatus> {
        let (stored, status) = self.0.get(id)?;
        (*stored == kind).then_some(*status)
    }
    fn apply(&mut self, op: u8, id: HashBytes) -> Option<()> {
        let kind = match op {
            4 | 5 => Proof::Claim,
            9 | 10 => Proof::Introduction,
            _ => return None,
        };
        match op {
            4 | 9 if !self.0.contains_key(&id) => {
                self.0.insert(id, (kind, ProofStatus::Active));
            }
            5 | 10 if self.status(kind, &id) == Some(ProofStatus::Active) => {
                self.0.insert(id, (kind, ProofStatus::Withdrawn));
            }
            _ => return None,
        }
        Some(())
    }
    fn retire(&mut self) {
        for (_, state) in self.0.values_mut() {
            *state = ProofStatus::Withdrawn;
        }
    }
    fn open_count(&self) -> usize {
        self.0
            .values()
            .filter(|(_, state)| *state == ProofStatus::Active)
            .count()
    }
}

pub(super) struct History<'a> {
    pub bundle: &'a [u8],
    pub owner: &'a [u8],
    prefixes: Vec<&'a [u8]>,
    pub heads: Vec<HashBytes>,
    pub pin: Checkpoint,
    pub proofs: Proofs,
    pub retired: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Registration {
    Never,
    Active,
    Closed,
    Reappeared,
}

impl History<'_> {
    // Replay every intervening snapshot, including on first disclosure of
    // a certificate. A newer matching tip cannot erase an earlier omission.
    pub(super) fn registration(&self, grant: &HashBytes, secret: &HashBytes) -> Registration {
        self.scan_registration(grant, secret, 0, Registration::Never)
    }
    // The caller has checked that this history extends the exact cached prefix.
    pub(super) fn scan_registration(
        &self,
        grant: &HashBytes,
        secret: &HashBytes,
        start: usize,
        mut status: Registration,
    ) -> Registration {
        use Registration::*;
        for p in &self.prefixes[start..] {
            let present = registry::contains(
                &p[..registry::CONTEXT],
                &p[p.len() - registry::BYTES..],
                grant,
                secret,
            );
            status = match (status, present) {
                (Never, false) => Never,
                (Never | Active, true) => Active,
                (Active | Closed, false) => Closed,
                (Closed, true) | (Reappeared, _) => Reappeared,
            };
        }
        status
    }

    // Owner-only rule. Keep eight Update frames available regardless of
    // occupancy. Inside that reserve, only close rights or retire.
    pub(super) fn writer_room(&self, op: u8, enrolling: bool, closing: bool) -> bool {
        if self.retired {
            return false;
        }
        if op == 3 {
            return self.pin.sequence < MAX_FRAMES as u64;
        }
        let current = self.proofs.open_count();
        let open = match op {
            4 | 9 => current + 1,
            5 | 10 if current > 0 => current - 1,
            11 => current,
            _ => return false,
        };
        let Some(next) = self.pin.sequence.checked_add(1) else {
            return false;
        };
        room_to_close(next, open + registry::CAPACITY)
            || (!enrolling
                && (matches!(op, 5 | 10) || (op == 11 && closing))
                && room_to_close(next, open))
    }
    fn room(&self) -> bool {
        room_to_close(self.pin.sequence, self.proofs.open_count())
    }
}
fn room_to_close(seq: u64, count: usize) -> bool {
    seq.checked_add(count as u64)
        .is_some_and(|total| total < MAX_FRAMES as u64)
}

pub(super) fn replay(bundle: &[u8]) -> Option<History<'_>> {
    metered_replay(bundle, |_, _| true)
}

// Use the same structural checks when reserving a local update and when
// replaying a signed event. The sets are tentative until the entire input passes.
#[derive(Default)]
struct Seen<'a> {
    nonces: BTreeSet<&'a [u8]>,
    slots: BTreeSet<&'a [u8]>,
}
impl<'a> Seen<'a> {
    fn insert(&mut self, p: &'a [u8]) -> Option<()> {
        let snapshot = p.get(p.len().checked_sub(registry::BYTES)?..)?;
        let (nonce, slots) = snapshot.split_at(registry::NONCE);
        if !self.nonces.insert(nonce) {
            return None;
        }
        let mut previous = None;
        for slot in slots.chunks_exact(HASH_LEN) {
            if previous.is_some_and(|v| v >= slot) || !self.slots.insert(slot) {
                return None;
            }
            previous = Some(slot);
        }
        Some(())
    }
}
impl History<'_> {
    pub(super) fn fresh_snapshot(&self, p: &[u8]) -> bool {
        let mut seen = Seen::default();
        self.prefixes
            .iter()
            .copied()
            .chain([p])
            .all(|x| seen.insert(x).is_some())
    }
}

// The callback reserves work before touching the next signed frame in
// already bounded staging. Denial discards the entire tentative import.
fn metered_replay(
    bundle: &[u8],
    mut allow: impl FnMut(usize, usize) -> bool,
) -> Option<History<'_>> {
    if !(CREATED_END..=MAX_BUNDLE).contains(&bundle.len()) || bundle[ID_LEN] != I3 {
        return None;
    }
    let (header, mut rest) = bundle.split_at(HEADER);
    let raw = &header[SIGNED_HEADER..];
    let owner = Public::decode(&raw.try_into().ok()?);
    let id = identity_id(&owner);
    if header[..ID_LEN] != id.0 || owner.encode().as_slice() != raw {
        return None;
    }
    let mut state = History {
        bundle,
        owner: raw,
        prefixes: vec![],
        heads: vec![],
        pin: Checkpoint {
            profile: I3,
            id: id.0,
            sequence: 0,
            head: id.0,
        },
        retired: false,
        proofs: Proofs::default(),
    };
    let mut seen_heads = BTreeSet::new();
    let mut seen = Seen::default();
    while !rest.is_empty() {
        if state.retired || state.prefixes.len() == MAX_FRAMES {
            return None;
        }
        let (len, suffix) = rest.split_at_checked(2)?;
        let size = u16::from_be_bytes(len.try_into().ok()?) as usize;
        if !matches!(size, SHORT | PROOF)
            || size > suffix.len()
            || !allow(bundle.len() - suffix.len(), size)
        {
            return None;
        }
        let (frame, tail) = suffix.split_at(size);
        let next = state.pin.sequence.checked_add(1)?;
        let op = receive(frame, &id, &owner, |body| {
            (body[..8] == next.to_be_bytes() && body[8..OP] == state.pin.head).then_some(body[OP])
        })??;
        let prefix = &frame[..frame.len() - SIG];
        seen.insert(prefix)?;
        let arg = &prefix[SIGNED_HEADER + OP + 1..prefix.len() - registry::BYTES];
        let head = hash(&input("head", prefix));
        if (next == 1) != (op == 1) || !seen_heads.insert(head) {
            return None;
        }
        match op {
            1 | 11 if arg.is_empty() => {}
            3 if arg.is_empty() => {
                state.retired = true;
                state.proofs.retire();
            }
            4 | 5 | 9 | 10 => state.proofs.apply(op, arg.try_into().ok()?)?,
            _ => return None,
        }
        state.pin.sequence = next;
        state.pin.head = head;
        state.prefixes.push(prefix);
        state.heads.push(head);
        if !state.retired && !state.room() {
            return None;
        }
        rest = tail;
    }
    Some(state)
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Change {
    Unrelated,
    Identical,
    Older,
    Extension,
    Retire,
    Conflict,
}

pub(super) fn compare(saved: &History, incoming: &History) -> Change {
    if saved.owner != incoming.owner
        || saved.pin.id != incoming.pin.id
        || saved.pin.profile != incoming.pin.profile
    {
        Change::Unrelated
    } else if saved.prefixes == incoming.prefixes {
        Change::Identical
    } else if saved.prefixes.starts_with(&incoming.prefixes) {
        Change::Older
    } else if !incoming.prefixes.starts_with(&saved.prefixes) || saved.retired {
        Change::Conflict
    } else if incoming.retired {
        Change::Retire
    } else {
        Change::Extension
    }
}

pub(super) fn append(bundle: &[u8], frame: &[u8]) -> Vec<u8> {
    [bundle, &(frame.len() as u16).to_be_bytes(), frame].concat()
}
pub(super) fn issue(bundle: &[u8], owner: u8, op: u8, arg: &[u8]) -> Vec<u8> {
    with_devices(bundle, owner, op, arg, &[])
}
pub(super) fn with_devices(
    bundle: &[u8],
    owner: u8,
    op: u8,
    arg: &[u8],
    devices: &[(HashBytes, HashBytes)],
) -> Vec<u8> {
    let pin = replay(bundle).unwrap().pin;
    let mut p = [
        pin.id.as_slice(),
        &[I3],
        &(pin.sequence + 1).to_be_bytes(),
        &pin.head,
        &[op],
        arg,
    ]
    .concat();
    p.extend(registry::build(&p[..registry::CONTEXT], devices).unwrap());
    append(bundle, &sign_test(owner, "history", &p))
}

#[test]
fn swift_history_has_a_fixed_registry_on_every_event() {
    let v = fixtures();
    let bundle = bytes(&v["contact"]);
    assert_eq!(bundle.len(), ENDS[4]);
    assert_eq!(
        (HEADER, SHORT, PROOF, MAX_BUNDLE),
        (2001, 3831, 3879, 3976049)
    );
    let mut last = None;
    for n in 1..=5 {
        let h = alice(&bundle, n);
        assert_eq!(h.pin.sequence, n as u64);
        assert_eq!(h.pin.head.as_slice(), bytes(&v["heads"][n - 1]));
        assert_eq!(h.owner, signing(1).encode().as_slice());
        assert_eq!(h.pin.id.as_slice(), bytes(&v["identity"]));
        assert_eq!(h.retired, n == 5);
        if let Some(old) = last {
            assert_eq!(
                compare(&old, &h),
                if n == 5 {
                    Change::Retire
                } else {
                    Change::Extension
                }
            );
            assert_eq!(compare(&h, &old), Change::Older);
        }
        last = Some(h);
    }
}

#[test]
fn reject_before_decoding() {
    let raw = bytes(&fixtures()["contact"]);
    let f = &raw[HEADER + 2..CREATED_END];
    let owner = signing(1);
    let id = identity_id(&owner);
    assert!(receive(f, &id, &owner, |b| b[OP] == 1).unwrap());
    for i in [0, 47, 48, 49, 57, 105, 106, SHORT - 1] {
        let mut bad = f.to_vec();
        bad[i] ^= 1;
        assert!(receive(&bad, &id, &owner, |_| panic!(
            "decoded unauthenticated bytes"
        ))
        .is_none());
    }
    assert!(receive(f, &id, &signing(4), |_| panic!()).is_none());
    assert!(receive(&f[..SHORT - 1], &id, &owner, |_| panic!()).is_none());
}

#[test]
fn no_partial_import_on_bad_framing_or_signature() {
    let b = bytes(&fixtures()["contact"]);
    for end in [
        0,
        48,
        HEADER - 1,
        HEADER,
        CREATED_END - 1,
        CREATED_END + 1,
        b.len() - 1,
    ] {
        assert!(replay(&b[..end]).is_none());
    }
    for i in [0, 48, 49, HEADER, HEADER + 1, CREATED_END + 51, b.len() - 1] {
        let mut bad = b.clone();
        bad[i] ^= 1;
        assert!(replay(&bad).is_none());
    }
    for tail in [&[0][..], &[0, 0], &[255, 255]] {
        assert!(replay(&[b.as_slice(), tail].concat()).is_none());
    }
    assert!(replay(&vec![0; MAX_BUNDLE + 1]).is_none());
}

#[test]
fn signature_alone_cannot_authorize_bad_history() {
    let b = bytes(&fixtures()["contact"]);
    let start = &b[..CREATED_END];
    let first = alice(&b, 1);
    for (op, arg) in [
        (0, &[][..]),
        (1, &[]),
        (3, &[0]),
        (5, &[0; 48]),
        (9, &[1; 47]),
        (0xff, &[]),
        // Former device and Archive operations remain invalid even when signed.
        (2, &[1; 1953]),
        (6, &[1; 48]),
        (7, &[1; 1265]),
        (8, &[1; 48]),
        (2, &[2; 48]),
        (7, &[7; 48]),
    ] {
        assert!(replay(&issue(start, 1, op, arg)).is_none());
    }
    let id = first.pin.id;
    for (seq, prev, op) in [(1, id, 3), (0, id, 1), (1, [0; 48], 1), (2, id, 1)] {
        let mut p = [
            id.as_slice(),
            &[I3],
            &(seq as u64).to_be_bytes(),
            &prev,
            &[op],
        ]
        .concat();
        p.extend(registry::build(&p[..registry::CONTEXT], &[]).unwrap());
        assert!(replay(&append(&start[..HEADER], &sign_test(1, "history", &p))).is_none());
    }
    assert!(replay(&issue(start, 4, 3, &[])).is_none());
    let bad_first = issue(start, 1, 4, &[1; 48]);
    let tail = &bad_first[start.len() + 2..];
    assert!(replay(&append(&b[..ENDS[1]], tail)).is_none());
    let retired = issue(start, 1, 3, &[]);
    assert!(replay(&retired).unwrap().retired);
    assert!(replay(&issue(&retired, 1, 4, &[1; 48])).is_none());
}

#[test]
fn compare_verified_prefixes_not_randomized_signature_bytes() {
    let v = fixtures();
    let b = bytes(&v["contact"]);
    let head = &b[..CREATED_END];
    let p = &b[HEADER + 2..CREATED_END - SIG];
    let other = append(&b[..HEADER], &sign_test(1, "history", p));
    assert_ne!(other, head);
    let first = alice(&b, 1);
    assert_eq!(compare(&first, &replay(&other).unwrap()), Change::Identical);
    assert_eq!(
        compare(&replay(&other).unwrap(), &alice(&b, 3)),
        Change::Extension
    );
    let bob = bytes(&v["bob"]);
    assert_eq!(compare(&first, &replay(&bob).unwrap()), Change::Unrelated);
}

#[test]
fn a_longer_conflicting_chain_or_retirement_cannot_choose_a_fork() {
    let b = bytes(&fixtures()["contact"]);
    let fork = issue(&b[..CREATED_END], 1, 3, &[]);
    for n in [2, 3, 4, 5] {
        let a = alice(&b, n);
        let t = replay(&fork).unwrap();
        assert_eq!(compare(&a, &t), Change::Conflict);
        assert_eq!(compare(&t, &a), Change::Conflict);
    }
}

#[test]
fn every_open_capability_reserves_closure_space() {
    assert!(room_to_close(1023, 0));
    assert!(room_to_close(1019, 4));
    assert!(!room_to_close(1020, 4));
    assert!(!room_to_close(u64::MAX, 2));
    let b = bytes(&fixtures()["contact"]);
    let mut h = alice(&b, 2); // one active introduction
    h.proofs.apply(4, [1; 48]).unwrap();
    h.pin.sequence = 1021;
    assert!(h.room());
    h.pin.sequence += 1;
    assert!(!h.room());
}

#[test]
fn commitments_are_typed_and_never_recycled() {
    let mut p = Proofs::default();
    let c = Proof::Claim.commitment(&[1; 48], b"same opening");
    let t = Proof::Introduction.commitment(&[1; 48], b"same opening");
    assert_ne!(c, t);
    p.apply(4, c).unwrap();
    assert_eq!(p.status(Proof::Introduction, &c), None);
    assert!(p.apply(10, c).is_none());
    assert!(p.apply(9, c).is_none());
    p.apply(9, t).unwrap();
    assert_eq!(p.open_count(), 2);
    p.apply(5, c).unwrap();
    assert_eq!(p.status(Proof::Claim, &c), Some(ProofStatus::Withdrawn));
    for op in [4, 5, 9, 10] {
        assert!(p.apply(op, c).is_none());
    }
    assert_eq!(p.open_count(), 1);
    p.retire();
    assert_eq!(
        p.status(Proof::Introduction, &t),
        Some(ProofStatus::Withdrawn)
    );
    assert_eq!(p.open_count(), 0);
}

// Transfer optimization only. Reassemble the ordinary complete bundle.
fn reconstruct<'a>(
    prior: &[u8],
    start: Checkpoint,
    tail: &[u8],
    expected: Checkpoint,
    staged: &'a mut Vec<u8>,
) -> Option<History<'a>> {
    if tail.is_empty()
        || prior.len().checked_add(tail.len())? > MAX_BUNDLE
        || !staged.is_empty()
        || replay(prior)?.pin != start
    {
        return None;
    }
    staged.extend(prior);
    staged.extend(tail);
    let h = replay(staged)?;
    (h.pin == expected).then_some(h)
}
#[test]
fn verified_public_contact_intervals_reconstruct_the_same_state() {
    let v = fixtures();
    let all = bytes(&v["contact"]);
    let mut n = 0;
    for (i, &start) in ENDS.iter().enumerate() {
        let prior = &all[..start];
        let initial = alice(&all, i + 1);
        for (j, &end) in ENDS.iter().enumerate().skip(i + 1) {
            let mut staged = vec![];
            let actual = alice(&all, j + 1);
            let h = reconstruct(
                prior,
                initial.pin,
                &all[start..end],
                actual.pin,
                &mut staged,
            )
            .unwrap();
            assert_eq!(compare(&h, &actual), Change::Identical);
            assert_eq!(h.proofs, actual.proofs);
            assert_eq!(h.retired, actual.retired);
            assert_eq!(h.heads, actual.heads);
            n += 1;
        }
    }
    assert_eq!(n, 10);
}
#[test]
fn compare_the_result_and_retain_existing_pins_and_conflicts() {
    let all = bytes(&fixtures()["contact"]);
    let before = alice(&all, 1);
    let end = alice(&all, 3).pin;
    let prefix = &all[..ENDS[0]];
    let tail = &all[ENDS[0]..ENDS[2]];
    let mut wrong = before.pin;
    wrong.sequence += 1;
    assert!(reconstruct(prefix, wrong, tail, end, &mut vec![]).is_none());
    let mut wrong = before.pin;
    wrong.head = [0; 48];
    assert!(reconstruct(prefix, wrong, tail, end, &mut vec![]).is_none());
    // A valid prefix still cannot satisfy an exact request through entry three.
    assert!(reconstruct(prefix, before.pin, &all[ENDS[0]..ENDS[1]], end, &mut vec![]).is_none());
    assert!(reconstruct(prefix, before.pin, &tail[1..], end, &mut vec![]).is_none());
    let mut staged = vec![];
    let updated = reconstruct(prefix, before.pin, tail, end, &mut staged).unwrap();
    assert_eq!(compare(&alice(&all, 4), &updated), Change::Older);
    let competing = issue(prefix, 1, 0x03, &[]);
    assert_eq!(
        compare(&replay(&competing).unwrap(), &updated),
        Change::Conflict
    );
}

#[test]
fn bounded_replay_charges_each_event_and_stops_on_the_first_failure() {
    let raw = bytes(&fixtures()["contact"]);
    let mut charged = Vec::new();
    assert!(metered_replay(&raw, |offset, n| {
        charged.push((offset, n));
        charged.len() <= 1
    })
    .is_none());
    assert_eq!(charged, [(HEADER + 2, SHORT), (CREATED_END + 2, PROOF)]);
    let mut broken = raw;
    broken[CREATED_END - 1] ^= 1;
    let mut checks = 0;
    assert!(metered_replay(&broken, |_, _| {
        checks += 1;
        true
    })
    .is_none());
    assert_eq!(checks, 1);
    for length in [0, SHORT - 1, SHORT + 1, PROOF - 1, PROOF + 1, 65535] {
        broken[HEADER..HEADER + 2].copy_from_slice(&(length as u16).to_be_bytes());
        assert!(metered_replay(&broken, |_, _| panic!(
            "invalid frame billed as a signature"
        ))
        .is_none());
    }
}
