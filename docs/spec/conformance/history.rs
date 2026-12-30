//! Single-owner contact examples. No live lookup or trust decision is made here.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

const OP: usize = 8 + HASH_LEN; // offset in the authenticated body
const TERMINAL: usize = SIGNED_HEADER + OP + 1 + SIG;
const DEVICE: usize = TERMINAL + 1 + PUBLIC_KEY;
const HEADER: usize = SIGNED_HEADER + PUBLIC_KEY;
const MAX_FRAMES: usize = 1024;
pub(super) const MAX_BUNDLE: usize = HEADER + (DEVICE + 2) * MAX_FRAMES;
pub(super) const CREATED_END: usize = HEADER + 2 + TERMINAL;
pub(super) const DOCUMENT: u8 = 1;
pub(super) const CHAT: u8 = 2;

// Cumulative byte offsets in Alice's exported history. Always replay the prefix.
pub(super) const ENDS: [usize; 11] = [
    5418, 10788, 16158, 20840, 25522, 28987, 32452, 35917, 41287, 44752, 48169,
];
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
    if !(TERMINAL..=DEVICE).contains(&frame.len())
        || frame[..ID_LEN] != id.0
        || frame[ID_LEN] != I2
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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Archive<'a> {
    pub format: u8,
    pub custodian: HashBytes,
    pub key: &'a [u8],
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
        hash(&input(domain, &[owner.as_slice(), &[I2], opening].concat()))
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
    pub owner: &'a [u8],
    prefixes: Vec<&'a [u8]>,
    pub heads: Vec<HashBytes>,
    pub pin: Checkpoint,
    pub delegated: bool,
    pub devices: BTreeMap<HashBytes, (u8, &'a [u8])>,
    pub archives: BTreeMap<HashBytes, Archive<'a>>,
    pub proofs: Proofs,
    pub retired: bool,
}
impl History<'_> {
    pub(super) fn signer(&self, grant: &HashBytes, right: u8) -> Option<&[u8]> {
        if self.retired || !matches!(right, DOCUMENT | CHAT) {
            return None;
        }
        if !self.delegated && right == DOCUMENT && self.heads.first() == Some(grant) {
            return Some(self.owner);
        }
        let (rights, raw) = self.devices.get(grant)?;
        (rights & right != 0).then_some(*raw)
    }
    // A2 routing only. Production materialization also needs provider input checks.
    pub(super) fn a2(&self, j: &HashBytes) -> Option<&[u8]> {
        let a = self.archives.get(j)?;
        (!self.retired && a.format == A2).then_some(a.key)
    }
    fn room(&self) -> bool {
        let n = self.devices.len() + self.archives.len() + self.proofs.open_count();
        self.devices.len() <= 8 && self.archives.len() <= 8 && room_to_close(self.pin.sequence, n)
    }
}
fn room_to_close(seq: u64, count: usize) -> bool {
    seq.checked_add(count as u64)
        .is_some_and(|total| total < MAX_FRAMES as u64)
}

pub(super) fn replay(bundle: &[u8]) -> Option<History<'_>> {
    if !(CREATED_END..=MAX_BUNDLE).contains(&bundle.len()) || bundle[ID_LEN] != I2 {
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
        owner: raw,
        prefixes: vec![],
        heads: vec![],
        pin: Checkpoint {
            profile: I2,
            id: id.0,
            sequence: 0,
            head: id.0,
        },
        delegated: false,
        retired: false,
        devices: BTreeMap::new(),
        archives: BTreeMap::new(),
        proofs: Proofs::default(),
    };
    // Retain used keys and commitments after withdrawal.
    let mut signers = BTreeSet::from([raw]);
    let mut recipients = BTreeSet::new();
    let mut components = BTreeSet::new();
    let mut seen_heads = BTreeSet::new();
    while !rest.is_empty() {
        if state.retired || state.prefixes.len() == MAX_FRAMES {
            return None;
        }
        let (len, suffix) = rest.split_at_checked(2)?;
        let (frame, tail) =
            suffix.split_at_checked(u16::from_be_bytes(len.try_into().ok()?) as usize)?;
        let next = state.pin.sequence.checked_add(1)?;
        let op = receive(frame, &id, &owner, |body| {
            (body[..8] == next.to_be_bytes() && body[8..OP] == state.pin.head).then_some(body[OP])
        })??;
        let prefix = &frame[..frame.len() - SIG];
        let arg = &prefix[SIGNED_HEADER + OP + 1..];
        let head = hash(&input("head", prefix));
        if (next == 1) != (op == 1) || !seen_heads.insert(head) {
            return None;
        }
        match op {
            1 if arg.is_empty() => {}
            2 if frame.len() == DEVICE && matches!(arg[0], 1..=3) => {
                let key = &arg[1..];
                if !signers.insert(key)
                    || Public::decode(&key.try_into().ok()?).encode().as_slice() != key
                {
                    return None;
                }
                state.delegated = true;
                state.devices.insert(head, (arg[0], key));
            }
            3 if arg.is_empty() => {
                state.retired = true;
                state.devices.clear();
                state.archives.clear();
                state.proofs.retire();
            }
            4 | 5 | 9 | 10 => state.proofs.apply(op, arg.try_into().ok()?)?,
            6 => {
                let g: HashBytes = arg.try_into().ok()?;
                state.devices.remove(&g)?;
                state.archives.retain(|_, a| a.custodian != g);
            }
            7 if arg.len() >= 50 && arg[0] != 0 => {
                let format = arg[0];
                let custodian: HashBytes = arg[1..49].try_into().ok()?;
                let key = &arg[49..];
                if (custodian != state.heads[0] && !state.devices.contains_key(&custodian))
                    || !recipients.insert((format, key))
                {
                    return None;
                }
                if format == A2
                    && (key.len() != 1216
                        || !components.insert(&key[..1184])
                        || !components.insert(&key[1184..]))
                {
                    return None;
                }
                state.archives.insert(
                    head,
                    Archive {
                        format,
                        custodian,
                        key,
                    },
                );
            }
            8 => {
                let j: HashBytes = arg.try_into().ok()?;
                state.archives.remove(&j)?;
            }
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
    let pin = replay(bundle).unwrap().pin;
    let p = [
        pin.id.as_slice(),
        &[I2],
        &(pin.sequence + 1).to_be_bytes(),
        &pin.head,
        &[op],
        arg,
    ]
    .concat();
    append(bundle, &sign_test(owner, "history", &p))
}

#[test]
fn swift_history_sizes_heads_and_grants() {
    let v = fixtures();
    let bundle = bytes(&v["contact"]);
    assert_eq!(bundle.len(), ENDS[10]);
    assert_eq!(
        (HEADER, TERMINAL, DEVICE, MAX_BUNDLE),
        (2001, 3415, 5368, 5500881)
    );
    let mut last = None;
    for n in 1..=11 {
        let h = alice(&bundle, n);
        assert_eq!(h.pin.sequence, n as u64);
        assert_eq!(h.pin.head.as_slice(), bytes(&v["heads"][n - 1]));
        assert_eq!(h.owner, signing(1).encode().as_slice());
        assert_eq!(h.pin.id.as_slice(), bytes(&v["identity"]));
        assert_eq!(h.retired, n == 11);
        if let Some(old) = last {
            assert_eq!(
                compare(&old, &h),
                if n == 11 {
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
    for i in [0, 47, 48, 49, 57, 105, 106, TERMINAL - 1] {
        let mut bad = f.to_vec();
        bad[i] ^= 1;
        assert!(receive(&bad, &id, &owner, |_| panic!(
            "decoded unauthenticated bytes"
        ))
        .is_none());
    }
    assert!(receive(f, &id, &signing(4), |_| panic!()).is_none());
    assert!(receive(&f[..TERMINAL - 1], &id, &owner, |_| panic!()).is_none());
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
    ] {
        assert!(replay(&issue(start, 1, op, arg)).is_none());
    }
    let id = first.pin.id;
    for (seq, prev, op) in [(1, id, 3), (0, id, 1), (1, [0; 48], 1), (2, id, 1)] {
        let p = [
            id.as_slice(),
            &[I2],
            &(seq as u64).to_be_bytes(),
            &prev,
            &[op],
        ]
        .concat();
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
    for n in [2, 6, 11] {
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
    let mut h = alice(&b, 6); // two devices, two Archive grants, one introduction
    h.proofs.apply(4, [1; 48]).unwrap();
    h.pin.sequence = 1017;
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
