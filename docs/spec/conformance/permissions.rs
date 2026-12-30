//! Private certificates are paired with the owner's public I3 snapshots.
//! Local evidence can cover a single device. It never needs a roster.
//! Eligibility is necessary. Contact review and final release are separate.
use super::history::{self, Change, History, Registration};
use super::*;
use std::collections::BTreeMap;

pub(super) const DOCUMENT: u8 = 1;
pub(super) const CHAT: u8 = 2;
const MIN: usize = TYPED_HEADER + HASH_LEN + SIG;
const MAX: usize = TYPED_HEADER + 1 + PUBLIC_KEY + HASH_LEN + SIG;

#[derive(Debug, PartialEq, Eq)]
enum Grant {
    Device {
        rights: u8,
        key: Vec<u8>,
        check: HashBytes,
    },
    Archive {
        format: u8,
        custodian: HashBytes,
        key: Vec<u8>,
    },
}
impl Grant {
    fn overlaps(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Device {
                    key: a, check: u, ..
                },
                Self::Device {
                    key: b, check: v, ..
                },
            ) => a == b || u == v,
            (
                Self::Archive {
                    format: f, key: a, ..
                },
                Self::Archive {
                    format: g, key: b, ..
                },
            ) => {
                f == g
                    && (a == b || (*f == A2 && (a[..1184] == b[..1184] || a[1184..] == b[1184..])))
            }
            _ => false,
        }
    }
}
enum Statement {
    Issue(HashBytes, Grant),
    Withdraw(HashBytes),
}
fn read(contact: &History, frame: &[u8], before_decode: impl FnOnce()) -> Option<Statement> {
    if !(MIN..=MAX).contains(&frame.len())
        || frame[..ID_LEN] != contact.pin.id
        || frame[ID_LEN] != I3
    {
        return None;
    }
    let owner = Public::decode(&contact.owner.try_into().ok()?);
    let (prefix, sig) = frame.split_at(frame.len() - SIG);
    if !verify(&owner, "permission", prefix, sig) {
        return None;
    }
    before_decode();
    decode_verified(contact, prefix)
}
// Called only after raw verification or with the writer's own pending bytes.
fn decode_verified(contact: &History, prefix: &[u8]) -> Option<Statement> {
    if !(MIN - SIG..=MAX - SIG).contains(&prefix.len())
        || prefix[..ID_LEN] != contact.pin.id
        || prefix[ID_LEN] != I3
    {
        return None;
    }
    let arg = &prefix[TYPED_HEADER..];
    let grant = match prefix[SIGNED_HEADER] {
        1 if arg.len() == 1 + PUBLIC_KEY + HASH_LEN && matches!(arg[0], 1..=3) => {
            let (key, check) = arg[1..].split_at(PUBLIC_KEY);
            if key == contact.owner
                || Public::decode(&key.try_into().ok()?).encode().as_slice() != key
            {
                return None;
            }
            Grant::Device {
                rights: arg[0],
                check: check.try_into().ok()?,
                key: key.into(),
            }
        }
        2 if (50..=1953).contains(&arg.len()) && arg[0] != 0 => {
            let key = &arg[49..];
            if arg[0] == A2 && key.len() != 1216 {
                return None;
            }
            Grant::Archive {
                format: arg[0],
                custodian: arg[1..49].try_into().ok()?,
                key: key.into(),
            }
        }
        3 if arg != contact.heads[0] => return Some(Statement::Withdraw(arg.try_into().ok()?)),
        _ => return None,
    };
    let id = hash(&input("grant", prefix));
    (id != contact.heads[0]).then_some(Statement::Issue(id, grant))
}

pub(super) struct Authority<'a> {
    pub contact: History<'a>,
    // Keep originals for private handoff. A withdrawal can arrive first.
    grants: BTreeMap<HashBytes, (Grant, Vec<u8>)>,
    withdrawals: BTreeMap<HashBytes, Vec<u8>>,
    // Authenticated cache at exactly contact.pin. No HMAC work on each send.
    registrations: BTreeMap<HashBytes, Registration>,
    conflict: bool,
    // A local limit on retained grant references, including unseen grants
    // with a known withdrawal. Never evict a withdrawal to make space.
    capacity: usize,
}
impl<'a> Authority<'a> {
    pub(super) fn new(contact: History<'a>) -> Self {
        Self {
            contact,
            grants: BTreeMap::new(),
            withdrawals: BTreeMap::new(),
            registrations: BTreeMap::new(),
            conflict: false,
            capacity: usize::MAX,
        }
    }
    pub(super) fn update(&mut self, next: History<'a>) -> Option<()> {
        self.metered_update(next, |_| true)
    }
    fn metered_update(
        &mut self,
        next: History<'a>,
        reserve: impl FnOnce(usize) -> bool,
    ) -> Option<()> {
        match history::compare(&self.contact, &next) {
            Change::Unrelated => return None,
            Change::Conflict => {
                self.conflict = true;
                return None;
            }
            Change::Extension | Change::Retire => {
                // Charge one full HMAC and all eight comparisons per
                // known certificate and intervening event before starting.
                let start = self.contact.pin.sequence as usize;
                let extra = next.pin.sequence as usize - start;
                if !extra
                    .checked_mul(self.registrations.len())
                    .is_some_and(reserve)
                {
                    self.conflict = true; // Persistent hold pending checked recovery.
                    return None;
                }
                for (id, state) in &mut self.registrations {
                    let Grant::Device { check, .. } = &self.grants[id].0 else {
                        unreachable!()
                    };
                    *state = next.scan_registration(id, check, start, *state);
                }
                self.contact = next;
                if self
                    .registrations
                    .values()
                    .any(|s| *s == Registration::Reappeared)
                {
                    self.conflict = true;
                    return None;
                }
            }
            Change::Identical | Change::Older => {}
        }
        Some(())
    }
    fn has_room(&self, id: &HashBytes) -> bool {
        self.grants.contains_key(id)
            || self.withdrawals.contains_key(id)
            || self.grants.len().saturating_add(
                self.withdrawals
                    .keys()
                    .filter(|g| !self.grants.contains_key(*g))
                    .count(),
            ) < self.capacity
    }
    // Signed closures are irreversible even across a block, out-of-order
    // delivery or a later public contact import. Never select by arrival.
    pub(super) fn import(&mut self, frame: &[u8]) -> Option<HashBytes> {
        self.metered_import(frame, |_| true)
    }
    fn metered_import(
        &mut self,
        frame: &[u8],
        reserve: impl FnOnce(usize) -> bool,
    ) -> Option<HashBytes> {
        let statement = read(&self.contact, frame, || {})?;
        let (Statement::Issue(id, _) | Statement::Withdraw(id)) = &statement;
        if !self.has_room(id) {
            self.conflict = true; // stand-in for a persistent hold until storage recovery
            return None;
        }
        match statement {
            Statement::Withdraw(g) => {
                self.withdrawals.entry(g).or_insert_with(|| frame.into());
                Some(g)
            }
            Statement::Issue(g, new) => {
                if let Some((old, _)) = self.grants.get(&g) {
                    if old == &new {
                        return Some(g);
                    }
                    self.conflict = true;
                    return None;
                }
                if self.grants.values().any(|(old, _)| old.overlaps(&new)) {
                    self.conflict = true;
                    return None;
                }
                let mut inconsistent = false;
                if let Grant::Device { check, .. } = &new {
                    if !reserve(self.contact.pin.sequence as usize) {
                        self.conflict = true;
                        return None;
                    }
                    let state = self.contact.registration(&g, check);
                    self.registrations.insert(g, state);
                    inconsistent = state == Registration::Reappeared;
                }
                self.grants.insert(g, (new, frame.into()));
                if inconsistent {
                    self.conflict = true;
                    return None;
                }
                Some(g)
            }
        }
    }
    fn active(&self, id: &HashBytes) -> Option<&Grant> {
        if self.conflict || self.contact.retired || self.withdrawals.contains_key(id) {
            return None;
        }
        let grant = &self.grants.get(id)?.0;
        if matches!(grant, Grant::Device { .. })
            && self.registrations.get(id) != Some(&Registration::Active)
        {
            return None;
        }
        Some(grant)
    }
    pub(super) fn signer(&self, g: &HashBytes, right: u8) -> Option<&[u8]> {
        if !self.conflict
            && !self.contact.retired
            && right == DOCUMENT
            && g == &self.contact.heads[0]
        {
            return Some(self.contact.owner);
        }
        let Grant::Device { rights, key, .. } = self.active(g)? else {
            return None;
        };
        (matches!(right, DOCUMENT | CHAT) && rights & right != 0).then_some(key.as_slice())
    }
    fn custodian_live(&self, c: &HashBytes) -> bool {
        *c == self.contact.heads[0] || matches!(self.active(c), Some(Grant::Device { .. }))
    }
    // Only the permission check. Key validation and approved recipient selection
    // are required before cryptographic use. No KEM invocation on withdrawal.
    pub(super) fn a2(&self, j: &HashBytes) -> Option<&[u8]> {
        let Grant::Archive {
            format: A2,
            custodian,
            key,
        } = self.active(j)?
        else {
            return None;
        };
        self.custodian_live(custodian).then_some(key.as_slice())
    }
    // Only an exclusive writer with its complete private records can check
    // issuance limits. No reader can infer a complete roster from a sample.
    pub(super) fn check_snapshot(&self, prefix: &[u8], omit: &[HashBytes]) -> bool {
        if self.conflict || self.contact.retired || !matches!(prefix.len(), 522 | 570) {
            return false;
        }
        if !self.contact.fresh_snapshot(prefix) {
            return false;
        }
        let context = &prefix[..registry::CONTEXT];
        let op = prefix[registry::CONTEXT];
        let snapshot = &prefix[prefix.len() - registry::BYTES..];
        let mut remaining: std::collections::BTreeSet<_> = omit.iter().copied().collect();
        if remaining.len() != omit.len() {
            return false;
        }
        let mut active = 0;
        let mut enrolling = false;
        let mut closing = false;
        for (g, (grant, _)) in &self.grants {
            let Grant::Device { check, .. } = grant else {
                continue;
            };
            let was = self.registrations[g];
            let removed = remaining.remove(g);
            if was == Registration::Reappeared || (removed && was != Registration::Active) {
                return false;
            }
            let keep = op != 3
                && !removed
                && !self.withdrawals.contains_key(g)
                && was != Registration::Closed;
            if registry::contains(context, snapshot, g, check) != keep {
                return false;
            }
            active += usize::from(keep);
            enrolling |= keep && was == Registration::Never;
            closing |= !keep && was == Registration::Active;
        }
        remaining.is_empty()
            && active <= registry::CAPACITY
            && self.contact.writer_room(op, enrolling, closing)
    }
    pub(super) fn can_issue(&self, frame: &[u8]) -> bool {
        matches!(
            read(&self.contact, frame, || {}),
            Some(Statement::Issue(..))
        ) && self.prepare(&frame[..frame.len() - SIG])
    }
    pub(super) fn prepare(&self, prefix: &[u8]) -> bool {
        if self.conflict || self.contact.retired {
            return false;
        }
        let (id, new) = match decode_verified(&self.contact, prefix) {
            Some(Statement::Issue(id, new)) => (id, new),
            Some(Statement::Withdraw(id)) => {
                return self.grants.contains_key(&id) && !self.withdrawals.contains_key(&id)
            }
            None => return false,
        };
        if !self.has_room(&id)
            || self.grants.contains_key(&id)
            || self.withdrawals.contains_key(&id)
            || self.grants.values().any(|(old, _)| old.overlaps(&new))
        {
            return false;
        }
        let active = self.grants.keys().filter_map(|g| self.active(g));
        match new {
            // A pending certificate reserves a slot even before activation.
            Grant::Device { .. } => self.registrations.iter().filter(|(g,state)|
                !self.withdrawals.contains_key(*g) && matches!(state, Registration::Never|Registration::Active))
                .count()<registry::CAPACITY,
            Grant::Archive { custodian, .. } => {
                self.custodian_live(&custodian)
                    && active.filter(|g| matches!(g, Grant::Archive { custodian, .. } if self.custodian_live(custodian))).count() < 8
            }
        }
    }
}
pub(super) fn record(v: &Value, name: &str) -> Vec<u8> {
    bytes(&v["permissions"][name])
}
// Fixture selector only. Real references are computed in read after verification.
pub(super) fn reference(v: &Value, name: &str) -> HashBytes {
    let raw = record(v, name);
    assert!(matches!(raw[SIGNED_HEADER], 1 | 2));
    hash(&input("grant", &raw[..raw.len() - SIG]))
}
pub(super) fn sample<'a>(
    v: &Value,
    contact: &'a [u8],
    seq: usize,
    names: &[&str],
) -> Authority<'a> {
    let mut a = Authority::new(history::alice(contact, seq));
    for name in names {
        a.import(&record(v, name)).unwrap();
    }
    a
}
pub(super) fn statement(seed: u8, kind: u8, arg: &[u8]) -> Vec<u8> {
    let id = identity_id(&signing(seed));
    sign_test(
        seed,
        "permission",
        &[id.0.as_slice(), &[I3, kind], arg].concat(),
    )
}
#[test]
fn private_verification_precedes_all_body_decoding() {
    let v = fixtures();
    let raw = bytes(&v["contact"]);
    let h = history::alice(&raw, 1);
    for (name, size) in [("mac", 5360), ("linked", 4624), ("withdrawMac", 3407)] {
        let good = record(&v, name);
        assert_eq!(good.len(), size);
        assert!(read(&h, &good, || {}).is_some());
        for i in [0, 47, 48, 49, 50, size - SIG - 1, size - SIG, size - 1] {
            let mut bad = good.clone();
            bad[i] ^= 1;
            assert!(read(&h, &bad, || panic!("decoded unauthenticated bytes")).is_none());
        }
        for bad in [
            good[1..].to_vec(),
            good[..size - 1].to_vec(),
            [good.as_slice(), &[0]].concat(),
            sign_test(1, "history", &good[..size - SIG]),
        ] {
            assert!(read(&h, &bad, || panic!()).is_none());
        }
        assert!(history::replay(&history::append(&raw[..history::CREATED_END], &good)).is_none());
    }
    for (kind, arg) in [
        (0, &[0; 48][..]),
        (3, &h.heads[0]),
        (3, &[0; 49]),
        (4, &[0; 48]),
        (2, &[0; 50]),
        (1, &[1; 80]),
    ] {
        assert!(read(&h, &statement(1, kind, arg), || {}).is_none());
    }
}

#[test]
fn capacity_reserves_withdrawals_and_never_drops_negative_evidence() {
    let v = fixtures();
    let raw = bytes(&v["contact"]);
    let mut a = sample(&v, &raw, 1, &["mac"]);
    a.capacity = 1;
    assert!(!a.can_issue(&record(&v, "phone")));
    let revoked = record(&v, "withdrawMac");
    assert!(a.prepare(&revoked[..revoked.len() - SIG]));
    a.import(&revoked).unwrap();
    assert!(!a.prepare(&revoked[..revoked.len() - SIG]));
    let mut b = sample(&v, &raw, 1, &["phone"]);
    b.capacity = 1;
    assert!(b.import(&revoked).is_none());
    assert!(b.signer(&reference(&v, "phone"), CHAT).is_none());
    let mut c = sample(&v, &raw, 1, &["withdrawMac"]);
    c.capacity = 1;
    c.import(&record(&v, "mac")).unwrap();
    assert!(c.signer(&reference(&v, "mac"), DOCUMENT).is_none());
}

#[test]
fn early_private_denial_precedes_a_public_update() {
    let v = fixtures();
    let b = bytes(&v["contact"]);
    let mut current = sample(&v, &b, 1, &["mac", "linked", "withdrawMac", "recovery"]);
    let mut stale = sample(&v, &b, 1, &["mac", "linked"]);
    let g = reference(&v, "mac");
    let j = reference(&v, "linked");
    for n in [2, 3] {
        current.update(history::alice(&b, n)).unwrap();
        stale.update(history::alice(&b, n)).unwrap();
        assert_eq!(current.contact.pin, stale.contact.pin);
        assert!(stale.a2(&j).is_some() && stale.signer(&g, CHAT).is_some());
        assert!(current.a2(&j).is_none() && current.signer(&g, CHAT).is_none());
    }
    // Early private evidence can close a grant before the next public update.
    stale.import(&current.withdrawals[&g]).unwrap();
    assert!(stale.a2(&j).is_none() && stale.signer(&g, CHAT).is_none());
    assert!(stale.a2(&reference(&v, "recovery")).is_none());
    let competing = history::issue(&b[..history::CREATED_END], 1, 3, &[]);
    assert!(current
        .update(history::replay(&competing).unwrap())
        .is_none());
    assert!(current.a2(&reference(&v, "recovery")).is_none());
    current.update(history::alice(&b, 3)).unwrap();
    assert!(current.a2(&reference(&v, "recovery")).is_none());
}

#[test]
fn new_signature_on_the_same_prefix_never_creates_another_grant_or_reopens_it() {
    let v = fixtures();
    let b = bytes(&v["contact"]);
    let mut a = sample(&v, &b, 2, &[]);
    let mac = record(&v, "mac");
    let other = sign_test(1, "permission", &mac[..mac.len() - SIG]);
    assert_ne!(mac, other);
    let g = a.import(&mac).unwrap();
    assert_eq!(a.import(&other), Some(g));
    a.import(&record(&v, "withdrawMac")).unwrap();
    assert_eq!(a.import(&other), Some(g));
    assert_eq!(a.grants.len(), 1);
    assert_eq!(a.grants[&g].1, mac);
    assert!(a.signer(&g, CHAT).is_none());
}

#[test]
fn linked_recipient_requires_the_exact_custodian_and_its_own_approval() {
    let v = fixtures();
    let b = bytes(&v["bob"]);
    let mut a = sample(&v, &b, 1, &["bobArchive"]);
    let j = reference(&v, "bobArchive");
    let g = reference(&v, "bob");
    let selected_key = Wing::sk_to_pk(&wing(18)).to_bytes();
    // Pinned contact and independently compared recipient are supplied
    // separately from the sealed bytes and the transport.
    let permit = |a: &Authority, approval: Option<(history::Checkpoint, HashBytes, HashBytes)>| {
        approval == Some((a.contact.pin, j, g)) && a.a2(&j) == Some(selected_key.as_slice())
    };
    let checked = Some((a.contact.pin, j, g));
    assert!(!permit(&a, checked));
    assert!(a.import(&record(&v, "mac")).is_none());
    a.import(&record(&v, "bob")).unwrap();
    assert!(permit(&a, checked));
    assert!(!permit(&a, None));
    assert!(!permit(&a, Some((a.contact.pin, j, reference(&v, "mac")))));
    assert!(!permit(&a, Some((a.contact.pin, g, j))));
    a.import(&statement(14, 3, &g)).unwrap();
    assert!(!permit(&a, checked));
    assert!(a.signer(&g, CHAT).is_none());
}

#[test]
fn opaque_archive_and_withdrawal_sizes_are_unambiguous() {
    let v = fixtures();
    let b = bytes(&v["contact"]);
    let c = history::alice(&b, 1);
    for size in [0, 1, 1904, 1905] {
        let arg = [&[0xfe][..], &c.heads[0], &vec![77; size]].concat();
        let frame = statement(1, 2, &arg);
        assert_eq!(frame.len(), 3408 + size);
        let valid = matches!(size, 1 | 1904);
        assert_eq!(read(&c, &frame, || {}).is_some(), valid);
    }
    assert!(read(&c, &statement(1, 3, &[7; 47]), || panic!()).is_none());
    assert!(read(&c, &statement(1, 3, &[7; 49]), || {}).is_none());
}

#[test]
fn registry_work_is_reserved_before_replay_and_only_charges_new_pairs() {
    let v = fixtures();
    let b = bytes(&v["contact"]);
    let mut a = sample(&v, &b, 2, &[]);
    let mac = record(&v, "mac");
    let g = a.metered_import(&mac, |cost| cost == 2).unwrap();
    assert_eq!(a.metered_import(&mac, |_| panic!("duplicate")), Some(g));
    a.import(&record(&v, "phone")).unwrap();
    a.import(&record(&v, "linked")).unwrap();
    a.metered_update(history::alice(&b, 2), |_| panic!("identical"))
        .unwrap();
    a.metered_update(history::alice(&b, 1), |_| panic!("older"))
        .unwrap();
    a.metered_update(history::alice(&b, 3), |cost| cost == 2)
        .unwrap();
    assert!(a.signer(&g, CHAT).is_some());
    assert!(a
        .metered_update(history::alice(&b, 5), |cost| cost < 4)
        .is_none());
    assert_eq!(a.contact.pin.sequence, 3);
    assert!(a.signer(&g, CHAT).is_none()); // hold, not stale authorization
    let mut b_reader = sample(&v, &b, 4, &[]);
    assert!(b_reader.metered_import(&mac, |cost| cost < 4).is_none());
    assert!(b_reader.grants.is_empty());
    assert!(b_reader.registrations.is_empty());
}
