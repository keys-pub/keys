//! Local release policy with checked results from the MLS and contact readers.
//! A reservation survives a restart. A UI confirmation handle does not.
use super::*;
use crate::chat::Endpoint;
use std::collections::BTreeSet;

#[derive(Clone, Copy)]
struct Lifetime {
    start: u64,
    end: u64,
}

fn join_deadline(leaves: &[Option<Lifetime>], clock: Option<u64>) -> Option<u64> {
    let now = clock?;
    if !(2..=256).contains(&leaves.len()) {
        return None;
    }
    let mut deadline = None;
    // All lifetime-bearing leaves in the prospective result, including the target.
    // An updated path leaf has no lifetime.
    for l in leaves.iter().flatten() {
        if !(1..=604800).contains(&l.end.checked_sub(l.start)?) || now < l.start || now >= l.end {
            return None;
        }
        deadline = Some(l.end.min(deadline.unwrap_or(u64::MAX)));
    }
    deadline
}

#[test]
fn one_expired_incumbent_blocks_the_next_welcome_until_its_refresh() {
    let old = Some(Lifetime { start: 1, end: 101 });
    let new = Some(Lifetime {
        start: 80,
        end: 800,
    });
    let before = [None, old, new];
    assert_eq!(join_deadline(&before, Some(79)), None);
    assert_eq!(join_deadline(&before, Some(80)), Some(101));
    assert_eq!(join_deadline(&before, Some(101)), None);
    assert_eq!(join_deadline(&[None, None, new], Some(102)), Some(800));
    assert_eq!(join_deadline(&[None, None, new], Some(800)), None);
    assert_eq!(join_deadline(&before, None), None);
    for span in [0, 604800, 604801, 608400] {
        let end = 1 + span;
        assert_eq!(
            join_deadline(&[None, Some(Lifetime { start: 1, end })], Some(5)),
            (span == 604800).then_some(end)
        );
    }
    assert_eq!(
        join_deadline(&[None, Some(Lifetime { start: 10, end: 1 })], Some(5)),
        None
    );
}

// One typed offer binding plus immutable reservation facts. A message alone
// can never advance the local phase.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Reserved,
    Submitted,
    Installed(HashBytes),
    Closed,
}
#[derive(Clone)]
struct Handoff {
    binding: Vec<u8>,
    package: HashBytes,
    approved: Settings,
    phase: Phase,
    start: u64,
    deadline: u64,
}
impl Handoff {
    fn matches(
        &self,
        policy: &Settings,
        binding: &[u8],
        package: HashBytes,
        clock: Option<u64>,
        live: bool,
    ) -> bool {
        live && self.binding == binding
            && self.package == package
            && permits(policy, &self.approved)
            && clock.is_some_and(|t| self.start <= t && t < self.deadline)
    }
    fn submit(&mut self, valid: bool) -> bool {
        if !valid || self.phase != Phase::Reserved {
            return false;
        }
        self.phase = Phase::Submitted;
        true
    }
    fn cancel(&mut self) -> bool {
        if self.phase != Phase::Reserved {
            return false;
        }
        self.phase = Phase::Closed;
        true
    }
    fn resolve(&mut self, outcome: Option<HashBytes>) -> bool {
        if self.phase != Phase::Submitted {
            return false;
        }
        self.phase = outcome.map_or(Phase::Closed, Phase::Installed);
        true
    }
    // Input to the release gate. Does not authorize handoff.
    fn matches_install(&self, valid: bool, result: HashBytes) -> bool {
        valid && self.phase == Phase::Installed(result)
    }
}

#[test]
fn ordinary_and_repair_reservations_recheck_the_exact_same_facts() {
    let v = fixtures();
    let mut policy = Settings::new();
    let package = [7; 48];
    let release = [8; 48];
    for binding in [
        bytes(&v["invitations"][0]["binding"]),
        bytes(&v["repairs"][0]["binding"]),
        bytes(&v["repairs"][1]["binding"]),
    ] {
        assert_eq!(binding.len(), 82);
        let mut h = Handoff {
            binding: binding.clone(),
            package,
            approved: prepare(&policy, &[Chat(C2)]).unwrap(),
            phase: Phase::Reserved,
            start: 20,
            deadline: 80,
        };
        let ok = |h: &Handoff, p: &Settings| h.matches(p, &binding, package, Some(79), true);
        assert!(!h.matches_install(ok(&h, &policy), release));
        assert!(!h.matches(&policy, &binding, [8; 48], Some(79), true));
        assert!(!h.matches(&policy, &binding, package, Some(79), false));
        assert!(!h.matches(&policy, &binding[1..], package, Some(79), true));
        let mut abandoned = h.clone();
        assert!(abandoned.cancel());
        assert!(!abandoned.submit(true));
        assert!(h.submit(ok(&h, &policy)));
        let mut after_restart = h.clone();
        assert!(!after_restart.cancel() && !after_restart.submit(true));
        assert!(after_restart.resolve(None));
        assert!(!after_restart.matches_install(true, release));
        assert!(!h.matches_install(true, release));
        assert!(h.resolve(Some(release)));
        assert!(h.matches_install(ok(&h, &policy), release));
        assert!(!h.matches_install(ok(&h, &policy), [2; 48]));
        assert!(!h.matches(&policy, &binding, package, Some(80), true));
        assert!(!h.matches(&policy, &binding, package, Some(19), true));
        assert!(!h.matches(&policy, &binding, package, None, true));
        policy.entry(Dsa44).or_default().set_blocked(true);
        assert!(!h.matches_install(ok(&h, &policy), release));
        policy.entry(Dsa44).or_default().set_blocked(false);
        assert!(!h.matches_install(ok(&h, &policy), release));
    }
}

// Charge retained bytes once. Count deliveries in full. Sizes come from
// the provider after serialization and include TLS lengths and framing.
const MIB: usize = 1024 * 1024;
fn welcome_cost(
    reserved: &BTreeSet<Endpoint>,
    slots: &[(Endpoint, usize)],
    common: usize,
    other: usize,
) -> Option<(usize, usize)> {
    if !(1..=255).contains(&slots.len()) || common == 0 {
        return None;
    }
    let mut missing = reserved.clone();
    let mut stored = common.checked_add(other)?;
    let mut traffic = 0usize;
    for &(target, size) in slots {
        let full = common.checked_add(size)?;
        if size == 0 || !missing.remove(&target) || full > 16 * MIB {
            return None;
        }
        stored = stored.checked_add(size)?;
        traffic = traffic.checked_add(full)?;
    }
    (missing.is_empty() && stored <= 256 * MIB).then_some((stored, traffic))
}
#[test]
fn all_255_recipients_get_their_own_slot_and_one_common_tree() {
    let mut slots: Vec<_> = (1..=255u8)
        .map(|n| {
            (
                Endpoint {
                    owner: [n; 48],
                    grant: [n; 48],
                },
                1297usize,
            )
        })
        .collect();
    let targets = slots.iter().map(|p| p.0).collect();
    let common = 2_188_052;
    assert_eq!(
        welcome_cost(&targets, &slots, common, 0),
        Some((2_518_787, 558_283_995))
    );
    assert_eq!(
        welcome_cost(&targets, &slots, common, 3_139_266).unwrap().0,
        5_658_053
    );
    for bad in [256 * MIB, usize::MAX] {
        assert!(welcome_cost(&targets, &slots, common, bad).is_none());
    }
    assert!(welcome_cost(&targets, &slots[1..], common, 0).is_none());
    assert!(welcome_cost(&targets, &slots, 16 * MIB, 0).is_none());
    slots[0] = slots[1];
    assert!(welcome_cost(&targets, &slots, common, 0).is_none());
}

// Model restart at each durable boundary. The exact install operation
// survives a crash. No implementation may reconstruct it from a peer reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Join {
    group: HashBytes,
    package: HashBytes,
    welcome: HashBytes,
    result: [u8; 56],
    revision: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Journal {
    Reserved(Join),
    Prepared(Join), // same-ID old instance closed, before first provider use
    Spent(Join),
    CancelledAfterExpiry(Join), // certified unused and then durably cancelled
    Joined(Join),
}
#[derive(Debug, PartialEq, Eq)]
enum Storage {
    Unused,
    Consumed,
    ErasedUnused(Box<Join>), // exact protected erasure confirmation after cancellation
    Installed(Box<Join>),
    Unknown,
}
#[derive(Debug, PartialEq, Eq)]
enum Next {
    CloseAndPrepare,
    StageExact,
    Reconcile,
    CompleteOnce,
    AlreadyJoined,
    Hold,
}

fn resume(
    journal: Journal,
    actual: &Storage,
    wanted: Join,
    old_live: bool,
    permitted: bool,
) -> Next {
    use Journal::*;
    use Next::*;
    use Storage::*;
    let (Reserved(bound)
    | Prepared(bound)
    | Spent(bound)
    | CancelledAfterExpiry(bound)
    | Joined(bound)) = journal;
    if bound != wanted || !permitted || (old_live && !matches!(journal, Reserved(_))) {
        return Hold;
    }
    match (journal, actual) {
        (Reserved(_), Unused) => CloseAndPrepare,
        (Prepared(_), Unused) => StageExact,
        (Prepared(_) | Spent(_), Consumed) => Reconcile,
        (CancelledAfterExpiry(_), ErasedUnused(op)) if **op == wanted => Reconcile,
        (Prepared(_), Installed(confirmed)) if **confirmed == wanted => CompleteOnce,
        (Joined(_), Installed(confirmed)) if **confirmed == wanted => AlreadyJoined,
        _ => Hold,
    }
}

#[test]
fn interruption_never_reuses_a_spent_package_or_reopens_an_old_participation() {
    use Journal::*;
    use Next::*;
    use Storage::*;
    let op = Join {
        group: [1; 48],
        package: [2; 48],
        welcome: [3; 48],
        result: [4; 56],
        revision: 6,
    };
    for (journal, store, next) in [
        (Reserved(op), Unused, CloseAndPrepare),
        (Prepared(op), Unused, StageExact),
        (Prepared(op), Consumed, Reconcile),
        (Spent(op), Consumed, Reconcile),
        (Prepared(op), Installed(Box::new(op)), CompleteOnce),
        (Joined(op), Installed(Box::new(op)), AlreadyJoined),
    ] {
        assert_eq!(resume(journal, &store, op, false, true), next);
        assert_eq!(resume(journal, &store, op, false, false), Hold);
        assert_eq!(resume(journal, &Unknown, op, false, true), Hold);
        if journal != Reserved(op) {
            assert_eq!(resume(journal, &store, op, true, true), Hold);
        }
        for wrong in [
            Join {
                group: [0; 48],
                ..op
            },
            Join {
                welcome: [8; 48],
                ..op
            },
            Join {
                package: [7; 48],
                ..op
            },
            Join {
                result: [6; 56],
                ..op
            },
            Join { revision: 7, ..op },
        ] {
            assert_eq!(resume(journal, &store, wrong, false, true), Hold);
            assert_eq!(
                resume(journal, &Installed(Box::new(wrong)), op, false, true),
                Hold
            );
        }
    }
    for journal in [Spent(op), Joined(op)] {
        assert_eq!(resume(journal, &Unused, op, false, true), Hold);
    }
}

// Index only installed private handshakes. The provider supplies the original
// bytes and the contact reader supplies the endpoints continuous across a step.
#[derive(Clone)]
struct CachedStep {
    group: HashBytes,
    parent: [u8; 56],
    result: [u8; 56],
    eligible: BTreeSet<Endpoint>,
    proposal: Option<Vec<u8>>,
    commit: Vec<u8>,
}

fn catch_up(
    range: &[CachedStep],
    group: HashBytes,
    mut from: [u8; 56],
    tip: [u8; 56],
    requester: Endpoint,
    mut may_release: impl FnMut(Endpoint, &[u8]) -> bool,
) -> Option<Vec<&[u8]>> {
    if !(1..=1024).contains(&range.len()) {
        return None;
    }
    let mut parts = Vec::new();
    let mut size = 0usize;
    for step in range {
        if step.group != group
            || from != step.parent
            || from == tip
            || !step.eligible.contains(&requester)
        {
            return None;
        }
        for part in step.proposal.iter().chain([&step.commit]) {
            size = size.checked_add(part.len())?;
            if !(1..=16 * MIB).contains(&part.len()) || size > 256 * MIB {
                return None;
            }
            parts.push(part.as_slice());
        }
        from = step.result;
    }
    (from == tip && parts.iter().all(|p| may_release(requester, p))).then_some(parts)
}

#[test]
fn private_catch_up_needs_every_original_audience_and_a_current_route() {
    let device = Endpoint {
        owner: [1; 48],
        grant: [2; 48],
    };
    let sibling = Endpoint {
        grant: [3; 48],
        ..device
    };
    let step = |n| CachedStep {
        group: [9; 48],
        parent: [n; 56],
        result: [n + 1; 56],
        eligible: [device].into(),
        proposal: (n == 2).then_some(vec![22]),
        commit: vec![n],
    };
    let path = [step(1), step(2), step(3)];
    let permits = |e, _: &[u8]| e == device;
    let read = |r: &[CachedStep], e| catch_up(r, [9; 48], [1; 56], [4; 56], e, permits).is_some();
    assert_eq!(
        catch_up(&path, [9; 48], [1; 56], [4; 56], device, permits).unwrap(),
        [&[1][..], &[22], &[2], &[3]]
    );
    assert!(!read(&path[1..], device));
    assert!(!read(&path[..2], device));
    assert!(!read(&[step(1), step(3), step(2)], device));
    assert!(catch_up(&path, [8; 48], [1; 56], [4; 56], device, permits).is_none());
    assert!(catch_up(&path, [9; 48], [1; 56], [4; 56], sibling, |_, _| true).is_none());
    let mut interrupted = path.clone();
    interrupted[1].eligible.clear();
    assert!(!read(&interrupted, device));
    let mut allowed = 2;
    assert!(catch_up(&path, [9; 48], [1; 56], [4; 56], device, |_, _| {
        allowed -= 1;
        allowed >= 0
    })
    .is_none());
    assert_eq!(allowed, -1);
    assert!(!read(&vec![step(1); 1025], device));
}

// A sealed decision, produced only from a checked journal. The sponsor
// attests to its own exact installation on the independent handoff. Public
// evidence by itself cannot establish a remote provider's state.
#[derive(Clone, Copy)]
pub(crate) struct ClosedReplacement {
    group: HashBytes,
    requester: Endpoint,
    sponsor: Endpoint,
    exchange: [u8; 32],
    retired_package: HashBytes,
    result: [u8; 56],
}

impl ClosedReplacement {
    pub(crate) fn permits_fresh(
        &self,
        group: HashBytes,
        requester: Endpoint,
        sponsor: Endpoint,
        source: [u8; 56],
        exchange: [u8; 32],
        package: HashBytes,
    ) -> bool {
        self.group == group
            && self.requester == requester
            && self.sponsor == sponsor
            && self.result == source
            && self.exchange != exchange
            && self.retired_package != package
    }
}

struct Interruption {
    operation: Join,
    requester: Endpoint,
    sponsor: Endpoint,
    exchange: [u8; 32],
    journal: Journal,
    store: Storage,
    old_closed: bool,
    exclusive: bool,
    // Only set on a personally verified channel with an eligible sponsor
    // after comparing the exact result, audience, package and both grants.
    confirmed: Option<Join>,
}

impl Interruption {
    // Under exclusive custody, retire the exact still-unused package. A
    // durable cancellation must precede erasure. Neither licenses a retry.
    fn cancel_expired(&mut self, bound: Join, expires: u64, now: Option<u64>) -> bool {
        if bound != self.operation
            || self.journal != Journal::Prepared(bound)
            || !self.exclusive
            || !self.old_closed
            || self.store != Storage::Unused
            || now.is_none_or(|t| t < expires)
        {
            return false;
        }
        self.journal = Journal::CancelledAfterExpiry(bound);
        true
    }

    fn reconcile(&self) -> Option<ClosedReplacement> {
        let op = self.operation;
        if self.requester == self.sponsor
            || !self.exclusive
            || !self.old_closed
            || self.confirmed != Some(op)
            || !(self.journal == Journal::Spent(op)
                || self.journal == Journal::CancelledAfterExpiry(op))
            || resume(self.journal, &self.store, op, false, true) != Next::Reconcile
        {
            return None;
        }
        Some(ClosedReplacement {
            group: op.group,
            requester: self.requester,
            sponsor: self.sponsor,
            exchange: self.exchange,
            retired_package: op.package,
            result: op.result,
        })
    }
}

// Synthetic protected records shared with the replacement policy tests.
fn interrupted(
    group: HashBytes,
    requester: Endpoint,
    sponsor: Endpoint,
    result: [u8; 56],
) -> Interruption {
    let operation = Join {
        group,
        package: [7; 48],
        welcome: [8; 48],
        result,
        revision: 10,
    };
    Interruption {
        operation,
        requester,
        sponsor,
        exchange: [9; 32],
        journal: Journal::Spent(operation),
        store: Storage::Consumed,
        old_closed: true,
        exclusive: true,
        confirmed: Some(operation),
    }
}
pub(crate) fn checked_closure(
    group: HashBytes,
    requester: Endpoint,
    sponsor: Endpoint,
    result: [u8; 56],
    expired_unused: bool,
) -> ClosedReplacement {
    let mut i = interrupted(group, requester, sponsor, result);
    if expired_unused {
        cancel_and_erase(&mut i);
    }
    i.reconcile().unwrap()
}

#[test]
fn continuation_needs_positive_local_and_independent_installation_records() {
    let [a, _, b, _] = crate::chat::examples(&fixtures());
    for condition in 0..10 {
        let mut i = interrupted([1; 48], b, a, [2; 56]);
        match condition {
            0 => i.store = Storage::Unknown,
            1 => i.store = Storage::Unused,
            2 => i.store = Storage::Installed(Box::new(i.operation)),
            3 => i.journal = Journal::Joined(i.operation),
            4 => i.old_closed = false,
            5 => i.exclusive = false,
            6 => i.confirmed = None,
            7 => i.confirmed.as_mut().unwrap().package = [25; 48],
            8 => i.confirmed.as_mut().unwrap().result = [26; 56],
            _ => {
                i.journal = Journal::Spent(Join {
                    revision: 9,
                    ..i.operation
                })
            }
        }
        assert!(i.reconcile().is_none());
    }
}

#[test]
fn expiry_alone_never_permits_a_fresh_operation() {
    let [a, _, b, _] = crate::chat::examples(&fixtures());
    let mut i = interrupted([1; 48], b, a, [2; 56]);
    i.journal = Journal::Prepared(i.operation);
    i.store = Storage::Unused;
    let before = resume(i.journal, &i.store, i.operation, false, true);
    assert_eq!(before, Next::StageExact);
    let expired = resume(i.journal, &i.store, i.operation, false, false);
    assert_eq!(expired, Next::Hold);
    let resolved = i.reconcile().is_some();
    assert!(!resolved);
    // The ordinary consumed case remains distinct. Uncertain use is always held.
    i.store = Storage::Unknown;
    assert!(i.reconcile().is_none());
    i.store = Storage::Consumed;
    i.journal = Journal::Spent(i.operation);
    assert!(i.reconcile().is_some());
}

#[test]
fn paused_direct_deadlines() {
    let expired = Some(Lifetime { start: 11, end: 70 });
    let refreshed = Some(Lifetime {
        start: 66,
        end: 180,
    });
    let new_founder = Some(Lifetime {
        start: 72,
        end: 190,
    });
    // Adding the returning owner would carry the expired sibling forward.
    assert_eq!(join_deadline(&[None, expired, new_founder], Some(75)), None);
    assert_eq!(join_deadline(&[None, refreshed], Some(75)), Some(180));
    assert_eq!(
        join_deadline(&[None, refreshed, new_founder], Some(75)),
        Some(180)
    );
}

// Hypothetical durable statements are inputs to this test. The test cannot
// establish erasure, storage freshness, consent or noninstallation in real life.
fn retired(requester: Endpoint, sponsor: Endpoint) -> Interruption {
    let mut i = interrupted([1; 48], requester, sponsor, [2; 56]);
    cancel_and_erase(&mut i);
    i
}
#[test]
fn two_distinct_terminal_reasons_one_reconciliation() {
    let [a, _, b, _] = crate::chat::examples(&fixtures());
    let checked = retired(b, a);
    let next = checked.reconcile().unwrap();
    let op = checked.operation;
    assert!(next.permits_fresh(op.group, b, a, op.result, [12; 32], [13; 48]));
    assert!(!next.permits_fresh(op.group, b, a, op.result, checked.exchange, [13; 48]));
    assert!(!next.permits_fresh(op.group, b, a, op.result, [12; 32], op.package));
    assert!(!next.permits_fresh(op.group, b, a, [1; 56], [12; 32], [13; 48]));
    assert_eq!(
        resume(checked.journal, &checked.store, op, true, true),
        Next::Hold
    );
    assert_eq!(
        resume(checked.journal, &checked.store, op, false, false),
        Next::Hold
    );
    let stale = Join {
        revision: op.revision - 1,
        ..op
    };
    for choice in 0..12 {
        let mut i = retired(b, a);
        match choice {
            0 => i.old_closed = false,
            1 => i.exclusive = false,
            2 => i.confirmed = None,
            3 => i.confirmed = Some(stale),
            4 => i.journal = Journal::Prepared(op),
            5 => i.journal = Journal::Spent(op),
            6 => i.journal = Journal::CancelledAfterExpiry(stale),
            7 => i.store = Storage::ErasedUnused(Box::new(stale)),
            8 => i.store = Storage::Unused,
            9 => i.store = Storage::Unknown,
            10 => i.store = Storage::Consumed,
            _ => i.store = Storage::Installed(Box::new(op)),
        }
        assert!(i.reconcile().is_none());
    }
}

fn cancel_and_erase(i: &mut Interruption) {
    i.journal = Journal::Prepared(i.operation);
    i.store = Storage::Unused;
    assert!(i.cancel_expired(i.operation, 100, Some(100)));
    // Simulate a restart before the protected store confirms erasure.
    assert!(i.reconcile().is_none());
    assert_eq!(
        resume(i.journal, &i.store, i.operation, false, true),
        Next::Hold
    );
    i.store = Storage::ErasedUnused(Box::new(i.operation));
}

#[test]
fn cancellation_needs_proof_for_the_exact_closed_operation() {
    let [a, _, b, _] = crate::chat::examples(&fixtures());
    for case in 0..10 {
        let mut i = interrupted([1; 48], b, a, [2; 56]);
        i.journal = Journal::Prepared(i.operation);
        i.store = Storage::Unused;
        let mut bound = i.operation;
        let mut now = Some(101);
        match case {
            0 => i.old_closed = false,
            1 => i.exclusive = false,
            2 => i.store = Storage::Unknown,
            3 => i.store = Storage::Installed(Box::new(bound)),
            4 => i.store = Storage::Consumed,
            5 => now = None,
            6 => now = Some(99),
            7 => bound.revision -= 1,
            8 => bound.package = [1; 48],
            _ => i.journal = Journal::Reserved(bound),
        }
        assert!(!i.cancel_expired(bound, 100, now));
        assert!(i.reconcile().is_none());
    }
}
