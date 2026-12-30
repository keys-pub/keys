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

// The complete typed binding stands for the verified offer or verified repair
// record plus reservation facts. No network message sets this phase.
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
    fn release(&self, valid: bool, result: HashBytes) -> bool {
        valid && self.phase == Phase::Installed(result)
    }
}

#[test]
fn ordinary_and_repair_reservations_recheck_the_exact_same_facts() {
    let v = fixtures();
    let mut policy = Settings::new();
    let package = [7; 48];
    let release = [8; 48];
    for binding in [bytes(&v["invitations"][0]["offer"]), bytes(&v["repair"])] {
        let mut h = Handoff {
            binding: binding.clone(),
            package,
            approved: prepare(&policy, &[Chat(C2)]).unwrap(),
            phase: Phase::Reserved,
            start: 20,
            deadline: 80,
        };
        let ok = |h: &Handoff, p: &Settings| h.matches(p, &binding, package, Some(79), true);
        assert!(!h.release(ok(&h, &policy), release));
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
        assert!(!after_restart.release(true, release));
        assert!(!h.release(true, release));
        assert!(h.resolve(Some(release)));
        assert!(h.release(ok(&h, &policy), release));
        assert!(!h.release(ok(&h, &policy), [2; 48]));
        assert!(!h.matches(&policy, &binding, package, Some(80), true));
        assert!(!h.matches(&policy, &binding, package, Some(19), true));
        assert!(!h.matches(&policy, &binding, package, None, true));
        policy.entry(Dsa44).or_default().set_blocked(true);
        assert!(!h.release(ok(&h, &policy), release));
        policy.entry(Dsa44).or_default().set_blocked(false);
        assert!(!h.release(ok(&h, &policy), release));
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
    let common = 2_188_566;
    assert_eq!(
        welcome_cost(&targets, &slots, common, 0),
        Some((2_519_301, 558_415_065))
    );
    assert_eq!(
        welcome_cost(&targets, &slots, common, 3_139_778).unwrap().0,
        5_659_079
    );
    for bad in [256 * MIB, usize::MAX] {
        assert!(welcome_cost(&targets, &slots, common, bad).is_none());
    }
    assert!(welcome_cost(&targets, &slots[1..], common, 0).is_none());
    assert!(welcome_cost(&targets, &slots, 16 * MIB, 0).is_none());
    slots[0] = slots[1];
    assert!(welcome_cost(&targets, &slots, common, 0).is_none());
}
