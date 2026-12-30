//! C2 policy model over authenticated group inputs. Contents stand in for
//! distinct provider-verified transitions. No network, clocks or MLS secrets.
use super::{
    chat::{valid_roster, Endpoint as E},
    HashBytes as Id, HASH_LEN,
};
use std::collections::BTreeSet;

#[path = "reconnect.rs"]
mod reconnect;
#[path = "retention.rs"]
mod retention;

const fn e(person: u8, grant: u8) -> E {
    E {
        owner: [person; 48],
        grant: [grant; 48],
    }
}
const AM: E = e(1, 11);
const AP: E = e(1, 12);
const BOB: E = e(2, 13);
const CAROL: E = e(3, 14);
const C2ND: E = e(3, 15);
const DAN: E = e(4, 16);
const EVE: E = e(5, 17);
const ADMINS: [Id; 2] = [AM.owner, BOB.owner];
const MEMBERS: [E; 6] = [AM, AP, BOB, CAROL, C2ND, DAN];
const BASE: Parent = Parent {
    // Hash of the test group's C2 policy, checked when reconstructing offers.
    group: [
        220, 217, 102, 35, 228, 27, 2, 43, 2, 240, 234, 119, 229, 89, 3, 34, 129, 49, 182, 66, 225,
        9, 48, 224, 104, 95, 210, 108, 166, 16, 69, 209, 173, 98, 122, 87, 236, 220, 24, 89, 66,
        177, 103, 92, 148, 71, 72, 237,
    ],
    epoch: 7,
    transcript: [6; 48],
};
type Roster = BTreeSet<E>;
fn initial() -> Roster {
    MEMBERS.into_iter().collect()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
struct Parent {
    group: Id,
    epoch: u64,
    transcript: Id,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Change {
    // Canonical owner set derived from the authenticated parent indices.
    // Static slices are used only for these fixed, provider-checked fixtures.
    Evict(&'static [Id]),
    Prune(&'static [E]),
    Add(E),
    Refresh,
    Repair(&'static [E]),
}
use Change::*;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct Candidate {
    parent: Parent,
    author: E,
    change: Change,
    content: Id,
}
const fn change(parent: Parent, author: E, change: Change, label: u8) -> Candidate {
    Candidate {
        parent,
        author,
        change,
        content: [label; HASH_LEN],
    }
}
const REMOVE: Candidate = change(BASE, AM, Evict(&[CAROL.owner]), 7);
const ADD: Candidate = change(BASE, BOB, Add(EVE), 8);

impl Change {
    fn destinations(&self) -> &[E] {
        match self {
            Add(e) => std::slice::from_ref(e),
            Repair(many) => many,
            _ => &[],
        }
    }
}
impl Candidate {
    fn rank(&self) -> (u8, E) {
        let priority = match self.change {
            Evict(_) => 1,
            Prune(_) => 2,
            Add(_) => 3,
            Refresh | Repair(_) => 4,
        };
        (priority, self.author)
    }

    // An Evict covers every device of every targeted owner. A Prune needs independent evidence.
    // Admission, repair consent and crypto are checked before this policy layer.
    fn apply(&self, roster: &Roster, admins: &[Id], revoked: &Roster) -> Option<Roster> {
        if !(1..=8).contains(&admins.len())
            || !admins.is_sorted_by(|a, b| a < b)
            || !roster.contains(&self.author)
            || revoked.contains(&self.author)
        {
            return None;
        }
        let admin = admins.contains(&self.author.owner);
        let mut next = roster.clone();
        match self.change {
            Evict(owners)
                if admin
                    && !owners.is_empty()
                    && owners.len() <= roster.len()
                    && owners.is_sorted_by(|a, b| a < b)
                    && !owners.contains(&self.author.owner)
                    && owners.iter().all(|i| roster.iter().any(|e| e.owner == *i)) =>
            {
                next.retain(|x| owners.binary_search(&x.owner).is_err());
            }
            Prune(es)
                if self.valid_targets(roster, es) && es.iter().all(|e| revoked.contains(e)) =>
            {
                next.retain(|e| es.binary_search(e).is_err());
            }
            Add(e)
                if (admin || self.author.owner == e.owner)
                    && roster
                        .iter()
                        .any(|x| admins.contains(&x.owner) && !revoked.contains(x))
                    && !revoked.contains(&e)
                    && next.insert(e) => {}
            Repair(es)
                if self.valid_targets(roster, es) && es.iter().all(|e| !revoked.contains(e)) => {}
            Refresh => {}
            _ => return None,
        }
        valid_roster(&next.iter().copied().collect::<Vec<_>>()).then_some(next)
    }

    fn valid_targets(&self, roster: &Roster, es: &[E]) -> bool {
        !es.is_empty()
            && es.len() < roster.len()
            && es.is_sorted_by(|a, b| a < b)
            && es.iter().all(|e| *e != self.author && roster.contains(e))
    }

    fn matches_removes(&self, roster: &Roster, removed: &[E], verified: &Roster) -> bool {
        if !matches!(self.change, Evict(_) | Prune(_)) {
            return false;
        }
        let Some(next) = self.apply(roster, &ADMINS, verified) else {
            return false;
        };
        let expected: Roster = roster.difference(&next).copied().collect();
        expected.len() == removed.len() && expected == removed.iter().copied().collect()
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Decision {
    Pending,
    Closed,
    Suspend,
    Removed,
    Install {
        selected: Box<Candidate>,
        // A withheld destination is work for the final gate, never permission.
        held_welcomes: Roster,
        unresolved_removal: bool,
    },
}

// A durable disposition for one exact signed draft. An empty outbox alone
// establishes none of these facts. Unknown exposure uses ordinary selection.
#[derive(Clone, Copy)]
struct PrivateDraft {
    signed: Candidate,
    exclusive: bool,
    never_handed_off: bool,
    never_installed: bool,
    every_route_cancelled: bool,
}

struct Round {
    // Exact provider-authenticated Evicts, retained even after losing a round.
    removals: Vec<Candidate>,
    parent: Parent,
    roster: Roster,
    revoked: Roster,
    local: E,
    candidates: Vec<Candidate>,
    signed: Option<Candidate>,
    suspended: bool,
    closed: bool,
}
impl Round {
    fn new(local: E) -> Self {
        Self {
            parent: BASE,
            roster: initial(),
            revoked: Roster::new(),
            local,
            candidates: vec![],
            removals: vec![],
            signed: None,
            suspended: false,
            closed: false,
        }
    }
    // A local signature consumes the parent slot, even after cancellation.
    fn record_signature(&mut self, c: Candidate) -> bool {
        if c.author != self.local
            || c.parent != self.parent
            || self.signed.is_some()
            || self.closed
            || self.suspended
        {
            return false;
        }
        self.signed = Some(c);
        self.observe(c);
        true
    }

    fn yield_private_refresh(&mut self, draft: PrivateDraft, installed: Candidate) -> bool {
        if self.closed
            || self.suspended
            || self.signed != Some(draft.signed)
            || !draft.exclusive
            || !draft.never_handed_off
            || !draft.never_installed
            || !draft.every_route_cancelled
            || draft.signed.change != Refresh
            || installed.change != Refresh
            || installed.author == self.local
            || self.candidates.len() != 2
            || !self.candidates.contains(&draft.signed)
            || !self.candidates.contains(&installed)
            || !self.revoked.is_disjoint(&self.roster)
        {
            return false;
        }
        self.candidates.retain(|c| *c != draft.signed);
        true
    }

    fn observe(&mut self, item: Candidate) {
        if self.closed
            || self.suspended
            || self.parent != item.parent
            || item.apply(&self.roster, &ADMINS, &self.revoked).is_none()
        {
            return;
        }
        if self.local == item.author && self.signed.is_some_and(|c| c != item) {
            self.suspended = true;
            return;
        }
        if let Some(prior) = self.candidates.iter().find(|c| c.author == item.author) {
            self.suspended = *prior != item;
        } else {
            self.candidates.push(item);
        }
    }
    fn finish(&mut self, complete: bool) -> Decision {
        if self.suspended {
            return Decision::Suspend;
        }
        if self.closed {
            return Decision::Closed;
        }
        if !complete || self.candidates.is_empty() {
            return Decision::Pending;
        }
        // A withdrawal may have arrived during preparation.
        if self
            .candidates
            .iter()
            .any(|c| c.apply(&self.roster, &ADMINS, &self.revoked).is_none())
        {
            return Decision::Suspend;
        }
        let winner = *self.candidates.iter().min_by_key(|c| c.rank()).unwrap();
        let next = winner.apply(&self.roster, &ADMINS, &self.revoked).unwrap();
        let unresolved_removal = !self.revoked.is_disjoint(&next)
            || self
                .candidates
                .iter()
                .any(|c| matches!(c.change,Evict(owners) if next.iter().any(|e|owners.contains(&e.owner))));
        self.removals.extend(
            self.candidates
                .iter()
                .copied()
                .filter(|c| matches!(c.change, Evict(_))),
        );
        self.closed = true;
        self.candidates.clear();
        if !next.contains(&self.local) || self.revoked.contains(&self.local) {
            return Decision::Removed;
        }
        Decision::Install {
            selected: Box::new(winner),
            held_welcomes: if winner.author == self.local {
                winner.change.destinations().iter().copied().collect()
            } else {
                Roster::new()
            },
            unresolved_removal,
        }
    }
}

#[test]
fn any_current_administrator_can_act_while_the_others_are_offline() {
    let admins: [Id; 8] = std::array::from_fn(|i| [i as u8; 48]);
    for mask in 1u16..=255 {
        let roster: Roster = (0..8)
            .filter(|i| mask & (1 << i) != 0)
            .map(|i| e(i, i))
            .collect();
        for i in 0..8 {
            let author = e(i, i);
            assert_eq!(
                change(BASE, author, Add(e(99, 99)), 7)
                    .apply(&roster, &admins, &Roster::new())
                    .is_some(),
                roster.contains(&author)
            );
        }
    }
    let mut r = Round::new(BOB);
    r.observe(ADD);
    r.observe(ADD);
    assert_eq!(r.finish(false), Decision::Pending);
    assert_eq!(
        r.finish(true),
        Decision::Install {
            selected: Box::new(ADD),
            held_welcomes: Roster::from([EVE]),
            unresolved_removal: false
        }
    );
    assert_eq!(r.finish(true), Decision::Closed);
}

#[test]
fn a_person_removal_covers_all_siblings_in_one_change() {
    assert!(REMOVE.matches_removes(&initial(), &[CAROL, C2ND], &Roster::new()));
    for invalid in [
        vec![CAROL],
        vec![C2ND],
        vec![CAROL, CAROL],
        vec![CAROL, C2ND, BOB],
    ] {
        assert!(!REMOVE.matches_removes(&initial(), &invalid, &Roster::new()));
    }
    for local in [CAROL, C2ND] {
        let mut r = Round::new(local);
        r.observe(REMOVE);
        assert_eq!(r.finish(true), Decision::Removed);
    }
}

#[test]
fn a_non_admin_can_only_prune_proven_withdrawals() {
    let revoked = Roster::from([AM]);
    let prune = change(BASE, CAROL, Prune(&[AM]), 11);
    assert!(!prune.matches_removes(&initial(), &[AM], &Roster::new()));
    assert!(prune.matches_removes(&initial(), &[AM], &revoked));
    assert!(!prune.matches_removes(&initial(), &[AM, AP], &revoked));
    let after = prune.apply(&initial(), &ADMINS, &revoked).unwrap();
    assert!(after.contains(&AP) && !after.contains(&AM));
    for op in [Evict(&[AM.owner]), Add(EVE), Prune(&[AP]), Repair(&[AM])] {
        assert!(change(BASE, CAROL, op, 10)
            .apply(&initial(), &ADMINS, &revoked)
            .is_none());
    }
    assert!(change(BASE, CAROL, Refresh, 9)
        .apply(&initial(), &ADMINS, &revoked)
        .is_some());
}

#[test]
fn withdrawing_the_last_administrator_permits_pruning_but_stops_admission() {
    let before = Roster::from([BOB, CAROL, DAN]);
    let withdrawn = Roster::from([BOB]);
    let after = change(BASE, CAROL, Prune(&[BOB]), 12)
        .apply(&before, &ADMINS, &withdrawn)
        .unwrap();
    assert_eq!(after, Roster::from([CAROL, DAN]));
    for roster in [&before, &after] {
        assert!(change(BASE, CAROL, Add(C2ND), 14)
            .apply(roster, &ADMINS, &withdrawn)
            .is_none());
    }
}

#[test]
fn every_pending_removal_blocks_old_audience_releases() {
    let mut r = Round::new(BOB);
    r.observe(ADD);
    r.revoked.insert(AM);
    assert_eq!(
        r.finish(true),
        Decision::Install {
            selected: Box::new(ADD),
            held_welcomes: Roster::from([EVE]),
            unresolved_removal: true
        }
    );
    let mut r = Round::new(BOB);
    r.observe(ADD);
    r.revoked.insert(BOB);
    assert_eq!(r.finish(true), Decision::Suspend);
}

#[test]
fn exact_parent_and_author_required() {
    let mut r = Round::new(BOB);
    for candidate in [
        change(BASE, EVE, Refresh, 0),
        change(BASE, AM, Evict(&[AM.owner]), 0),
        change(BASE, CAROL, Add(EVE), 0),
        change(BASE, BOB, Repair(&[BOB]), 0),
        change(Parent { epoch: 8, ..BASE }, AM, Refresh, 0),
        change(
            Parent {
                transcript: [0; 48],
                ..BASE
            },
            AM,
            Refresh,
            0,
        ),
        change(
            Parent {
                group: [0; 48],
                ..BASE
            },
            AM,
            Refresh,
            0,
        ),
    ] {
        r.observe(candidate)
    }
    assert_eq!(r.finish(true), Decision::Pending);
}

#[test]
fn a_losing_add_never_releases_its_welcome() {
    for batch in [[REMOVE, ADD], [ADD, REMOVE]] {
        let mut r = Round::new(BOB);
        for c in batch {
            r.observe(c)
        }
        assert_eq!(
            r.finish(true),
            Decision::Install {
                selected: Box::new(REMOVE),
                held_welcomes: Roster::new(),
                unresolved_removal: false
            }
        );
    }
}

#[test]
fn tied_sibling_devices_are_different_authors() {
    let sibling = change(BASE, AP, Evict(&[DAN.owner]), 9);
    for batch in [[REMOVE, sibling], [sibling, REMOVE]] {
        let mut r = Round::new(BOB);
        for c in batch {
            r.observe(c)
        }
        assert_eq!(
            r.finish(true),
            Decision::Install {
                selected: Box::new(REMOVE),
                held_welcomes: Roster::new(),
                unresolved_removal: true
            }
        );
    }
    let mut later = AM;
    later.grant[47] += 1;
    assert!(REMOVE.rank() < change(BASE, later, Evict(&[DAN.owner]), 9).rank());
}

#[test]
fn duplicate_is_harmless_but_distinct_commits_from_one_device_suspend() {
    let mut r = Round::new(BOB);
    r.observe(REMOVE);
    r.observe(REMOVE);
    assert_eq!(r.candidates.len(), 1);
    r.observe(Candidate {
        content: [99; 48],
        ..REMOVE
    });
    assert_eq!(r.finish(true), Decision::Suspend);
}

#[test]
fn a_late_message_cannot_rewind_an_installed_state() {
    let mut r = Round::new(BOB);
    r.observe(ADD);
    assert!(matches!(
        r.finish(true),
        Decision::Install { selected, .. } if *selected == ADD
    ));
    r.observe(REMOVE);
    assert_eq!(r.finish(true), Decision::Closed);
}

#[test]
fn the_same_transcript_with_different_authenticators_needs_investigation() {
    let mut review = Review::Hold;
    let theirs = Display {
        group: BASE.group,
        epoch: 8,
        transcript: [9; HASH_LEN],
        authenticator: [11; HASH_LEN],
    };
    let ours = Display {
        authenticator: [12; HASH_LEN],
        ..theirs
    };
    review.compare(ours, theirs);
    assert_eq!(review, Review::Frozen);
    review.compare(ours, ours);
    assert_eq!(review, Review::Frozen);
}

// Inputs come from an independent comparison of two trusted current displays.
// Never accept a transport hint or a stale packet as an authenticated observation.
#[derive(Clone, Copy)]
struct Display {
    group: Id,
    epoch: u64,
    transcript: Id,
    authenticator: Id,
}

#[derive(Debug, PartialEq, Eq)]
enum Review {
    Hold,
    ComparePaths,
    Matched,
    Frozen,
}

impl Review {
    fn compare(&mut self, local: Display, peer: Display) {
        if *self != Self::Frozen {
            *self = if local.group != peer.group {
                Self::Hold
            } else if local.epoch != peer.epoch || local.transcript != peer.transcript {
                Self::ComparePaths
            } else if local.authenticator == peer.authenticator {
                Self::Matched
            } else {
                Self::Frozen
            };
        }
    }
}

#[test]
fn compare_only_matching_group_and_epoch_after_catch_up() {
    let current = Display {
        group: BASE.group,
        epoch: 8,
        transcript: [9; HASH_LEN],
        authenticator: [12; HASH_LEN],
    };
    let mut review = Review::Hold;
    review.compare(
        current,
        Display {
            group: [0; HASH_LEN],
            ..current
        },
    );
    assert_eq!(review, Review::Hold);
    review.compare(
        current,
        Display {
            epoch: 7,
            authenticator: [13; HASH_LEN],
            ..current
        },
    );
    assert_eq!(review, Review::ComparePaths);
    review.compare(
        current,
        Display {
            transcript: [14; HASH_LEN],
            ..current
        },
    );
    assert_eq!(review, Review::ComparePaths);
    review.compare(current, current);
    assert_eq!(review, Review::Matched);
}

#[test]
fn prune_and_repair_check_the_complete_target_set() {
    let revoked = Roster::from([CAROL, C2ND]);
    let prune = change(BASE, BOB, Prune(&[CAROL, C2ND]), 216);
    assert!(prune.matches_removes(&initial(), &[C2ND, CAROL], &revoked));
    for bad in [
        &[CAROL][..],
        &[C2ND, C2ND],
        &[AM, CAROL],
        &[AM, C2ND, CAROL],
    ] {
        assert!(!prune.matches_removes(&initial(), bad, &revoked));
    }
    assert!(!prune.matches_removes(&initial(), &[CAROL, C2ND], &Roster::from([CAROL])));
    for targets in [&[][..], &[BOB], &[C2ND, CAROL], &[CAROL, CAROL], &[EVE]] {
        for action in [Prune(targets), Repair(targets)] {
            assert!(change(BASE, BOB, action, 218)
                .apply(&initial(), &ADMINS, &revoked)
                .is_none());
        }
    }
    let repair = change(BASE, BOB, Repair(&[CAROL, C2ND]), 219);
    assert!(repair.apply(&initial(), &ADMINS, &revoked).is_none());
    assert_eq!(
        repair.apply(&initial(), &ADMINS, &Roster::new()),
        Some(initial())
    );
}

#[test]
fn only_provably_private_refresh_yields_and_the_signing_slot_stays_closed() {
    let a = change(BASE, AM, Refresh, 201);
    let b = change(BASE, BOB, Refresh, 202);
    let private = PrivateDraft {
        signed: a,
        exclusive: true,
        never_handed_off: true,
        never_installed: true,
        every_route_cancelled: true,
    };
    for case in 0..=6 {
        let mut r = Round::new(AM);
        assert!(r.record_signature(a));
        r.observe(b);
        let mut record = private;
        match case {
            0 => record.exclusive = false,
            1 => record.never_handed_off = false,
            2 => record.never_installed = false,
            3 => record.every_route_cancelled = false,
            4 => record.signed = b,
            5 => r.observe(change(BASE, AP, Refresh, 205)),
            _ => (),
        }
        let yielded = r.yield_private_refresh(record, b);
        assert_eq!(yielded, case == 6);
        assert!(!r.record_signature(change(BASE, AM, Refresh, 204)));
        let Decision::Install { selected, .. } = r.finish(true) else {
            panic!()
        };
        assert_eq!(*selected, if yielded { b } else { a });
    }
    let mut r = Round::new(AM);
    r.record_signature(REMOVE);
    r.observe(b);
    assert!(!r.yield_private_refresh(
        PrivateDraft {
            signed: REMOVE,
            ..private
        },
        b
    ));
    assert!(matches!(r.finish(true), Decision::Install {selected, ..} if *selected==REMOVE));
    assert_eq!(r.removals, [REMOVE]);
}
