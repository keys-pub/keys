//! Application policy over provider-authenticated candidates. No MLS keys or clock I/O.
use super::{HashBytes as Id, HASH_LEN};

pub(super) fn can_commit(admins: &[Id], members: &[Id], author: Id) -> bool {
    (1..=8).contains(&admins.len())
        && admins.is_sorted_by(|a, b| a < b)
        && admins.contains(&author)
        && members.contains(&author)
}

const WINDOW_MS: u64 = 2_000;
const ALICE: Id = [1; HASH_LEN];
const BOB: Id = [2; HASH_LEN];
const CAROL: Id = [3; HASH_LEN];
const DAN: Id = [4; HASH_LEN];
const ADMINS: [Id; 2] = [ALICE, BOB];
const MEMBERS: [Id; 3] = [ALICE, BOB, CAROL];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Parent {
    group: Id,
    epoch: u64,
    transcript: Id,
}

const BASE: Parent = Parent {
    group: [5; HASH_LEN],
    epoch: 7,
    transcript: [6; HASH_LEN],
};

// Examples use a single target per membership change. Targets never break ties.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Change {
    Remove(Id),
    Add(Id),
    Refresh,
}
use Change::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Candidate {
    parent: Parent,
    author: Id,
    change: Change,
    // Distinguishes authenticated content even when the intended effect is the same.
    content: Id,
}

impl Candidate {
    fn rank(&self) -> (u8, Id) {
        let priority = match self.change {
            Remove(_) => 1,
            Add(_) => 2,
            Refresh => 3,
        };
        (priority, self.author)
    }
}

const REMOVE: Candidate = Candidate {
    parent: BASE,
    author: ALICE,
    change: Remove(CAROL),
    content: [7; HASH_LEN],
};
const ADD: Candidate = Candidate {
    parent: BASE,
    author: BOB,
    change: Add(DAN),
    content: [8; HASH_LEN],
};

#[derive(Debug, PartialEq, Eq)]
enum Decision {
    Pending,
    Closed,
    Suspend,
    Removed,
    Install {
        winner: Id,
        release_welcome: bool,
        unresolved_removal: bool,
    },
}

// One decision for one authenticated parent. Candidate generation and transport
// cannot install anything. The caller supplies a monotonic local arrival time.
struct Round<'a> {
    parent: Parent,
    admins: &'a [Id],
    members: &'a [Id],
    local: Id,
    deadline: Option<u64>,
    candidates: Vec<Candidate>,
    suspended: bool,
    closed: bool,
}

impl<'a> Round<'a> {
    fn new(parent: Parent, admins: &'a [Id], members: &'a [Id], local: Id) -> Self {
        Self {
            parent,
            admins,
            members,
            local,
            deadline: None,
            candidates: Vec::new(),
            suspended: false,
            closed: false,
        }
    }

    // Only after authentication and proposal/shape checks. A single file import
    // batch uses one arrival time. Late ciphertext alone cannot prove a fork.
    fn observe(&mut self, at: u64, item: Candidate) {
        if self.closed
            || self.suspended
            || self.parent != item.parent
            || !can_commit(self.admins, self.members, item.author)
        {
            return;
        }
        if let Some(previous) = self.candidates.iter().find(|c| c.author == item.author) {
            self.suspended = *previous != item;
            return;
        }
        if self.deadline.is_none() {
            let single = self
                .admins
                .iter()
                .filter(|id| self.members.contains(id))
                .count()
                == 1;
            self.deadline = at.checked_add(if single { 0 } else { WINDOW_MS });
            if self.deadline.is_none() {
                self.suspended = true;
                return;
            }
        }
        self.candidates.push(item);
    }

    // The deadline is a minimum. Include all checked candidates until the decision.
    // Install represents the single durable transaction. No retry releases a
    // second Welcome. Real storage, erasure and verification are release gates.
    fn finish(&mut self, now: u64, complete: bool) -> Decision {
        if self.suspended {
            return Decision::Suspend;
        }
        if self.closed {
            return Decision::Closed;
        }
        if !complete || self.deadline.is_none_or(|end| now < end) {
            return Decision::Pending;
        }
        let winner = *self.candidates.iter().min_by_key(|c| c.rank()).unwrap();
        let unresolved_removal = self
            .candidates
            .iter()
            .any(|c| matches!(c.change, Remove(_)) && c.change != winner.change);
        self.closed = true;
        self.candidates.clear();
        if winner.change == Remove(self.local) {
            return Decision::Removed;
        }
        Decision::Install {
            winner: winner.author,
            release_welcome: winner.author == self.local && matches!(winner.change, Add(_)),
            unresolved_removal,
        }
    }
}

#[test]
fn any_current_admin_may_act_while_the_others_are_offline() {
    let admins: [Id; 8] = std::array::from_fn(|i| [i as u8; HASH_LEN]);
    for mask in 1u16..=255 {
        let members: Vec<_> = admins
            .iter()
            .copied()
            .enumerate()
            .filter(|(i, _)| mask & (1 << i) != 0)
            .map(|(_, id)| id)
            .rev()
            .collect();
        for author in admins {
            assert_eq!(
                can_commit(&admins, &members, author),
                members.contains(&author)
            );
        }
    }
    assert!(!can_commit(&[BOB, ALICE], &MEMBERS, BOB));
    assert!(!can_commit(&[BOB, BOB], &MEMBERS, BOB));
    assert!(!can_commit(&ADMINS, &MEMBERS, CAROL));

    // Alice remains in the parent but supplies no input or receipt.
    let mut r = Round::new(BASE, &ADMINS, &MEMBERS, BOB);
    r.observe(20, ADD);
    r.observe(900, ADD);
    assert_eq!(r.finish(2019, true), Decision::Pending);
    assert_eq!(r.finish(2020, false), Decision::Pending);
    assert_eq!(
        r.finish(2020, true),
        Decision::Install {
            winner: BOB,
            release_welcome: true,
            unresolved_removal: false,
        }
    );
    assert_eq!(r.finish(2021, true), Decision::Closed);

    // Same parent and epoch, but this time only Alice acts.
    let mut r = Round::new(BASE, &ADMINS, &MEMBERS, ALICE);
    r.observe(0, REMOVE);
    assert!(matches!(
        r.finish(WINDOW_MS, true),
        Decision::Install { winner: ALICE, .. }
    ));
    // Only one eligible administrator in the actual parent, as during creation.
    let mut initial = Round::new(Parent { epoch: 0, ..BASE }, &ADMINS, &[BOB], BOB);
    initial.observe(
        1,
        Candidate {
            parent: initial.parent,
            ..ADD
        },
    );
    assert!(matches!(
        initial.finish(1, true),
        Decision::Install {
            release_welcome: true,
            ..
        }
    ));
}

#[test]
fn one_local_submission_per_parent_survives_a_retry() {
    // In-memory stand-in for the writer's persisted record on Bob's device.
    let mut saved = None;
    let mut reserve = |item: Candidate, exact_bytes: &'static [u8]| {
        if item.parent != BASE || item.author != BOB || !can_commit(&ADMINS, &MEMBERS, BOB) {
            return false;
        }
        *saved.get_or_insert((item, exact_bytes)) == (item, exact_bytes)
    };
    assert!(!reserve(REMOVE, b"someone else"));
    assert!(reserve(ADD, b"original"));
    assert!(reserve(ADD, b"original"));
    assert!(!reserve(ADD, b"regenerated"));
    assert!(!reserve(
        Candidate {
            change: Refresh,
            ..ADD
        },
        b"another change"
    ));
    assert_eq!(saved, Some((ADD, b"original".as_slice())));
}

#[test]
fn only_a_permitted_author_and_exact_parent_can_start_the_timer() {
    let mut r = Round::new(BASE, &ADMINS, &MEMBERS, ALICE);
    for parent in [
        Parent {
            group: [0; HASH_LEN],
            ..BASE
        },
        Parent { epoch: 6, ..BASE },
        Parent {
            transcript: [0; HASH_LEN],
            ..BASE
        },
    ] {
        r.observe(0, Candidate { parent, ..ADD });
    }
    r.observe(
        0,
        Candidate {
            author: CAROL,
            ..ADD
        },
    );
    assert_eq!(r.deadline, None);
    assert_eq!(r.finish(5_000, true), Decision::Pending);
}

#[test]
fn removal_beats_add_in_both_orders_and_withholds_the_losing_welcome() {
    for local in MEMBERS {
        for [a, b] in [[ADD, REMOVE], [REMOVE, ADD]] {
            let mut r = Round::new(BASE, &ADMINS, &MEMBERS, local);
            r.observe(0, a);
            r.observe(WINDOW_MS, b);
            let result = r.finish(WINDOW_MS, true);
            if local == CAROL {
                assert_eq!(result, Decision::Removed);
            } else {
                assert_eq!(
                    result,
                    Decision::Install {
                        winner: ALICE,
                        release_welcome: false,
                        unresolved_removal: false,
                    }
                );
            }
        }
    }
}

#[test]
fn tie_break_uses_full_id_and_keeps_unresolved_removals_visible() {
    let mut last = ALICE;
    last[HASH_LEN - 1] += 1;
    let admins = [ALICE, last, BOB];
    let members = [ALICE, last, BOB, CAROL, DAN];
    let other = Candidate {
        author: last,
        change: Remove(DAN),
        content: [9; HASH_LEN],
        ..REMOVE
    };
    let refresh = Candidate {
        change: Refresh,
        content: [10; HASH_LEN],
        ..ADD
    };
    for batch in [
        [REMOVE, other, refresh],
        [REMOVE, refresh, other],
        [other, REMOVE, refresh],
        [other, refresh, REMOVE],
        [refresh, REMOVE, other],
        [refresh, other, REMOVE],
    ] {
        let mut r = Round::new(BASE, &admins, &members, BOB);
        for item in batch {
            r.observe(0, item);
        }
        assert_eq!(
            r.finish(WINDOW_MS, true),
            Decision::Install {
                winner: ALICE,
                release_welcome: false,
                unresolved_removal: true,
            }
        );
    }
    let mut r = Round::new(BASE, &ADMINS, &MEMBERS, ALICE);
    r.observe(
        0,
        Candidate {
            author: ALICE,
            ..refresh
        },
    );
    r.observe(1, ADD);
    assert_eq!(
        r.finish(WINDOW_MS, true),
        Decision::Install {
            winner: BOB,
            release_welcome: false,
            unresolved_removal: false,
        }
    );
}

#[test]
fn duplicate_is_harmless_but_distinct_commits_by_one_author_suspend() {
    let mut r = Round::new(BASE, &ADMINS, &MEMBERS, ALICE);
    r.observe(0, ADD);
    r.observe(1, ADD);
    assert_eq!(r.candidates.len(), 1);
    r.observe(
        2,
        Candidate {
            content: [9; HASH_LEN],
            ..ADD
        },
    );
    assert_eq!(r.finish(WINDOW_MS, true), Decision::Suspend);
}

#[test]
fn a_partition_can_split_the_group_and_a_late_candidate_cannot_rewind_it() {
    // Honest peers may have different inputs. The local timer proves no agreement.
    let mut alice = Round::new(BASE, &ADMINS, &MEMBERS, ALICE);
    let mut bob = Round::new(BASE, &ADMINS, &MEMBERS, BOB);
    alice.observe(0, REMOVE);
    bob.observe(0, ADD);
    assert!(matches!(
        alice.finish(WINDOW_MS, true),
        Decision::Install { winner: ALICE, .. }
    ));
    assert!(matches!(
        bob.finish(WINDOW_MS, true),
        Decision::Install {
            winner: BOB,
            release_welcome: true,
            ..
        }
    ));
    bob.observe(WINDOW_MS + 1, REMOVE);
    assert_eq!(bob.finish(WINDOW_MS + 2, true), Decision::Closed);
    // Bob could already have released Dan's Welcome. Independent comparison
    // can stop further sends, but cannot make that key private again.
    let mut review = Review::Hold;
    let theirs = Display {
        group: BASE.group,
        epoch: 8,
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
    authenticator: Id,
}

#[derive(Debug, PartialEq, Eq)]
enum Review {
    Hold,
    Matched,
    Frozen,
}

impl Review {
    fn compare(&mut self, local: Display, peer: Display) {
        if *self != Self::Frozen {
            *self = if local.group != peer.group || local.epoch != peer.epoch {
                Self::Hold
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
    assert_eq!(review, Review::Hold);
    review.compare(current, current);
    assert_eq!(review, Review::Matched);
}
