//! Application policy over provider-authenticated candidates. No MLS keys or clock I/O.
use super::{HashBytes as Id, HASH_LEN};

fn valid_policy(admins: &[Id]) -> bool {
    (1..=8).contains(&admins.len()) && admins.is_sorted_by(|a, b| a < b)
}

pub(super) fn can_administer(admins: &[Id], members: &[Id], author: Id) -> bool {
    valid_policy(admins) && admins.contains(&author) && members.contains(&author)
}

#[path = "reconnect.rs"]
mod reconnect;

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
    RotateInPlace(Id), // Successor credential checked separately. Path only.
    Repair(Id),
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
    // The caller also checks membership in the authenticated parent.
    fn permitted(&self, admins: &[Id]) -> bool {
        valid_policy(admins)
            && match self.change {
                RotateInPlace(id) => self.author == id,
                _ => admins.contains(&self.author),
            }
    }

    fn rank(&self) -> (u8, Id) {
        let priority = match self.change {
            Remove(_) => 1,
            Add(_) => 2,
            Refresh | RotateInPlace(_) | Repair(_) => 3,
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
// cannot install anything.
struct Round<'a> {
    parent: Parent,
    admins: &'a [Id],
    members: &'a [Id],
    local: Id,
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
            candidates: Vec::new(),
            suspended: false,
            closed: false,
        }
    }

    // Only after provider checks. A delayed ciphertext alone cannot prove a fork.
    fn observe(&mut self, item: Candidate) {
        if self.closed
            || self.suspended
            || self.parent != item.parent
            || !self.members.contains(&item.author)
            || !item.permitted(self.admins)
        {
            return;
        }
        if let Some(previous) = self.candidates.iter().find(|c| c.author == item.author) {
            self.suspended = *previous != item;
            return;
        }
        self.candidates.push(item);
    }

    // Decide immediately once all evidence for this input batch is available.
    // Install represents the single durable transaction. No retry releases a
    // second Welcome. Real storage, erasure and verification are release gates.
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
            release_welcome: winner.author == self.local
                && matches!(winner.change, Add(_) | Repair(_)),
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
                can_administer(&admins, &members, author),
                members.contains(&author)
            );
        }
    }
    assert!(!can_administer(&[BOB, ALICE], &MEMBERS, BOB));
    assert!(!can_administer(&[BOB, BOB], &MEMBERS, BOB));
    assert!(!can_administer(&ADMINS, &MEMBERS, CAROL));

    // Alice remains in the parent but supplies no input or receipt.
    let mut r = Round::new(BASE, &ADMINS, &MEMBERS, BOB);
    r.observe(ADD);
    r.observe(ADD);
    assert_eq!(r.finish(false), Decision::Pending);
    assert_eq!(
        r.finish(true),
        Decision::Install {
            winner: BOB,
            release_welcome: true,
            unresolved_removal: false,
        }
    );
    assert_eq!(r.finish(true), Decision::Closed);

    // Same parent and epoch, but this time only Alice acts.
    let mut r = Round::new(BASE, &ADMINS, &MEMBERS, ALICE);
    r.observe(REMOVE);
    assert!(matches!(
        r.finish(true),
        Decision::Install { winner: ALICE, .. }
    ));
    // Only one eligible administrator in the actual parent, as during creation.
    let mut initial = Round::new(Parent { epoch: 0, ..BASE }, &ADMINS, &[BOB], BOB);
    initial.observe(Candidate {
        parent: initial.parent,
        ..ADD
    });
    assert!(matches!(
        initial.finish(true),
        Decision::Install {
            release_welcome: true,
            ..
        }
    ));
}

#[test]
fn ordinary_member_can_only_commit_their_own_checked_rotation() {
    let rotate = Candidate {
        parent: BASE,
        author: CAROL,
        change: RotateInPlace(CAROL),
        content: [17; HASH_LEN],
    };
    let mut r = Round::new(BASE, &ADMINS, &MEMBERS, CAROL);
    for forbidden in [
        RotateInPlace(ALICE),
        Refresh,
        Add(DAN),
        Remove(BOB),
        Repair(BOB),
    ] {
        r.observe(Candidate {
            change: forbidden,
            ..rotate
        });
    }
    r.observe(Candidate {
        author: DAN,
        change: RotateInPlace(DAN),
        ..rotate
    });
    r.observe(Candidate {
        author: ALICE,
        ..rotate
    }); // Administrator acting for Carol.
    assert!(r.candidates.is_empty());
    r.observe(rotate);
    assert_eq!(
        r.finish(true),
        Decision::Install {
            winner: CAROL,
            release_welcome: false,
            unresolved_removal: false,
        }
    );
    for [a, b] in [[rotate, REMOVE], [REMOVE, rotate]] {
        let mut round = Round::new(BASE, &ADMINS, &MEMBERS, CAROL);
        round.observe(a);
        round.observe(b);
        assert_eq!(round.finish(true), Decision::Removed);
    }
}

#[test]
fn one_local_submission_per_parent_survives_a_retry() {
    // In-memory stand-in for the writer's persisted record on Bob's device.
    let mut saved = None;
    let mut reserve = |item: Candidate, exact_bytes: &'static [u8]| {
        if item.parent != BASE || item.author != BOB || !can_administer(&ADMINS, &MEMBERS, BOB) {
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
fn only_a_permitted_author_and_exact_parent_can_submit_a_change() {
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
        r.observe(Candidate { parent, ..ADD });
    }
    r.observe(Candidate {
        author: CAROL,
        ..ADD
    });
    assert!(r.candidates.is_empty());
    assert_eq!(r.finish(true), Decision::Pending);
}

#[test]
fn removal_beats_add_in_both_orders_and_withholds_the_losing_welcome() {
    for local in MEMBERS {
        for [a, b] in [[ADD, REMOVE], [REMOVE, ADD]] {
            let mut r = Round::new(BASE, &ADMINS, &MEMBERS, local);
            r.observe(a);
            r.observe(b);
            let result = r.finish(true);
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
            r.observe(item);
        }
        assert_eq!(
            r.finish(true),
            Decision::Install {
                winner: ALICE,
                release_welcome: false,
                unresolved_removal: true,
            }
        );
    }
    let mut r = Round::new(BASE, &ADMINS, &MEMBERS, ALICE);
    r.observe(Candidate {
        author: ALICE,
        ..refresh
    });
    r.observe(ADD);
    assert_eq!(
        r.finish(true),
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
    r.observe(ADD);
    r.observe(ADD);
    assert_eq!(r.candidates.len(), 1);
    r.observe(Candidate {
        content: [9; HASH_LEN],
        ..ADD
    });
    assert_eq!(r.finish(true), Decision::Suspend);
}

#[test]
fn a_partition_can_split_the_group_and_a_late_candidate_cannot_rewind_it() {
    // Honest peers may have different inputs. A local decision proves no agreement.
    let mut alice = Round::new(BASE, &ADMINS, &MEMBERS, ALICE);
    let mut bob = Round::new(BASE, &ADMINS, &MEMBERS, BOB);
    alice.observe(REMOVE);
    bob.observe(ADD);
    assert!(matches!(
        alice.finish(true),
        Decision::Install { winner: ALICE, .. }
    ));
    assert!(matches!(
        bob.finish(true),
        Decision::Install {
            winner: BOB,
            release_welcome: true,
            ..
        }
    ));
    bob.observe(REMOVE);
    assert_eq!(bob.finish(true), Decision::Closed);
    // Bob could already have released Dan's Welcome. Recovery needs fresh keys.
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
