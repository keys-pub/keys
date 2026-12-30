//! Eligibility, fresh installation and exact package matching after the planner
//! has established a continuing lineage. Membership evidence is a checked input.
use super::*;

fn repair_offer(r: Reservation, roster: &Roster, targets: &Roster) -> Option<Offer> {
    let policy = Policy {
        initial: 1,
        random: [24; 32],
        admins: ADMINS.to_vec(),
    };
    if r.target.group != hash(&input("mls-group", &policy.encode()?)) {
        return None;
    }
    Some(Offer {
        intent: 5,
        result_kind: 1,
        nonce: r.exchange,
        policy,
        epoch: r.target.epoch,
        transcript: r.target.transcript,
        initiator: r.sponsor,
        committer: r.sponsor,
        target: r.requester,
        roster: roster.iter().copied().collect(),
        replacements: targets.iter().copied().collect(),
    })
}

// The MLS provider checks the actual Welcome, signatures, new leaf and tree.
// Model the one-shot application reservation after those checks have succeeded.
#[derive(Clone, Copy)]
struct Reservation {
    source: Parent,
    target: Parent,
    exchange: [u8; 32],
    requester: E,
    sponsor: E,
    package: Id,
}

#[derive(Clone, Copy)]
struct ResultView {
    transition: Candidate,
    welcome: Parent,
    signer: E,
    package: Id,
}

fn complete(
    pending: &mut Option<Reservation>,
    active: Parent,
    plan: &Plan,
    extension: &[u8],
    result: ResultView,
) -> Option<Parent> {
    let r = pending.as_ref()?;
    let c = result.transition;
    if !plan.split
        || !plan.has_admin
        || !plan.outstanding.is_empty()
        || !plan.pending.is_empty()
        || !plan.continuous.contains(&r.sponsor)
        || !plan.remaining.contains(&r.requester)
        || !plan.continuous.contains(&r.requester)
        || !plan.stranded.contains(&active)
        || r.sponsor == r.requester
        || active != r.source
        || active.group != r.target.group
        || plan.preferred != r.target
        || !repair_offer(*r, &plan.remaining, &Roster::from([r.requester]))?.valid(
            &plan.remaining.iter().copied().collect::<Vec<_>>(),
            1,
            extension,
        )
        || c.parent != r.target
        || c.author != r.sponsor
        || !matches!(c.change, Repair(targets) if targets == [r.requester])
        || result.signer != r.sponsor
        || result.package != r.package
        || advance(c)? != result.welcome
    {
        return None;
    }
    pending.take();
    Some(result.welcome)
}

#[test]
fn fresh_join_may_have_a_lower_epoch_but_never_reinstalls_a_discarded_state() {
    let a = [REMOVE];
    let mut b = vec![ADD];
    for label in 11..=13 {
        let previous = advance(*b.last().unwrap()).unwrap();
        b.push(change(previous, BOB, Refresh, label));
    }
    let p = decide(&[path(&a), path(&b)]).unwrap();
    let r = Reservation {
        source: path(&b).advertised,
        target: p.preferred,
        exchange: [20; 32],
        requester: BOB,
        sponsor: AM,
        package: [22; HASH_LEN],
    };
    let extension = repair_offer(r, &p.remaining, &Roster::from([r.requester]))
        .unwrap()
        .binding()
        .unwrap();
    let transition = change(r.target, AM, Repair(&[BOB]), 23);
    let result = ResultView {
        transition,
        welcome: advance(transition).unwrap(),
        signer: AM,
        package: r.package,
    };
    assert!(result.welcome.epoch < r.source.epoch);
    let mut pending = Some(r);
    assert_eq!(
        complete(&mut pending, r.source, &p, &extension, result),
        Some(result.welcome)
    );
    assert!(pending.is_none());
    assert!(complete(&mut pending, r.source, &p, &extension, result).is_none());

    // A different parent, sponsor, invitation, grant or output cannot
    // switch the conversation even when the group ID is unchanged.
    for wrong in [
        ResultView {
            signer: CAROL,
            ..result
        },
        ResultView {
            package: [0; HASH_LEN],
            ..result
        },
        ResultView {
            signer: AP,
            ..result
        },
        ResultView {
            welcome: r.source,
            ..result
        },
        ResultView {
            transition: change(r.source, AM, Repair(&[BOB]), 23),
            ..result
        },
        ResultView {
            transition: change(r.target, AM, Repair(&[CAROL]), 23),
            ..result
        },
        ResultView {
            transition: change(r.target, AM, Add(BOB), 23),
            ..result
        },
    ] {
        assert!(complete(&mut Some(r), r.source, &p, &extension, wrong).is_none());
    }
    assert!(complete(&mut Some(r), BASE, &p, &extension, result).is_none());
    for i in 0..extension.len() {
        let mut bad = extension.clone();
        bad[i] ^= 1;
        assert!(complete(&mut Some(r), r.source, &p, &bad, result).is_none());
    }
    // An unrelated or prefix-only local view must not trigger repair.
    let different = Parent {
        transcript: [40; HASH_LEN],
        ..r.source
    };
    for source in [different, BASE, p.preferred] {
        let wrong = Reservation { source, ..r };
        assert!(complete(&mut Some(wrong), source, &p, &extension, result).is_none());
    }
    let mut blocked = p;
    blocked.pending.insert(CAROL);
    assert!(complete(&mut Some(r), r.source, &blocked, &extension, result).is_none());
    blocked.pending.clear();
    blocked.continuous.remove(&BOB);
    assert!(complete(&mut Some(r), r.source, &blocked, &extension, result).is_none());
    blocked.continuous.insert(BOB);
    blocked.remaining.remove(&BOB);
    assert!(complete(&mut Some(r), r.source, &blocked, &extension, result).is_none());
}

// A provider has authenticated the proposal values. Authorization of the
// package, its keys and the sponsor remains a separate prerequisite.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Inline {
    RemoveLeaf(E),
    BoundPackage(E, Id),
    Reference,
}

// In this fixture MEMBERS order is the original leaf index order. Never
// infer the new index from it. Pair proposals using verified endpoints.
#[derive(Clone)]
struct Acceptance {
    r: Reservation,
    signed: Vec<u8>,
    proof: Route,
    signer_authorized: bool,
    reviewed_by_both: bool,
}
#[derive(Clone)]
enum Route {
    AfterClosure(Box<crate::transition::admission::ClosedReplacement>),
    Split {
        no_new_trust: bool,
    },
    BlockedPrefix {
        cannot_advance: bool,
    },
    MissedWelcome {
        original_reservation: bool,
        installed_add: bool,
    },
}
impl Acceptance {
    // The caller supplies verified facts about the specific live membership,
    // both authorized signers, an independent route and any required review.
    fn eligible(&self, continuous: &Roster) -> bool {
        let r = self.r;
        if !continuous.contains(&r.requester)
            || !continuous.contains(&r.sponsor)
            || r.sponsor == r.requester
            || !self.signer_authorized
        {
            return false;
        }
        match &self.proof {
            Route::AfterClosure(done) => {
                self.reviewed_by_both
                    && r.target.group == r.source.group
                    && done.permits_fresh(
                        r.source.group,
                        r.requester,
                        r.sponsor,
                        super::decisions::point(r.source),
                        r.exchange,
                        r.package,
                    )
            }
            Route::Split { no_new_trust } => *no_new_trust || self.reviewed_by_both,
            Route::BlockedPrefix { cannot_advance } => *cannot_advance && self.reviewed_by_both,
            Route::MissedWelcome {
                original_reservation,
                installed_add,
            } => *original_reservation && *installed_add && self.reviewed_by_both,
        }
    }
}
fn replacement(
    accepted: &[Acceptance],
    roster: &Roster,
    qualified: &Roster,
    proposals: &[Inline],
    path: bool,
) -> bool {
    use Inline::*;
    if !path || !(1..=255).contains(&accepted.len()) || proposals.len() != accepted.len() * 2 {
        return false;
    }
    let targets: Roster = accepted.iter().map(|a| a.r.requester).collect();
    if targets.len() != accepted.len() {
        return false;
    }
    let mut refs = BTreeSet::new();
    let mut nonces = BTreeSet::new();
    let mut wanted = BTreeMap::new();
    let first = accepted[0].r;
    for a in accepted {
        let r = a.r;
        if r.target != first.target
            || r.sponsor != first.sponsor
            || !a.eligible(qualified)
            || (accepted.len() > 1 && !a.reviewed_by_both)
            || !refs.insert(r.package)
            || !nonces.insert(r.exchange)
            || !repair_offer(r, roster, &targets)
                .is_some_and(|o| o.valid(&roster.iter().copied().collect::<Vec<_>>(), 1, &a.signed))
        {
            return false;
        }
        wanted.insert(r.requester, r.package);
    }
    let mut old = Vec::new();
    let mut new = Vec::new();
    for p in proposals {
        match *p {
            RemoveLeaf(e) => old.push(e),
            BoundPackage(e, k) => new.push((e, k)),
            Reference => return false,
        }
    }
    old.into_iter()
        .eq(MEMBERS.into_iter().filter(|e| targets.contains(e)))
        && new.into_iter().eq(wanted)
}

fn approved(r: Reservation, targets: &Roster) -> Acceptance {
    Acceptance {
        r,
        signed: repair_offer(r, &initial(), targets)
            .unwrap()
            .binding()
            .unwrap(),
        proof: Route::MissedWelcome {
            original_reservation: true,
            installed_add: true,
        },
        signer_authorized: true,
        reviewed_by_both: true,
    }
}

#[test]
fn only_a_bound_replacement_preserves_a_live_membership_in_either_order() {
    use Inline::*;
    let r = Reservation {
        source: BASE,
        target: BASE,
        exchange: [1; 32],
        requester: AM,
        sponsor: BOB,
        package: [2; 48],
    };
    let roster = initial();
    let accepted = [approved(r, &Roster::from([AM]))];
    let add = BoundPackage(AM, r.package);
    let remove = RemoveLeaf(AM);
    assert!(replacement(
        &accepted,
        &roster,
        &roster,
        &[remove, add],
        true
    ));
    assert!(replacement(
        &accepted,
        &roster,
        &roster,
        &[add, remove],
        true
    ));
    assert!(!replacement(
        &accepted,
        &roster,
        &roster,
        &[add, remove],
        false
    ));
    for list in [
        &[remove][..],
        &[add, add],
        &[remove, Reference],
        &[remove, add, add],
        &[remove, BoundPackage(AP, r.package)],
        &[remove, BoundPackage(AM, [9; 48])],
        &[RemoveLeaf(AP), add],
    ] {
        assert!(!replacement(&accepted, &roster, &roster, list, true));
    }
    let mut gone = roster;
    gone.remove(&AM);
    assert!(!replacement(&accepted, &gone, &gone, &[remove, add], true));
}

#[test]
fn a_joint_repair_needs_every_reserved_device_and_no_substitution() {
    use Inline::*;
    let a = Reservation {
        source: BASE,
        target: BASE,
        exchange: [1; 32],
        requester: AP,
        sponsor: AM,
        package: [22; 48],
    };
    let b = Reservation {
        exchange: [2; 32],
        requester: BOB,
        package: [23; 48],
        ..a
    };
    let targets = Roster::from([AP, BOB]);
    let both = [approved(a, &targets), approved(b, &targets)];
    let list = [
        BoundPackage(AP, a.package),
        RemoveLeaf(AP),
        RemoveLeaf(BOB),
        BoundPackage(BOB, b.package),
    ];
    let valid =
        |accept: &[Acceptance], p: &[Inline]| replacement(accept, &initial(), &initial(), p, true);
    assert!(valid(&both, &list));
    assert!(!valid(&both[..1], &list[..2]));
    assert!(!valid(&both, &list[..3]));
    for (i, j) in [(0, 3), (1, 2)] {
        let mut wrong = list;
        wrong.swap(i, j);
        assert!(!valid(&both, &wrong));
    }
    for change in [
        Reference,
        RemoveLeaf(AP),
        RemoveLeaf(AM),
        BoundPackage(BOB, a.package),
        BoundPackage(CAROL, b.package),
    ] {
        let mut wrong = list;
        wrong[3] = change;
        assert!(!valid(&both, &wrong));
    }
    for wrong in [
        approved(
            Reservation {
                exchange: a.exchange,
                ..b
            },
            &targets,
        ),
        approved(
            Reservation {
                package: a.package,
                ..b
            },
            &targets,
        ),
        approved(
            Reservation {
                sponsor: CAROL,
                ..b
            },
            &targets,
        ),
        approved(
            Reservation {
                target: advance(REMOVE).unwrap(),
                ..b
            },
            &targets,
        ),
        approved(b, &Roster::from([BOB])),
        Acceptance {
            reviewed_by_both: false,
            ..both[1].clone()
        },
        Acceptance {
            reviewed_by_both: false,
            proof: Route::Split { no_new_trust: true },
            ..both[1].clone()
        },
        Acceptance {
            signer_authorized: false,
            ..both[1].clone()
        },
        Acceptance {
            proof: Route::MissedWelcome {
                original_reservation: true,
                installed_add: false,
            },
            ..both[1].clone()
        },
        Acceptance {
            proof: Route::MissedWelcome {
                original_reservation: false,
                installed_add: true,
            },
            ..both[1].clone()
        },
    ] {
        assert!(!valid(&[both[0].clone(), wrong], &list));
    }
    for absent in [AM, AP, BOB] {
        let mut eligible = initial();
        eligible.remove(&absent);
        assert!(!replacement(&both, &initial(), &eligible, &list, true));
    }
}

#[test]
fn a_blocked_prefix_needs_review_even_with_a_healthy_device() {
    let r = Reservation {
        source: BASE,
        target: advance(REMOVE).unwrap(),
        exchange: [3; 32],
        requester: AP,
        sponsor: AM,
        package: [4; 48],
    };
    let mut a = approved(r, &Roster::from([AP]));
    a.proof = Route::BlockedPrefix {
        cannot_advance: true,
    };
    assert!(a.eligible(&initial()));
    a.proof = Route::BlockedPrefix {
        cannot_advance: false,
    };
    assert!(!a.eligible(&initial()));
    a.reviewed_by_both = false;
    for proof in [
        Route::BlockedPrefix {
            cannot_advance: true,
        },
        Route::Split {
            no_new_trust: false,
        },
    ] {
        a.proof = proof;
        assert!(!a.eligible(&initial()));
    }
    a.proof = Route::Split { no_new_trust: true };
    assert!(a.eligible(&initial()));
}

pub(super) fn example_offer() -> Offer {
    let r = Reservation {
        source: BASE,
        target: BASE,
        exchange: [4; 32],
        requester: AP,
        sponsor: AM,
        package: [3; 48],
    };
    repair_offer(r, &initial(), &Roster::from([AP])).unwrap()
}

#[test]
fn only_a_fresh_reviewed_replacement_can_follow_a_closed_one() {
    let prev = advance(change(BASE, AM, Repair(&[AP]), 131)).unwrap();
    let r = Reservation {
        source: prev,
        target: prev,
        requester: AP,
        sponsor: AM,
        exchange: [11; 32],
        package: [12; 48],
    };
    for expired_unused in [false, true] {
        let mut a = approved(r, &Roster::from([AP]));
        a.proof = Route::AfterClosure(Box::new(crate::transition::admission::checked_closure(
            prev.group,
            AP,
            AM,
            super::decisions::point(prev),
            expired_unused,
        )));
        let proposals = [Inline::RemoveLeaf(AP), Inline::BoundPackage(AP, r.package)];
        assert!(replacement(
            &[a.clone()],
            &initial(),
            &initial(),
            &proposals,
            true
        ));
        for condition in 0..10 {
            let mut invalid = a.clone();
            match condition {
                0 => invalid.r.exchange = [9; 32],
                1 => invalid.r.package = [7; 48],
                2 => invalid.r.source.transcript = [99; 48],
                3 => invalid.r.sponsor = BOB,
                4 => invalid.r.requester = e(1, 72),
                5 => invalid.r.target.group = [9; 48],
                6 => invalid.reviewed_by_both = false,
                7 => invalid.signer_authorized = false,
                8 => invalid.r.source.epoch += 1,
                _ => invalid.r.source.group = [11; 48],
            }
            let mut eligible = initial();
            eligible.insert(invalid.r.requester);
            assert!(!invalid.eligible(&eligible));
        }
        for who in [AM, AP] {
            let mut missing = initial();
            missing.remove(&who);
            assert!(!a.eligible(&missing));
        }
    }
}
