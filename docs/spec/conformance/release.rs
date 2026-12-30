//! Release policy for the group fixture. Check it under the same lock as
//! evidence ingestion, installation and handoff. Labels denote authenticated
//! provider results and immutable bytes. This is not a storage implementation.
use super::*;
use crate::transition::{permits, prepare, Settings, Unit::*};

// An incumbent's actual admission may predate the observer's joining epoch.
// Never encode a local lower bound as the admission on another device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Start {
    Admitted(Parent),
    Present(Parent),
}

#[derive(Clone)]
struct View {
    // Ordered verified suffix, beginning at this observer's checked join.
    points: Vec<Parent>,
    current: BTreeMap<E, Start>,
}
impl View {
    fn joined(at: Parent, roster: &Roster, local: E) -> Self {
        assert!(roster.contains(&local));
        Self {
            points: vec![at],
            current: roster
                .iter()
                .map(|&e| {
                    (
                        e,
                        if e == local {
                            Start::Admitted(at)
                        } else {
                            Start::Present(at)
                        },
                    )
                })
                .collect(),
        }
    }
    fn observe(&mut self, c: Candidate) -> Option<()> {
        if self.points.last() != Some(&c.parent) {
            return None;
        }
        let next = advance(c)?;
        let after = c.apply(
            &self.current.keys().copied().collect(),
            &ADMINS,
            &Roster::new(),
        )?;
        self.current.retain(|e, _| after.contains(e));
        for e in after {
            self.current.entry(e).or_insert(Start::Admitted(next));
        }
        self.points.push(next);
        Some(())
    }
    // Only for a contiguous interval ending at the current point. All
    // readers of a carrying channel must be permitted to see this interval.
    fn covers(&self, from: Parent, readers: &Roster) -> bool {
        !readers.is_empty()
            && self.points.contains(&from)
            && readers.iter().all(|e| {
                matches!(self.current.get(e),Some(Start::Admitted(at)|Start::Present(at))
                if self.points.contains(at) && at.epoch<=from.epoch)
            })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Use {
    Welcome { slot: Id, expires: u64 },
    Message,
    Blob { expires: u64 },
    // Local write to an approved destination. No route to a peer.
    Save { received: Parent, expires: u64 },
}
#[derive(Clone, Copy, PartialEq, Eq)]
struct Output {
    purpose: Use,
    bytes: Id,
    author: E,
    destination: E,
}
#[derive(Clone, PartialEq, Eq)]
struct Approval {
    point: Parent,
    audience: Roster,
    dependencies: Settings,
    decision_revision: u64,
    contact_revision: u64,
    output: Output,
}

// Single and multiple recipients share one installed transition. Retain one
// distinct slot and independent delivery status per accepted target.
#[derive(Clone)]
struct Slots {
    transition: Candidate,
    entries: BTreeMap<E, Id>,
}
impl Slots {
    fn checked(transition: Candidate, slots: &[(E, Id)]) -> Option<Self> {
        let expected = transition.change.destinations();
        let entries: BTreeMap<_, _> = slots.iter().copied().collect();
        (!expected.is_empty()
            && slots.len() == expected.len()
            && entries.keys().eq(expected)
            && entries.values().collect::<BTreeSet<_>>().len() == slots.len())
        .then_some(Self {
            transition,
            entries,
        })
    }
}

#[derive(Clone)]
struct State {
    installed: Vec<Candidate>,
    view: View,
    ledger: Ledger,
    withdrawn: Roster,
    policy: Settings,
    session: Option<u64>,
    decision_revision: u64,
    contact_revision: u64,
    // A durable record includes the exact result, approved destination and
    // sealed output. A restored UI handle is never the record.
    queued: BTreeMap<(E, Id), (Approval, bool)>,
    held: Option<Slots>,
    missing: BTreeSet<Id>,
    disputed: bool,
}
impl State {
    // A hold can end without a new MLS point. Its earlier approvals stay
    // invalid even when every visible field has returned to its old value.
    fn set_disputed(&mut self, disputed: bool) {
        if self.disputed == disputed {
            return;
        }
        let Some(next) = self.decision_revision.checked_add(1) else {
            self.disputed = true;
            return;
        };
        self.disputed = disputed;
        self.decision_revision = next;
    }

    // The fixture's durable fields survive restart, the user session does not.
    fn restart(&self) -> Self {
        Self {
            session: None,
            ..self.clone()
        }
    }

    fn stage(&mut self, output: Output) -> Approval {
        let a = Approval {
            point: *self.view.points.last().unwrap(),
            audience: self.view.current.keys().copied().collect(),
            dependencies: prepare(&self.policy, &[Chat(C2)]).unwrap(),
            decision_revision: self.decision_revision,
            contact_revision: self.contact_revision,
            output,
        };
        self.queued
            .insert((output.destination, output.bytes), (a.clone(), false));
        a
    }

    // Called for initial release, subsequent destinations, and every retry.
    // A real adapter must serialize this decision with the durable outbox.
    fn release(&mut self, a: &Approval, session: u64, retry: bool, now: Option<u64>) -> bool {
        let key = (a.output.destination, a.output.bytes);
        let Some((approved, delivered)) = self.queued.get(&key) else {
            return false;
        };
        if approved != a
            || self.session != Some(session)
            || a.contact_revision != self.contact_revision
            || a.decision_revision != self.decision_revision
            || *delivered != retry
            || self.disputed
            || !self.missing.is_empty()
            || !permits(&self.policy, &a.dependencies)
        {
            return false;
        }
        let Ok(p) = plan(&[path(&self.installed)], &self.withdrawn, &self.ledger) else {
            return false;
        };
        let o = a.output;
        if p.preferred != a.point
            || self.view.points.last() != Some(&p.preferred)
            || !p.has_admin
            || !p.pending.is_empty()
            || !p.outstanding.is_empty()
            || p.remaining != a.audience
            || !p.remaining.contains(&o.author)
            || !p.remaining.contains(&o.destination)
        {
            return false;
        }
        if matches!(o.purpose, Use::Message | Use::Blob { .. })
            && !crate::chat::content_allowed(
                1,
                &ADMINS,
                &p.remaining.iter().copied().collect::<Vec<_>>(),
            )
        {
            return false;
        }
        let fresh = |expiry| now.is_some_and(|t| t < expiry);
        let allowed = match o.purpose {
            Use::Welcome { slot, expires } => {
                fresh(expires)
                    && self.held.as_ref().is_some_and(|held| {
                        let c = held.transition;
                        c.author == o.author
                            && held.entries.get(&o.destination) == Some(&slot)
                            && self.installed.last() == Some(&c)
                            && advance(c) == Some(p.preferred)
                            && c.change.destinations().contains(&o.destination)
                    })
            }
            Use::Message => o.author != o.destination,
            Use::Blob { expires } => o.author != o.destination && fresh(expires),
            Use::Save { received, expires } => {
                !retry
                    && o.author == o.destination
                    && fresh(expires)
                    && self.view.covers(received, &Roster::from([o.destination]))
            }
        };
        if allowed {
            if matches!(o.purpose, Use::Save { .. }) {
                self.queued.remove(&key);
            } else {
                self.queued.get_mut(&key).unwrap().1 = true;
            }
        }
        allowed
    }
}

fn ready() -> State {
    let prior = advance(REMOVE).unwrap();
    let add = change(prior, AM, Add(EVE), 106);
    let mut view = View::joined(BASE, &initial(), AM);
    view.observe(REMOVE).unwrap();
    let mut round = Round::new(AM);
    round.parent = prior;
    round.roster = view.current.keys().copied().collect();
    round.observe(add);
    let Decision::Install {
        selected,
        held_welcomes,
        ..
    } = round.finish(true)
    else {
        panic!()
    };
    assert_eq!((*selected, held_welcomes), (add, Roster::from([EVE])));
    view.observe(add).unwrap();
    State {
        installed: vec![REMOVE, add],
        view,
        ledger: Ledger::default(),
        withdrawn: Roster::new(),
        policy: Settings::new(),
        session: Some(7),
        decision_revision: 3,
        contact_revision: 4,
        queued: BTreeMap::new(),
        held: Slots::checked(*selected, &[(EVE, [9; 48])]),
        missing: BTreeSet::new(),
        disputed: false,
    }
}

#[test]
fn one_gate_checks_same_tip_decisions_before_each_handoff_and_retry() {
    let original = ready();
    let sibling = removal(change(BASE, BOB, Evict(&[DAN.owner]), 107));
    for purpose in [
        Use::Welcome {
            slot: [9; 48],
            expires: 300,
        },
        Use::Message,
        Use::Blob { expires: 300 },
    ] {
        for retry in [false, true] {
            let mut s = original.clone();
            let approved = s.stage(Output {
                purpose,
                author: AM,
                destination: EVE,
                bytes: [6; 48],
            });
            if retry {
                assert!(s.release(&approved, 7, false, Some(299)));
            }
            assert!(s.clone().release(&approved, 7, retry, Some(299)));
            for condition in 0..10 {
                let mut t = s.clone();
                match condition {
                    // Even without a revision change, recomputing the decision
                    // from the durable ledger catches this verified sibling.
                    0 => {
                        t.ledger.pending.insert(sibling);
                    }
                    1 => {
                        t.missing.insert([8; 48]);
                    }
                    2 => {
                        t.withdrawn.insert(DAN);
                    }
                    3 => t.set_disputed(true),
                    4 => t.contact_revision += 1,
                    5 => t.decision_revision += 1,
                    6 => t.session = None,
                    7 => {
                        let unit = t.policy.entry(Dsa44).or_default();
                        unit.set_blocked(true);
                        unit.set_blocked(false);
                    }
                    8 => t.queued.values_mut().next().unwrap().0.output.destination = AP,
                    _ => t.queued.values_mut().next().unwrap().0.output.bytes = [4; 48],
                }
                assert!(!t.release(&approved, 7, retry, Some(299)));
                // A new local login never removes a substantive hold.
                let mut t = t.restart();
                assert!(!t.release(&approved, 7, retry, Some(299)));
                t.session = Some(8);
                assert!(!t.release(&approved, 7, retry, Some(299)));
                assert_eq!(t.release(&approved, 8, retry, Some(299)), condition == 6);
            }
            if !matches!(purpose, Use::Message) {
                assert!(!s.release(&approved, 7, retry, None));
                assert!(!s.release(&approved, 7, retry, Some(300)));
            }
            if matches!(purpose, Use::Welcome { .. }) {
                s.held = None;
                assert!(!s.release(&approved, 7, retry, Some(299)));
            }
        }
    }
}

#[test]
fn clearing_a_dispute_after_restart_never_revives_a_local_save() {
    let mut state = ready();
    let output = Output {
        purpose: Use::Save {
            received: advance(REMOVE).unwrap(),
            expires: 200,
        },
        author: BOB,
        destination: BOB,
        bytes: [6; 48],
    };
    let old = state.stage(output);
    assert!(state.clone().release(&old, 7, false, Some(196)));
    state.set_disputed(true);
    let mut restored = state.restart();
    restored.session = Some(8);
    assert!(!restored.release(&old, 8, false, Some(197)));
    restored.set_disputed(false);
    assert!(!restored.release(&old, 8, false, Some(198)));
    let current = restored.stage(output);
    assert_eq!(old.point, current.point);
    assert_ne!(old.decision_revision, current.decision_revision);
    assert!(restored.release(&current, 8, false, Some(199)));

    state.decision_revision = u64::MAX;
    state.set_disputed(false);
    assert!(state.disputed);
}

#[test]
fn saved_files_stay_private_to_the_original_membership() {
    // Bob already received an authenticated descriptor and its exact blob.
    // The separate file vectors exercise unsealing and expiry of the bytes.
    let mut s = ready();
    let received = advance(REMOVE).unwrap();
    let save = |e| Output {
        purpose: Use::Save {
            received,
            expires: 200,
        },
        bytes: [6; 48],
        author: e,
        destination: e,
    };
    // Before the addition, Alice had a pending network send. No handoff
    // after the addition, even to Bob, without a fresh consent and file.
    let mut old = s.clone();
    old.installed.pop();
    old.view.points.pop();
    old.view.current.remove(&EVE);
    let sent = old.stage(Output {
        purpose: Use::Blob { expires: 200 },
        bytes: [6; 48],
        author: AM,
        destination: BOB,
    });
    assert!(old.release(&sent, 7, false, Some(199)));
    s.queued = old.queued;
    assert!(!s.release(&sent, 7, true, Some(199)));

    // A local save is separately approved. The new member never qualified.
    let bad = s.stage(save(EVE));
    assert!(!s.release(&bad, 7, false, Some(199)));
    let permitted = s.stage(save(BOB));
    assert!(!s.clone().release(&permitted, 7, false, Some(200)));
    assert!(!s.clone().release(&permitted, 7, false, None));
    s.set_disputed(true);
    assert!(!s.release(&permitted, 7, false, Some(199)));
    s.set_disputed(false);
    assert!(!s.release(&permitted, 7, false, Some(199)));
    let permitted = s.stage(save(BOB));
    let mut after = s.clone();
    assert!(s.release(&permitted, 7, false, Some(199)));
    assert!(!s.release(&permitted, 7, true, Some(199)));

    let refresh = change(permitted.point, AM, Refresh, 119);
    after.view.observe(refresh).unwrap();
    after.installed.push(refresh);
    assert!(!after.release(&permitted, 7, false, Some(199)));
    let fresh = after.stage(save(BOB));
    assert!(after.clone().release(&fresh, 7, false, Some(199)));
    // Losing and then regaining the same endpoint never restores the key.
    let gone = change(fresh.point, AM, Evict(&[BOB.owner]), 120);
    after.view.observe(gone).unwrap();
    after.installed.push(gone);
    let excluded = advance(gone).unwrap();
    after.ledger.settled.insert(removal(gone), excluded);
    let back = change(excluded, AM, Add(BOB), 121);
    after.view.observe(back).unwrap();
    after.installed.push(back);
    after.ledger.returns.insert((BOB, advance(back).unwrap()));
    let replay = after.stage(save(BOB));
    assert!(!after.release(&replay, 7, false, Some(199)));
}

#[test]
fn new_observers_can_only_share_a_proven_interval_with_every_reader() {
    let start = advance(ADD).unwrap();
    let roster = ADD.apply(&initial(), &ADMINS, &Roster::new()).unwrap();
    let mut view = View::joined(start, &roster, EVE);
    assert_eq!(view.current[&BOB], Start::Present(start));
    assert_eq!(view.current[&EVE], Start::Admitted(start));
    let people = Roster::from([BOB, EVE]);
    assert!(!view.covers(BASE, &people));
    let update = change(start, AM, Repair(&[BOB]), 124);
    view.observe(update).unwrap();
    assert!(view.covers(start, &people));
    assert!(!view.covers(
        Parent {
            transcript: [15; 48],
            ..start
        },
        &people
    ));
    let third = e(2, 18);
    let other = change(advance(update).unwrap(), BOB, Add(third), 125);
    view.observe(other).unwrap();
    let readers = Roster::from([BOB, EVE, third]);
    assert!(!view.covers(start, &readers));
    assert!(view.covers(advance(other).unwrap(), &readers));
    let remove = change(advance(other).unwrap(), AM, Evict(&[BOB.owner]), 126);
    view.observe(remove).unwrap();
    let rejoin = change(advance(remove).unwrap(), AM, Add(BOB), 127);
    view.observe(rejoin).unwrap();
    assert!(!view.covers(start, &people));
    assert!(view.covers(advance(rejoin).unwrap(), &people));
    assert!(!view.covers(advance(rejoin).unwrap(), &readers));
}

#[test]
fn the_last_two_leaves_can_belong_to_one_person() {
    let mut s = ready();
    let at = *s.view.points.last().unwrap();
    let last = change(at, AM, Evict(&[BOB.owner, DAN.owner, EVE.owner]), 202);
    s.view.observe(last).unwrap();
    s.installed.push(last);
    s.held = None;
    let result = plan(&[path(&s.installed)], &s.withdrawn, &s.ledger).unwrap();
    s.ledger.settled = result.settled;
    assert_eq!(result.remaining, Roster::from([AM, AP]));
    let count = result
        .remaining
        .iter()
        .map(|e| e.owner)
        .collect::<BTreeSet<_>>()
        .len();
    assert_eq!(count, 1);
    assert!(result.has_admin && result.outstanding.is_empty());
    for purpose in [Use::Message, Use::Blob { expires: 300 }] {
        let mut s = s.clone();
        let a = s.stage(Output {
            purpose,
            bytes: [73; 48],
            author: AM,
            destination: AP,
        });
        let allowed = s.release(&a, 7, false, Some(299));
        let retry = s.release(&a, 7, true, Some(299));
        assert!(!allowed && !retry);
        // Even a pending retry with a previous handoff marker needs the check.
        s.queued
            .get_mut(&(a.output.destination, a.output.bytes))
            .unwrap()
            .1 = true;
        assert!(!s.release(&a, 7, true, Some(299)));
    }
    let save = s.stage(Output {
        purpose: Use::Save {
            received: at,
            expires: 300,
        },
        author: AM,
        destination: AM,
        bytes: [90; 48],
    });
    assert!(s.release(&save, 7, false, Some(299)));
    // Case-specific readmission decision is supplied only after settlement.
    // It includes explicit approval to restore Bob's administrator role.
    let back = change(advance(last).unwrap(), AM, Add(BOB), 203);
    s.ledger.returns.insert((BOB, advance(back).unwrap()));
    s.view.observe(back).unwrap();
    s.installed.push(back);
    s.held = Slots::checked(back, &[(BOB, [25; 48])]);
    s.decision_revision += 1;
    let invite = s.stage(Output {
        purpose: Use::Welcome {
            slot: [25; 48],
            expires: 300,
        },
        author: AM,
        destination: BOB,
        bytes: [77; 48],
    });
    assert!(s.release(&invite, 7, false, Some(299)));
    let send = s.stage(Output {
        purpose: Use::Message,
        author: AM,
        destination: BOB,
        bytes: [78; 48],
    });
    assert!(s.release(&send, 7, false, Some(299)));
}

#[test]
fn a_welcome_and_a_send_have_different_eligibility() {
    let mut s = ready();
    assert!(s.held.is_some());
    let a = s.stage(Output {
        purpose: Use::Welcome {
            slot: [9; 48],
            expires: 300,
        },
        bytes: [74; 48],
        author: AM,
        destination: EVE,
    });
    assert!(s.release(&a, 7, false, Some(299)));
    // Control. A clean multi-owner audience can also exchange content.
    let b = s.stage(Output {
        purpose: Use::Message,
        bytes: [75; 48],
        author: AM,
        destination: AP,
    });
    assert!(s.release(&b, 7, false, Some(299)));
}

#[test]
fn one_repair_has_independent_slots_approvals_and_retry_state() {
    let mut s = ready();
    let at = *s.view.points.last().unwrap();
    let batch = change(at, AM, Repair(&[AP, BOB]), 212);
    let mut round = Round::new(AM);
    round.parent = at;
    round.roster = s.view.current.keys().copied().collect();
    round.observe(batch);
    let Decision::Install {
        selected,
        held_welcomes,
        unresolved_removal: false,
    } = round.finish(true)
    else {
        panic!()
    };
    assert_eq!(held_welcomes, Roster::from([AP, BOB]));
    let x = (AP, [18; 48]);
    let y = (BOB, [19; 48]);
    assert!(Slots::checked(*selected, &[x]).is_none());
    for bad in [x, (BOB, x.1), (DAN, y.1)] {
        assert!(Slots::checked(*selected, &[x, bad]).is_none());
    }
    s.installed.push(*selected);
    s.view.observe(batch).unwrap();
    s.held = Slots::checked(*selected, &[x, y]);
    let output = |(destination, slot), bytes| Output {
        purpose: Use::Welcome { slot, expires: 300 },
        bytes: [bytes; 48],
        author: AM,
        destination,
    };
    let wrong = s.stage(output((BOB, x.1), 25));
    assert!(!s.release(&wrong, 7, false, Some(260)));
    let a = s.stage(output(x, 26));
    let b = s.stage(output(y, 27));
    assert!(s.release(&a, 7, false, Some(260)));
    let mut t = s.restart();
    t.session = Some(8);
    assert!(!t.release(&a, 8, false, Some(261)));
    assert!(!t.release(&b, 8, true, Some(261)));
    assert!(t.clone().release(&a, 8, true, Some(261)));
    assert!(t.clone().release(&b, 8, false, Some(261)));
    t.withdrawn.insert(BOB);
    assert!(!t.release(&a, 8, true, Some(262)));
    assert!(!t.release(&b, 8, false, Some(262)));
}
