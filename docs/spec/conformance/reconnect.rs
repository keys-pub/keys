//! Policy over provider-authenticated transitions, never a way to install an MLS
//! state from a public transcript. Content labels stand in for transcript hashes.
use super::super::{bytes, chat::examples, context, fixtures, C2};
use super::*;
use std::collections::BTreeMap;

fn advance(c: Candidate) -> Option<Parent> {
    Some(Parent {
        group: c.parent.group,
        epoch: c.parent.epoch.checked_add(1)?,
        transcript: c.content,
    })
}
#[derive(Clone, Copy)]
struct Path<'a> {
    items: &'a [Candidate],
    advertised: Parent,
}
fn path(items: &[Candidate]) -> Path<'_> {
    Path {
        items,
        advertised: items.last().map(|c| advance(*c).unwrap()).unwrap_or(BASE),
    }
}
// The test's content label stands for the exact signed removal on this parent.
// Delivery order, local timestamps and the person's ID alone cannot identify it.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
struct Removal {
    subject: Id,
    parent: Parent,
    signer: E,
    signed: Id,
}
fn removal(c: Candidate) -> Removal {
    let Evict(subject) = c.change else {
        panic!("expected a verified whole-person removal")
    };
    Removal {
        subject,
        parent: c.parent,
        signer: c.author,
        signed: c.content,
    }
}

#[derive(Default)]
struct Ledger {
    pending: BTreeSet<Removal>,
    // Persist only after verifying the canonical exclusion. A supplied peer
    // claim cannot populate these local records.
    settled: BTreeMap<Removal, Parent>,
    returns: BTreeSet<(E, Parent)>,
}

#[derive(Debug, PartialEq, Eq)]
struct Plan {
    outstanding: BTreeSet<Removal>,
    settled: BTreeMap<Removal, Parent>,
    preferred: Parent,
    split: bool,
    pending: Roster,
    remaining: Roster,
    invite_again: Roster,
    continuous: Roster,
    stranded: BTreeSet<Parent>,
}

// All paths start at the same locally checked point. Carried whole-person
// removals and verified device closures are inputs independent of the winner.
fn plan(paths: &[Path], revoked: &Roster, ledger: &Ledger) -> Option<Plan> {
    let shared = paths
        .first()?
        .items
        .iter()
        .enumerate()
        .take_while(|(i, c)| paths.iter().all(|p| p.items.get(*i) == Some(*c)))
        .count();
    let mut at_split = initial();
    let mut known = BTreeMap::new();
    let mut evidence = BTreeSet::new();
    let mut entries = BTreeSet::new();
    let mut interrupted = Roster::new();
    let mut admissions = Roster::new();
    let mut checked = Vec::new();
    for p in paths {
        if p.items.len() > 1024 {
            return None;
        }
        let mut tip = BASE;
        let mut roster = initial();
        for (index, &item) in p.items.iter().enumerate() {
            if item.parent != tip {
                return None;
            }
            if known
                .insert((tip, item.author), item)
                .is_some_and(|old| old != item)
            {
                return None;
            }
            roster = item.apply(&roster, &ADMINS, revoked)?;
            // Even a shared prefix can contain a completed expulsion and
            // a later re-entry. It is still subject to the local journal.
            match item.change {
                Evict(_) => {
                    evidence.insert(removal(item));
                }
                Add(e) => {
                    entries.insert((e, advance(item)?));
                    if index >= shared {
                        admissions.insert(e);
                    }
                }
                _ => {}
            }
            if index >= shared {
                interrupted.extend(at_split.difference(&roster).copied());
            }
            if index + 1 == shared {
                at_split = roster.clone()
            }
            tip = advance(item)?;
        }
        if tip != p.advertised {
            return None;
        }
        checked.push((p, roster));
    }
    let (chosen, roster) = checked.iter().min_by(|(a, _), (b, _)| {
        a.items
            .iter()
            .zip(b.items)
            .find(|(x, y)| x != y)
            .map(|(x, y)| x.rank().cmp(&y.rank()))
            .unwrap_or_else(|| b.items.len().cmp(&a.items.len()))
    })?;
    let stranded: BTreeSet<_> = paths
        .iter()
        .filter(|p| !chosen.items.starts_with(p.items))
        .map(|p| p.advertised)
        .collect();
    let split = !stranded.is_empty();
    // Preserve obligations independently from history selection. Verify
    // every remembered resolution against this exact continuing lineage.
    evidence.extend(&ledger.pending);
    evidence.extend(ledger.settled.keys());
    let mut snapshots = BTreeMap::from([(BASE, initial())]);
    let mut current = initial();
    for &item in chosen.items {
        current = item.apply(&current, &ADMINS, revoked)?;
        snapshots.insert(advance(item)?, current.clone());
    }
    let position = |point| chosen.items.iter().position(|&c| advance(c) == Some(point));
    let mut removals = BTreeSet::new();
    let mut settled = BTreeMap::new();
    let mut outstanding = BTreeSet::new();
    for proof in evidence {
        if proof.parent.group != BASE.group {
            return None;
        }
        let subject = proof.subject;
        let absent = |r: &Roster| r.iter().all(|e| e.owner != subject);
        if let Some(&at) = ledger.settled.get(&proof) {
            if !absent(snapshots.get(&at)?) {
                return None;
            }
            for &(entry, point) in entries.iter().filter(|(e, _)| e.owner == subject) {
                // Both points must belong to the verified same path. An
                // unreviewed or concurrent return is not a continuation.
                let entry_index = position(point)?;
                if chosen.items[entry_index].change != Add(entry)
                    || (entry_index >= position(at)? && !ledger.returns.contains(&(entry, point)))
                {
                    return None;
                }
            }
            settled.insert(proof, at);
        } else {
            // Only a provably earlier Add can precede this unsettled
            // removal. A concurrent one or a later return requires review.
            for &(_, point) in entries.iter().filter(|(e, _)| e.owner == subject) {
                let eviction_index = chosen
                    .items
                    .iter()
                    .position(|&c| matches!(c.change, Evict(_)) && removal(c) == proof)?;
                if position(point)? >= eviction_index {
                    return None;
                }
            }
            if absent(roster) {
                settled.insert(proof, chosen.advertised);
            } else {
                removals.insert(subject);
                outstanding.insert(proof);
            }
        }
    }
    let (pending, remaining): (Roster, Roster) = roster
        .iter()
        .copied()
        .partition(|e| revoked.contains(e) || removals.contains(&e.owner));
    if !remaining.iter().any(|e| ADMINS.contains(&e.owner)) {
        return None;
    }
    let continuous: Roster = at_split
        .intersection(&remaining)
        .filter(|e| !interrupted.contains(e))
        .copied()
        .collect();
    let invite_again = admissions
        .difference(roster)
        .filter(|e| !removals.contains(&e.owner) && !revoked.contains(e))
        .copied()
        .collect();
    Some(Plan {
        outstanding,
        settled,
        preferred: chosen.advertised,
        split,
        pending,
        remaining,
        invite_again,
        continuous,
        stranded,
    })
}
fn decide(paths: &[Path]) -> Option<Plan> {
    plan(paths, &Roster::new(), &Ledger::default())
}

#[test]
fn an_ordinary_prefix_only_needs_catch_up() {
    let p = decide(&[path(&[]), path(&[ADD])]).unwrap();
    assert!(!p.split && p.stranded.is_empty());
    assert!(p.remaining.contains(&EVE));
    assert_eq!(p.preferred, advance(ADD).unwrap());
}
#[test]
fn both_expulsions_cover_all_devices_in_either_delivery_order() {
    let other = change(BASE, BOB, Evict(DAN.owner), 10);
    let a = [REMOVE];
    let b = [other];
    let p = decide(&[path(&a), path(&b)]).unwrap();
    assert_eq!(p, decide(&[path(&b), path(&a)]).unwrap());
    assert_eq!(p.preferred, advance(REMOVE).unwrap());
    assert_eq!(p.remaining, Roster::from([AM, AP, BOB]));
    assert_eq!(p.pending, Roster::from([DAN]));
    assert_eq!(p.outstanding, BTreeSet::from([removal(other)]));
    let next = [REMOVE, change(p.preferred, AM, Evict(DAN.owner), 11)];
    let done = decide(&[path(&next), path(&b)]).unwrap();
    assert!(done.pending.is_empty());
    assert!(done.outstanding.is_empty());
    assert_eq!(done.settled[&removal(other)], done.preferred);
    assert_eq!(done.remaining, p.remaining);
}

#[test]
fn a_losing_branch_carries_a_withdrawal_even_without_a_prune() {
    let local = [change(BASE, AP, Refresh, 21)];
    let remote = [change(BASE, BOB, Refresh, 22)];
    let revoked = Roster::from([AM]);
    let orders = [path(&local), path(&remote)];
    let p = plan(&orders, &revoked, &Ledger::default()).unwrap();
    assert_eq!(p.preferred, advance(local[0]).unwrap());
    assert_eq!(p.pending, revoked);
    assert!(p.remaining.contains(&AP));
    assert!(!p.continuous.contains(&AM));
    let done = [local[0], change(p.preferred, CAROL, Prune(AM), 23)];
    let applied = plan(&[path(&done), path(&remote)], &revoked, &Ledger::default()).unwrap();
    assert!(applied.pending.is_empty() && !applied.remaining.contains(&AM));
    assert!(decide(&[path(&done), path(&remote)]).is_none()); // missing proof
}

#[test]
fn a_losing_prune_and_winning_eviction_both_take_effect() {
    let a = [REMOVE];
    let b = [change(BASE, DAN, Prune(AP), 24)];
    let p = plan(
        &[path(&a), path(&b)],
        &Roster::from([AP]),
        &Ledger::default(),
    )
    .unwrap();
    assert_eq!(p.preferred, advance(REMOVE).unwrap());
    assert_eq!(p.pending, Roster::from([AP]));
    assert_eq!(p.remaining, Roster::from([AM, BOB, DAN]));
}

#[test]
fn a_longer_fork_or_losing_add_cannot_reinstate_a_person() {
    let a = [REMOVE];
    let b = [ADD, change(advance(ADD).unwrap(), EVE, Refresh, 15)];
    let p = decide(&[path(&a), path(&b)]).unwrap();
    assert_eq!(p.invite_again, Roster::from([EVE]));
    assert!(!p.remaining.contains(&EVE));
    assert!(!p.remaining.contains(&CAROL));
    assert!(!p.continuous.contains(&C2ND));
    assert_eq!(p.preferred, advance(REMOVE).unwrap());
}

#[test]
fn all_three_fork_orders_keep_the_same_people_and_devices() {
    let a = [REMOVE];
    let b = [change(BASE, AP, Evict(DAN.owner), 10)];
    let c = [ADD];
    let branches = [path(&a), path(&b), path(&c)];
    let plan = decide(&branches).unwrap();
    assert_eq!(plan.remaining, Roster::from([AM, AP, BOB]));
    assert!(plan.invite_again.contains(&EVE));
    for i in 0..3 {
        for j in 0..3 {
            if i == j {
                continue;
            }
            assert_eq!(
                decide(&[branches[i], branches[j], branches[3 - i - j]]).unwrap(),
                plan
            );
        }
    }
}

#[test]
fn incomplete_evidence_or_a_conflicting_readmission_does_not_choose_a_fallback() {
    let a = [REMOVE];
    let b = [ADD];
    let contradictory = [change(BASE, AM, Refresh, 9)];
    assert!(decide(&[path(&a), path(&contradictory)]).is_none());
    assert!(decide(&[
        path(&a),
        Path {
            items: &b,
            advertised: BASE
        }
    ])
    .is_none());
    let gap = [change(advance(REMOVE).unwrap(), AM, Refresh, 12)];
    assert!(decide(&[path(&gap)]).is_none());
    let restore = [
        REMOVE,
        change(advance(REMOVE).unwrap(), BOB, Add(e(3, 99)), 13),
    ];
    assert!(decide(&[path(&restore), path(&b)]).is_none());
    assert!(plan(
        &[path(&a), path(&b)],
        &Roster::new(),
        &Ledger {
            pending: BTreeSet::from([removal(change(
                advance(ADD).unwrap(),
                AM,
                Evict(EVE.owner),
                22
            ))]),
            ..Ledger::default()
        }
    )
    .is_none());
    assert!(plan(
        &[path(&[])],
        &Roster::from([AM, AP, BOB]),
        &Ledger::default()
    )
    .is_none());
}

#[test]
fn evidence_present_on_only_one_side_still_holds_new_sends() {
    let a = [ADD];
    let b = [change(BASE, AP, Repair(CAROL), 10)];
    let p = plan(
        &[path(&a), path(&b)],
        &Roster::new(),
        &Ledger {
            pending: BTreeSet::from([removal(REMOVE)]),
            ..Ledger::default()
        },
    )
    .unwrap();
    assert_eq!(p.pending, Roster::from([CAROL, C2ND]));
    assert!(!p.continuous.contains(&CAROL));
}

fn binding(target: Parent, sponsor: E, requester: E, exchange: [u8; 32]) -> Vec<u8> {
    [
        &[C2][..],
        &target.group,
        &target.epoch.to_be_bytes(),
        &target.transcript,
        &sponsor.encode(),
        &requester.encode(),
        &exchange,
    ]
    .concat()
}

#[test]
fn swift_probe_and_repair_extension_name_the_exact_endpoints() {
    let v = fixtures();
    let ctx = context(&v);
    let [am, ap, bob, _] = examples(&v);
    let target = Parent {
        group: ctx.group,
        epoch: ctx.epoch,
        transcript: ctx.transcript,
    };
    let reference = bytes(&v["repair"]);
    let exchange = [37; 32];
    assert_eq!(reference.len(), 329);
    assert_eq!(reference, binding(target, ap, bob, exchange));
    assert_ne!(reference, binding(target, am, bob, exchange));
    assert_ne!(reference, binding(target, ap, am, exchange));
    let probe = bytes(&v["probe"]);
    assert_eq!(probe.len(), 219);
    assert_eq!(
        probe,
        [
            &[C2, 7][..],
            &[38; 32],
            &ctx.group,
            &ap.encode(),
            &exchange,
            &[1],
            &[0; 8]
        ]
        .concat()
    );
    assert_eq!(
        assemble(ctx.group, ap, exchange, 1, std::slice::from_ref(&probe)),
        Some(Vec::new())
    );
    assert!(assemble(ctx.group, am, exchange, 1, &[probe]).is_none());
}

// Bound each input before assembly. Authentication, message deduplication and
// matching the expected peer and exchange precede this framing check.
const PART: usize = 65_536;
fn assemble(
    group: Id,
    destination: E,
    exchange: [u8; 32],
    op: u8,
    frames: &[Vec<u8>],
) -> Option<Vec<u8>> {
    let mut total = None;
    let mut slices = BTreeMap::new();
    for frame in frames {
        let (hdr, data) = frame.split_at_checked(219)?;
        if hdr[..2] != [C2, 7]
            || hdr[34..82] != group
            || hdr[82..178] != destination.encode()
            || hdr[178..210] != exchange
            || hdr[210] != op
            || !(1..=6).contains(&op)
        {
            return None;
        }
        let size = u32::from_be_bytes(hdr[211..215].try_into().ok()?) as usize;
        let offset = u32::from_be_bytes(hdr[215..219].try_into().ok()?) as usize;
        if *total.get_or_insert(size) != size
            || size > 256 * 1024 * 1024
            || (size == 0) != (op == 1)
            || !offset.is_multiple_of(PART)
            || offset >= size.max(1)
            || data.len() != (size - offset).min(PART)
            || slices.insert(offset, data).is_some_and(|prev| prev != data)
        {
            return None;
        }
    }
    let size = total?;
    if slices.len() != size.div_ceil(PART).max(1) {
        return None;
    }
    Some(slices.into_values().collect::<Vec<_>>().concat())
}

#[test]
fn reconnect_parts_must_cover_one_bounded_exchange() {
    let mut a = bytes(&fixtures()["probe"]);
    let group = a[34..82].try_into().unwrap();
    let exchange = [37; 32];
    a[210] = 4;
    a[211..215].copy_from_slice(&((PART + 1) as u32).to_be_bytes());
    let mut b = a.clone();
    b[2] ^= 1; // distinct message ID
    b[215..219].copy_from_slice(&(PART as u32).to_be_bytes());
    b.push(2);
    a.resize(219 + PART, 1);
    let destination = examples(&fixtures())[1];
    let read = |frames: &[Vec<u8>]| assemble(group, destination, exchange, 4, frames);
    let result = read(&[b.clone(), a.clone(), b.clone()]).unwrap();
    assert_eq!(result.len(), PART + 1);
    assert!(result[..PART].iter().all(|&octet| octet == 1));
    assert_eq!(result[PART], 2);
    assert!(read(std::slice::from_ref(&a)).is_none());
    assert!(read(&[a.clone(), vec![1; 218]]).is_none());
    for i in [
        0, 1, 34, 81, 82, 177, 178, 209, 210, 211, 214, 215, 218, 219,
    ] {
        let mut bad = b.clone();
        bad[i] ^= 0x80;
        assert!(read(&[a.clone(), b.clone(), bad]).is_none());
    }
    let mut trailing = b;
    trailing.push(0);
    assert!(read(&[a, trailing]).is_none());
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
        || !plan.pending.is_empty()
        || !plan.continuous.contains(&r.sponsor)
        || !plan.remaining.contains(&r.requester)
        || !plan.continuous.contains(&r.requester)
        || !plan.stranded.contains(&active)
        || r.sponsor == r.requester
        || active != r.source
        || active.group != r.target.group
        || plan.preferred != r.target
        || extension != binding(r.target, r.sponsor, r.requester, r.exchange)
        || c.parent != r.target
        || c.author != r.sponsor
        || c.change != Repair(r.requester)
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
    let extension = binding(r.target, r.sponsor, r.requester, r.exchange);
    let transition = change(r.target, AM, Repair(BOB), 23);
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
            transition: change(r.source, AM, Repair(BOB), 23),
            ..result
        },
        ResultView {
            transition: change(r.target, AM, Repair(CAROL), 23),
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

#[test]
fn replay_of_a_settled_expulsion_does_not_expel_an_approved_return() {
    let race = change(BASE, BOB, Refresh, 42);
    let removed = [REMOVE];
    let side = [race];
    let p = decide(&[path(&removed), path(&side)]).unwrap();
    let proof = removal(REMOVE);
    let at = advance(REMOVE).unwrap();
    assert_eq!(p.settled[&proof], at);
    let admit = change(at, BOB, Add(CAROL), 43);
    let restored = [REMOVE, admit];
    let paths = [path(&restored), path(&side)];
    let mut journal = Ledger {
        settled: p.settled,
        pending: BTreeSet::from([proof]),
        ..Ledger::default()
    };
    assert!(plan(&paths, &Roster::new(), &journal).is_none()); // no consent
    assert!(plan(&[path(&restored)], &Roster::new(), &journal).is_none());
    assert!(decide(&[path(&restored), path(&removed)]).is_none());
    let signed_before = [ADD, change(advance(ADD).unwrap(), AM, Evict(EVE.owner), 47)];
    let closed = decide(&[path(&signed_before)]).unwrap();
    assert!(!closed.remaining.contains(&EVE));
    journal.returns.insert((CAROL, advance(admit).unwrap()));
    let approved = plan(&paths, &Roster::new(), &journal).unwrap();
    assert!(plan(&[path(&restored)], &Roster::new(), &journal)
        .unwrap()
        .remaining
        .contains(&CAROL));
    assert!(approved.remaining.contains(&CAROL) && approved.pending.is_empty());
    assert!(!approved.continuous.contains(&CAROL));
    assert_eq!(
        approved,
        plan(&[paths[1], paths[0]], &Roster::new(), &journal).unwrap()
    );
    assert!(plan(&paths, &Roster::from([CAROL]), &journal).is_none()); // G revoked
    journal.settled.insert(proof, advance(race).unwrap());
    assert!(plan(&paths, &Roster::new(), &journal).is_none()); // discarded point
    journal.settled.insert(proof, at);
    let other = change(BASE, BOB, Evict(CAROL.owner), 44);
    assert!(plan(&[path(&restored), path(&[other])], &Roster::new(), &journal).is_none());
}

#[test]
fn a_device_admitted_before_the_split_can_remain_continuous() {
    let at = advance(ADD).unwrap();
    let a = [ADD, change(at, AM, Refresh, 10)];
    let b = [ADD, change(at, BOB, Refresh, 11)];
    assert!(decide(&[path(&a), path(&b)])
        .unwrap()
        .continuous
        .contains(&EVE));
}

// A provider has authenticated the proposal values. Authorization of the
// package, its keys and the sponsor remains a separate prerequisite.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Inline {
    RemoveLeaf(E),
    BoundPackage(E, Id),
    Reference,
}

fn replacement(r: Reservation, roster: &Roster, proposals: &[Inline], has_path: bool) -> bool {
    use Inline::*;
    has_path
        && r.requester != r.sponsor
        && roster.contains(&r.sponsor)
        && roster.contains(&r.requester)
        && matches!(proposals,
            [RemoveLeaf(old),BoundPackage(new,package)] |
            [BoundPackage(new,package),RemoveLeaf(old)]
            if *old==r.requester && *new==*old && *package==r.package)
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
    let add = BoundPackage(AM, r.package);
    let remove = RemoveLeaf(AM);
    assert!(replacement(r, &roster, &[remove, add], true));
    assert!(replacement(r, &roster, &[add, remove], true));
    assert!(!replacement(r, &roster, &[add, remove], false));
    for list in [
        &[remove][..],
        &[add, add],
        &[remove, Reference],
        &[remove, add, add],
        &[remove, BoundPackage(AP, r.package)],
        &[remove, BoundPackage(AM, [9; 48])],
        &[RemoveLeaf(AP), add],
    ] {
        assert!(!replacement(r, &roster, list, true));
    }
    let mut gone = roster;
    gone.remove(&AM);
    assert!(!replacement(r, &gone, &[remove, add], true));
}
