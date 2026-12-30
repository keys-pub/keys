//! Policy over provider-authenticated transitions, never a way to install an MLS
//! state from a public transcript. Content labels stand in for transcript hashes.
use super::super::{
    bytes,
    chat::{examples, Offer, Policy},
    context, fixtures, hash, input, C2,
};
#[path = "decisions.rs"]
mod decisions;
#[path = "release.rs"]
mod release;
#[path = "repair.rs"]
mod repair;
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
    action: Candidate,
}

fn removals(action: Candidate) -> impl Iterator<Item = Removal> {
    let Evict(targets) = action.change else {
        panic!("expected a verified whole-person removal")
    };
    targets
        .iter()
        .map(move |&subject| Removal { subject, action })
}

// Convenience only for the singleton fixtures. A batch never uses one target
// as a substitute for the full signed removal set.
fn removal(action: Candidate) -> Removal {
    let mut set = removals(action);
    let only = set.next().unwrap();
    assert!(set.next().is_none());
    only
}

#[derive(Default, Clone)]
struct Ledger {
    pending: BTreeSet<Removal>,
    // Locally checked historical views keyed by the original signed step.
    // Never accept one from a timestamp or an unverified peer.
    views: BTreeMap<(Parent, E, Id), Roster>,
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
    // Independent withdrawals can still be processed with no live admin.
    prune: Roster,
    has_admin: bool,
    remaining: Roster,
    invite_again: Roster,
    continuous: Roster,
    stranded: BTreeSet<Parent>,
}

#[derive(Debug, PartialEq, Eq)]
enum Hold {
    MissingEvidence,
    EvidenceLimit,
    ConflictingActions,
    Authority,
    ReviewReturn,
}

// All paths start at the same locally checked point. Carried whole-person
// removals and verified device closures are inputs independent of the winner.
fn plan(paths: &[Path], revoked: &Roster, ledger: &Ledger) -> Result<Plan, Hold> {
    if paths.is_empty() {
        return Err(Hold::MissingEvidence);
    }
    if paths.len() > 1025 || paths.iter().any(|p| p.items.len() > 1024) {
        return Err(Hold::EvidenceLimit);
    }
    // Strict ancestors participate in evidence checks, never as fork tips.
    let parents: BTreeSet<_> = paths
        .iter()
        .flat_map(|p| p.items.iter().map(|c| c.parent))
        .collect();
    let mut tips: Vec<_> = paths
        .iter()
        .filter(|p| !parents.contains(&p.advertised))
        .collect();
    tips.sort_by_key(|p| p.advertised);
    tips.dedup_by_key(|p| p.advertised);
    let shared = tips
        .first()
        .ok_or(Hold::MissingEvidence)?
        .items
        .iter()
        .enumerate()
        .take_while(|(i, c)| tips.iter().all(|p| p.items.get(*i) == Some(*c)))
        .count();
    let mut at_split = initial();
    let view = |c: Candidate| {
        ledger
            .views
            .get(&(c.parent, c.author, c.content))
            .unwrap_or(revoked)
    };
    // Keep checked snapshots for former settlement points on every supplied
    // path. A selected-path snapshot is still required to carry a conclusion.
    let old_points: BTreeSet<_> = ledger.settled.values().copied().collect();
    let mut historical = BTreeMap::new();
    let mut edges = BTreeMap::new();
    let mut known = BTreeMap::new();
    let mut evidence = BTreeSet::new();
    let mut entries: BTreeMap<Id, BTreeSet<(E, Parent)>> = BTreeMap::new();
    let mut interrupted = Roster::new();
    let mut checked = Vec::new();
    for p in paths {
        let mut closures = Roster::new();
        let mut tip = BASE;
        let mut roster = initial();
        for (index, &item) in p.items.iter().enumerate() {
            if item.parent != tip {
                return Err(Hold::MissingEvidence);
            }
            if known
                .insert((tip, item.author), item)
                .is_some_and(|old| old != item)
            {
                return Err(Hold::ConflictingActions);
            }
            let then = view(item);
            if !closures.is_subset(then) || !then.is_subset(revoked) {
                return Err(Hold::Authority);
            }
            closures = then.clone();
            roster = item.apply(&roster, &ADMINS, then).ok_or(Hold::Authority)?;
            if edges
                .insert(advance(item).ok_or(Hold::MissingEvidence)?, item)
                .is_some_and(|prior| prior != item)
            {
                return Err(Hold::ConflictingActions);
            }
            if edges.len() > 1024 {
                return Err(Hold::EvidenceLimit);
            }
            // Even a shared prefix can contain a completed expulsion and
            // a later re-entry. It is still subject to the local journal.
            match item.change {
                Evict(_) => {
                    evidence.insert(item);
                }
                Add(e) => {
                    entries
                        .entry(e.owner)
                        .or_default()
                        .insert((e, advance(item).ok_or(Hold::MissingEvidence)?));
                }
                _ => {}
            }
            if index >= shared {
                interrupted.extend(at_split.difference(&roster).copied());
            }
            if index + 1 == shared {
                at_split = roster.clone()
            }
            tip = advance(item).ok_or(Hold::MissingEvidence)?;
            if old_points.contains(&tip) {
                historical.entry(tip).or_insert_with(|| roster.clone());
            }
        }
        if tip != p.advertised {
            return Err(Hold::MissingEvidence);
        }
        checked.push((p, roster));
    }
    let (chosen, roster) = checked
        .iter()
        .min_by(|(a, _), (b, _)| {
            a.items
                .iter()
                .zip(b.items)
                .find(|(x, y)| x != y)
                .map(|(x, y)| x.rank().cmp(&y.rank()))
                .unwrap_or_else(|| b.items.len().cmp(&a.items.len()))
        })
        .ok_or(Hold::MissingEvidence)?;
    let stranded: BTreeSet<_> = paths
        .iter()
        .filter(|p| !chosen.items.starts_with(p.items))
        .map(|p| p.advertised)
        .collect();
    let split = !stranded.is_empty();
    // Preserve obligations independently from history selection. Verify
    // every remembered resolution against this exact continuing lineage.
    // Resolve one proof per signed action, even if only one of its per-owner
    // settlements was replayed. Invalid partial or conflicting records hold.
    for proof in ledger.pending.iter().chain(ledger.settled.keys()) {
        if !matches!(proof.action.change,Evict(set) if set.contains(&proof.subject)) {
            return Err(Hold::ConflictingActions);
        }
        evidence.insert(proof.action);
    }
    let mut snapshots = BTreeMap::from([(BASE, initial())]);
    let mut current = initial();
    for &item in chosen.items {
        current = item
            .apply(&current, &ADMINS, view(item))
            .ok_or(Hold::Authority)?;
        snapshots.insert(advance(item).ok_or(Hold::MissingEvidence)?, current.clone());
    }
    // Index verified ancestry once. These intervals relate nodes only inside
    // this locally reconstructed tree. Epoch numbers do not order siblings.
    let mut children: BTreeMap<Parent, Vec<Parent>> = BTreeMap::new();
    for (&child, edge) in &edges {
        children.entry(edge.parent).or_default().push(child);
    }
    let mut intervals = BTreeMap::new();
    let mut todo = vec![(BASE, None)];
    let mut tick = 0;
    while let Some((at, opened)) = todo.pop() {
        tick += 1;
        if let Some(start) = opened {
            intervals.insert(at, (start, tick));
        } else {
            todo.push((at, Some(tick)));
            for &child in children.get(&at).into_iter().flatten() {
                todo.push((child, None));
            }
        }
    }
    let precedes = |a: Parent, b: Parent| matches!((intervals.get(&a),intervals.get(&b)),(Some((l,r)),Some((x,y))) if l<=x && y<=r);
    let first_presence = snapshots
        .iter()
        .flat_map(|(at, r)| r.iter().map(move |e| (e.owner, at.epoch)))
        .fold(BTreeMap::new(), |mut first, (owner, n)| {
            first
                .entry(owner)
                .and_modify(|prev: &mut u64| *prev = (*prev).min(n))
                .or_insert(n);
            first
        });
    let mut due = BTreeSet::new();
    let mut settled = BTreeMap::new();
    let mut outstanding = BTreeSet::new();
    if evidence.len() > 1024 {
        return Err(Hold::EvidenceLimit);
    }
    let mut excluded = BTreeSet::new();
    for action in evidence {
        if action.parent.group != BASE.group {
            return Err(Hold::MissingEvidence);
        }
        if known
            .insert((action.parent, action.author), action)
            .is_some_and(|prior| prior != action)
        {
            return Err(Hold::ConflictingActions);
        }
        if known.len() > 1024 {
            return Err(Hold::EvidenceLimit);
        }
        let fully_checked =
            edges.get(&advance(action).ok_or(Hold::MissingEvidence)?) == Some(&action);
        for proof in removals(action) {
            let subject = proof.subject;
            excluded.insert(subject);
            let absent = |r: &Roster| r.iter().all(|x| x.owner != subject);
            let mut checkpoint = ledger.settled.get(&proof).copied();
            if let Some(old) = checkpoint.filter(|p| !snapshots.contains_key(p)) {
                // Require a complete authenticated action and the exact old
                // result. Keep the original record. A prior conclusion cannot
                // establish absence or authorize a return on another path.
                let old_roster = historical.get(&old).ok_or(Hold::MissingEvidence)?;
                if !fully_checked || !absent(old_roster) {
                    return Err(Hold::MissingEvidence);
                }
                if entries.contains_key(&subject)
                    || ledger.returns.iter().any(|(e, _)| e.owner == subject)
                {
                    return Err(Hold::ReviewReturn);
                }
                checkpoint = None;
            }
            if let Some(at) = checkpoint {
                if !absent(snapshots.get(&at).ok_or(Hold::MissingEvidence)?) {
                    return Err(Hold::ReviewReturn);
                }
            }
            for &(entry, point) in entries.get(&subject).into_iter().flatten() {
                if !snapshots.contains_key(&point) {
                    // The admission and its end are both on the discarded path.
                    // Require the complete segment and no membership on the chosen
                    // lineage through exclusion. A detached hint is insufficient.
                    if fully_checked
                        && precedes(point, action.parent)
                        && first_presence
                            .get(&subject)
                            .is_none_or(|&n| n > checkpoint.unwrap_or(chosen.advertised).epoch)
                    {
                        continue;
                    }
                    return Err(Hold::ReviewReturn);
                }
                if let Some(at) = checkpoint {
                    let approved_return =
                        precedes(at, point) && ledger.returns.contains(&(entry, point));
                    if !(precedes(point, at) || approved_return) {
                        return Err(Hold::ReviewReturn);
                    }
                } else if !precedes(point, action.parent) {
                    return Err(Hold::ReviewReturn);
                }
            }
            if let Some(at) = checkpoint {
                settled.insert(proof, at);
            } else if absent(roster) {
                settled.insert(proof, chosen.advertised);
            } else {
                due.insert(subject);
                outstanding.insert(proof);
            }
        }
    }
    let (pending, remaining): (Roster, Roster) = roster
        .iter()
        .copied()
        .partition(|e| revoked.contains(e) || due.contains(&e.owner));
    let has_admin = remaining.iter().any(|e| ADMINS.contains(&e.owner));
    let prune = roster.intersection(revoked).copied().collect();
    let continuous: Roster = at_split
        .intersection(&remaining)
        .filter(|e| !interrupted.contains(e))
        .copied()
        .collect();
    let invite_again = entries
        .into_values()
        .flatten()
        .filter(|(e, point)| {
            has_admin
                && !snapshots.contains_key(point)
                && !roster.contains(e)
                && !excluded.contains(&e.owner)
                && !revoked.contains(e)
        })
        .map(|(e, _)| e)
        .collect();
    Ok(Plan {
        outstanding,
        settled,
        preferred: chosen.advertised,
        split,
        pending,
        prune,
        has_admin,
        remaining,
        invite_again,
        continuous,
        stranded,
    })
}
fn decide(paths: &[Path]) -> Result<Plan, Hold> {
    plan(paths, &Roster::new(), &Ledger::default())
}

#[test]
fn the_evidence_budget_counts_unique_actions_across_the_path_and_journal() {
    let mut items = Vec::new();
    let mut at = BASE;
    for n in 0..1024_u64 {
        let mut step = change(at, AM, Refresh, 0);
        step.content[..8].copy_from_slice(&n.to_be_bytes());
        at = advance(step).unwrap();
        items.push(step);
    }
    let p = path(&items);
    assert!(decide(&[p, p]).is_ok());
    let mut ledger = Ledger::default();
    // A separate, previously verified sibling costs one more transition,
    // even if it targets both owners and arrives through the journal.
    let other = change(BASE, BOB, Evict(&[CAROL.owner, DAN.owner]), 10);
    ledger.pending.extend(removals(other));
    let within = plan(&[path(&items[..1023])], &Roster::new(), &ledger).unwrap();
    assert_eq!(within.outstanding.len(), 2);
    assert_eq!(
        plan(&[p], &Roster::new(), &ledger),
        Err(Hold::EvidenceLimit)
    );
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
    let other = change(BASE, BOB, Evict(&[DAN.owner]), 10);
    let a = [REMOVE];
    let b = [other];
    let p = decide(&[path(&a), path(&b)]).unwrap();
    assert_eq!(p, decide(&[path(&b), path(&a)]).unwrap());
    assert_eq!(p.preferred, advance(REMOVE).unwrap());
    assert_eq!(p.remaining, Roster::from([AM, AP, BOB]));
    assert_eq!(p.pending, Roster::from([DAN]));
    assert_eq!(p.outstanding, BTreeSet::from([removal(other)]));
    let next = [REMOVE, change(p.preferred, AM, Evict(&[DAN.owner]), 11)];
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
    let done = [local[0], change(p.preferred, CAROL, Prune(&[AM]), 23)];
    let applied = plan(&[path(&done), path(&remote)], &revoked, &Ledger::default()).unwrap();
    assert!(applied.pending.is_empty() && !applied.remaining.contains(&AM));
    assert_eq!(decide(&[path(&done), path(&remote)]), Err(Hold::Authority)); // missing proof
}

#[test]
fn a_losing_prune_and_winning_eviction_both_take_effect() {
    let a = [REMOVE];
    let b = [change(BASE, DAN, Prune(&[AP]), 24)];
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
    let b = [change(BASE, AP, Evict(&[DAN.owner]), 10)];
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
    assert_eq!(
        decide(&[path(&a), path(&contradictory)]),
        Err(Hold::ConflictingActions)
    );
    assert!(decide(&[
        path(&a),
        Path {
            items: &b,
            advertised: BASE
        }
    ])
    .is_err());
    let gap = [change(advance(REMOVE).unwrap(), AM, Refresh, 12)];
    assert_eq!(decide(&[path(&gap)]), Err(Hold::MissingEvidence));
    let restore = [
        REMOVE,
        change(advance(REMOVE).unwrap(), BOB, Add(e(3, 99)), 13),
    ];
    assert!(decide(&[path(&restore), path(&b)]).is_err());
    assert!(plan(
        &[path(&a), path(&b)],
        &Roster::new(),
        &Ledger {
            pending: BTreeSet::from([removal(change(
                advance(ADD).unwrap(),
                AM,
                Evict(&[EVE.owner]),
                22
            ))]),
            ..Ledger::default()
        }
    )
    .is_err());
    let closed = Roster::from([AM, AP, BOB]);
    let cleanup = plan(&[path(&[])], &closed, &Ledger::default()).unwrap();
    assert!(!cleanup.has_admin);
    assert_eq!(cleanup.prune, closed);
    assert_eq!(cleanup.pending, closed);
}

#[test]
fn evidence_present_on_only_one_side_still_holds_new_sends() {
    let a = [ADD];
    let b = [change(BASE, AP, Repair(&[CAROL]), 10)];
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

#[test]
fn swift_probe_names_the_intended_destination() {
    let v = fixtures();
    let ctx = context(&v);
    let [am, ap, _, _] = examples(&v);
    let exchange = [37; 32];
    let probe = bytes(&v["probe"]);
    assert_eq!(probe.len(), 275);
    let tip = &bytes(&v["sync"]["heads"])[2..58];
    assert_eq!(
        probe,
        [
            &[C2, 7][..],
            &[38; 32],
            &ctx.group,
            &ap.encode(),
            &exchange,
            &[1],
            &56u32.to_be_bytes(),
            &0u32.to_be_bytes(),
            tip
        ]
        .concat()
    );
    assert_eq!(
        assemble(ctx.group, ap, exchange, 1, std::slice::from_ref(&probe)),
        Some(tip.to_vec())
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
            || !matches!(op, 1..=4 | 6)
        {
            return None;
        }
        let size = u32::from_be_bytes(hdr[211..215].try_into().ok()?) as usize;
        let offset = u32::from_be_bytes(hdr[215..219].try_into().ok()?) as usize;
        if *total.get_or_insert(size) != size
            || size > 256 * 1024 * 1024
            || size == 0
            || (op == 1 && (size != 56 || data.get(..8)? == [0; 8]))
            || !offset.is_multiple_of(PART)
            || offset >= size
            || data.len() != (size - offset).min(PART)
            || slices.insert(offset, data).is_some_and(|prev| prev != data)
        {
            return None;
        }
    }
    let size = total?;
    if slices.len() != size.div_ceil(PART) {
        return None;
    }
    Some(slices.into_values().collect::<Vec<_>>().concat())
}

#[test]
fn reconnect_parts_must_cover_one_bounded_exchange() {
    let mut a = bytes(&fixtures()["probe"]);
    let group = a[34..82].try_into().unwrap();
    let exchange = [37; 32];
    a.truncate(219);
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
    assert_eq!(
        plan(&paths, &Roster::new(), &journal),
        Err(Hold::ReviewReturn)
    ); // no consent
    assert!(plan(&[path(&restored)], &Roster::new(), &journal).is_err());
    assert!(decide(&[path(&restored), path(&removed)]).is_err());
    let signed_before = [
        ADD,
        change(advance(ADD).unwrap(), AM, Evict(&[EVE.owner]), 47),
    ];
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
    assert!(plan(&paths, &Roster::from([CAROL]), &journal).is_err()); // G revoked
    journal.settled.insert(proof, advance(race).unwrap());
    assert!(plan(&paths, &Roster::new(), &journal).is_err()); // discarded point
    journal.settled.insert(proof, at);
    let other = change(BASE, BOB, Evict(&[CAROL.owner]), 44);
    assert!(plan(&[path(&restored), path(&[other])], &Roster::new(), &journal).is_err());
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

#[test]
fn lagging_ancestor_cannot_change_membership_on_two_tips() {
    let at = advance(ADD).unwrap();
    let a = [ADD, change(at, AM, Refresh, 14)];
    let b = [ADD, change(at, BOB, Refresh, 17)];
    let prior = [path(&a), path(&b), path(&[])];
    let two = decide(&prior[..2]).unwrap();
    assert!(two.continuous.contains(&EVE));

    for i in 0..3 {
        for j in 0..3 {
            if i == j {
                continue;
            }
            let expanded = decide(&[prior[i], prior[j], prior[3 - i - j]]).unwrap();
            assert_eq!(expanded.preferred, two.preferred);
            assert_eq!(expanded.remaining, two.remaining);
            assert_eq!(expanded.continuous, two.continuous);
            assert_eq!(expanded.stranded, two.stranded);
        }
    }
}

#[test]
fn a_shared_admission_predates_the_losing_removal() {
    let at = advance(ADD).unwrap();
    let a = [ADD, change(at, AM, Evict(&[CAROL.owner]), 30)];
    let b = [ADD, change(at, BOB, Evict(&[EVE.owner]), 31)];
    assert!(decide(&[path(&a)]).is_ok() && decide(&[path(&b)]).is_ok());
    // A and B each have proof of Eve's first admission before the split.
    // Both parents are identical, with no concurrent re-admission.
    assert_eq!(a[1].parent, b[1].parent);
    assert_eq!(a[1].parent, advance(ADD).unwrap());
    let p = decide(&[path(&a), path(&b)]).unwrap();
    assert_eq!(p, decide(&[path(&b), path(&a)]).unwrap());
    assert_eq!(p.pending, Roster::from([EVE]));
    assert!(!p.continuous.contains(&EVE));
    let c = [ADD, change(at, AM, Evict(&[EVE.owner]), 32)];
    let d = [ADD, change(at, BOB, Evict(&[CAROL.owner]), 33)];
    let reversed = decide(&[path(&c), path(&d)]).unwrap();
    assert!(reversed.pending.contains(&CAROL) && reversed.pending.contains(&C2ND));
}

#[test]
fn historical_and_current_grant_views() {
    let early = change(BASE, AM, Refresh, 60);
    let later = change(advance(early).unwrap(), BOB, Prune(&[AM]), 61);
    let prefix = early.apply(&initial(), &ADMINS, &Roster::new()).unwrap();
    let closed = Roster::from([AM]);
    let end = later.apply(&prefix, &ADMINS, &closed).unwrap();
    assert!(!end.contains(&AM));
    let both = [early, later];
    let mut journal = Ledger::default();
    assert!(plan(&[path(&both)], &closed, &journal).is_err());
    journal
        .views
        .insert((early.parent, early.author, early.content), Roster::new());
    let p = plan(&[path(&both)], &closed, &journal).unwrap();
    assert_eq!(p.remaining, end);
    assert!(p.pending.is_empty());
    assert!(!p.continuous.contains(&AM));
    let gap = plan(&[path(&[early])], &closed, &journal).unwrap();
    assert_eq!(gap.pending, closed);
    let new_change = change(advance(early).unwrap(), AM, Refresh, 62);
    assert!(plan(&[path(&[early, new_change])], &closed, &journal).is_err());
    journal
        .views
        .insert((later.parent, later.author, later.content), Roster::new());
    assert!(plan(&[path(&both)], &closed, &journal).is_err());
}

// Group policy and owner recovery are distinct. Check both outcomes after
// every admitted device of a named administrator is withdrawn.
#[test]
fn one_or_two_independent_admin_owners() {
    let revoked = Roster::from([AM, AP]);
    let fresh = e(1, 23);
    let first = change(BASE, CAROL, Prune(&[AM]), 72);
    let other = change(advance(first).unwrap(), CAROL, Prune(&[AP]), 73);
    let offer = change(advance(other).unwrap(), BOB, Add(fresh), 74);
    for separate in [false, true] {
        let admins = if separate { &ADMINS[..] } else { &ADMINS[..1] };
        let a = first.apply(&initial(), admins, &revoked).unwrap();
        let b = other.apply(&a, admins, &revoked).unwrap();
        assert_eq!(b.len(), 4);
        assert!(!b.iter().any(|x| x.owner == AM.owner));
        let permitted = offer.apply(&b, admins, &revoked).is_some();
        assert_eq!(separate, permitted);
    }
}

#[test]
fn selected_completed_admission_is_not_a_losing_invitation() {
    // B admits Eve, then deliberately expels her. A parallel history only refreshes.
    // Both histories exclude Eve at their tips. The Add branch wins.
    let expel = change(advance(ADD).unwrap(), BOB, Evict(&[EVE.owner]), 90);
    let history = [ADD, expel];
    let other = [change(BASE, AM, Refresh, 91)];
    let single = decide(&[path(&history)]).unwrap();
    assert!(single.invite_again.is_empty() && !single.remaining.contains(&EVE));
    for branches in [
        [path(&history), path(&other)],
        [path(&other), path(&history)],
    ] {
        let plan = decide(&branches).unwrap();
        assert_eq!(plan.preferred, path(&history).advertised);
        assert_eq!(plan.settled, single.settled);
        assert!(plan.outstanding.is_empty());
        assert_eq!(plan.remaining, single.remaining);
        assert!(!plan.invite_again.contains(&EVE));
    }
}

#[test]
fn admission_precedes_a_removal_only_on_a_discarded_path() {
    // The losing history both admits and then expels Eve. Alice's winning
    // removal of Carol never includes Eve. There is no concurrent return.
    let right = [
        ADD,
        change(advance(ADD).unwrap(), BOB, Evict(&[EVE.owner]), 94),
    ];
    let left = [REMOVE];
    let lhs = decide(&[path(&left)]).unwrap();
    let rhs = decide(&[path(&right)]).unwrap();
    assert!(lhs.pending.is_empty() && rhs.pending.is_empty());
    assert!(!lhs.remaining.contains(&EVE) && !rhs.remaining.contains(&EVE));
    for p in [[path(&left), path(&right)], [path(&right), path(&left)]] {
        let plan = decide(&p).unwrap();
        assert_eq!(plan.preferred, path(&left).advertised);
        assert!(!plan.remaining.contains(&EVE));
        assert!(!plan.continuous.contains(&EVE));
        assert!(plan.invite_again.is_empty() && plan.pending.is_empty());
        assert_eq!(plan.settled.len(), 2);
        let journal = Ledger {
            settled: plan.settled.clone(),
            ..Ledger::default()
        };
        assert_eq!(plan, self::plan(&p, &Roster::new(), &journal).unwrap());
    }
}

#[test]
fn continuing_return_after_ordered_exclusion_needs_local_review() {
    let again = change(advance(REMOVE).unwrap(), BOB, Add(CAROL), 98);
    let proved = [REMOVE, again];
    let mut l = Ledger::default();
    l.returns.insert((CAROL, advance(again).unwrap()));
    assert_eq!(
        plan(&[path(&proved)], &Roster::new(), &l),
        Err(Hold::ReviewReturn)
    );
    let first = decide(&[path(&[REMOVE])]).unwrap();
    l.settled = first.settled;
    let p = plan(&[path(&proved)], &Roster::new(), &l).unwrap();
    assert!(p.remaining.contains(&CAROL));
    assert!(!p.remaining.contains(&C2ND));
}

#[test]
fn fresh_removal_and_concurrent_add_require_review() {
    // Addition of a new sibling while the other side expels that person.
    let concurrent = [change(BASE, BOB, Add(e(3, 61)), 104)];
    for p in [
        [path(&[REMOVE]), path(&concurrent)],
        [path(&concurrent), path(&[REMOVE])],
    ] {
        assert_eq!(decide(&p), Err(Hold::ReviewReturn));
    }
}

#[test]
fn bounded_recovery_data_still_needs_a_separate_prune_route() {
    let revoked = Roster::from([AM, AP, BOB]);
    let p = plan(&[path(&[])], &revoked, &Ledger::default()).unwrap();
    assert!(!p.has_admin);
    assert_eq!(p.prune, revoked);
    let mut r = initial();
    let mut at = BASE;
    for (label, targets) in [&[AM], &[AP], &[BOB]].into_iter().enumerate() {
        let c = change(at, CAROL, Prune(targets), 110 + label as u8);
        r = c.apply(&r, &ADMINS, &revoked).unwrap();
        at = advance(c).unwrap();
    }
    assert_eq!(r, Roster::from([CAROL, C2ND, DAN]));
    assert!(change(at, CAROL, Add(EVE), 115)
        .apply(&r, &ADMINS, &revoked)
        .is_none());
}

#[test]
fn overlapping_memberships_and_incomplete_side_evidence_stay_on_hold() {
    let selected = [REMOVE];
    let closed = [
        ADD,
        change(advance(ADD).unwrap(), BOB, Evict(&[EVE.owner]), 117),
    ];
    let other = [change(BASE, AP, Add(e(5, 62)), 118)];
    let scenarios = [path(&selected), path(&closed), path(&other)];
    let mut n = 0;
    for i in 0..3 {
        for j in 0..3 {
            if i == j {
                continue;
            }
            let order = [scenarios[i], scenarios[j], scenarios[3 - i - j]];
            assert_eq!(decide(&order), Err(Hold::ReviewReturn));
            n += 1;
        }
    }
    assert_eq!(n, 6);
    let l = Ledger {
        pending: BTreeSet::from([removal(closed[1])]),
        ..Ledger::default()
    };
    assert_eq!(
        plan(&[path(&selected), path(&[ADD])], &Roster::new(), &l),
        Err(Hold::ReviewReturn)
    );
}

// Start with decisions persisted independently on each installed branch.
const SETS: [&[Id]; 3] = [&[CAROL.owner], &[DAN.owner], &[CAROL.owner, DAN.owner]];
fn saved(p: &[Candidate]) -> Ledger {
    let previous = decide(&[path(p)]).unwrap();
    assert!(previous.outstanding.is_empty() && previous.pending.is_empty());
    Ledger {
        settled: previous.settled,
        ..Ledger::default()
    }
}
#[test]
fn reconnect_starting_with_each_actual_prior_decision() {
    let mut seen = 0;
    for a_targets in SETS {
        for b_targets in SETS {
            let a = [change(BASE, AM, Evict(a_targets), 204)];
            let b = [change(BASE, BOB, Evict(b_targets), 205)];
            let left = saved(&a);
            let right = saved(&b);
            let views = [path(&a), path(&b)];
            let expected = decide(&views).unwrap();
            assert_eq!(expected.preferred, advance(a[0]).unwrap());
            for both in [views, [views[1], views[0]]] {
                assert_eq!(plan(&both, &Roster::new(), &left).unwrap(), expected);
                let after = plan(&both, &Roster::new(), &right);
                assert_eq!(after.unwrap(), expected);
                // Evidence and topology are fixed. Only the prior local state varied.
                seen += 1;
            }
        }
    }
    assert_eq!(seen, 18);
}
#[test]
fn settle_again_on_the_selected_installed_path_only() {
    let b = [change(BASE, BOB, Evict(&[DAN.owner]), 205)];
    let old = saved(&b);
    let a = [
        REMOVE,
        change(advance(REMOVE).unwrap(), AM, Evict(&[DAN.owner]), 206),
    ];
    let both = [path(&a), path(&b)];
    let expected = decide(&both).unwrap();
    assert!(expected.outstanding.is_empty() && expected.pending.is_empty());
    assert_eq!(expected.remaining, Roster::from([AM, AP, BOB]));
    assert_eq!(expected.settled[&removal(b[0])], advance(a[1]).unwrap());
    let got = plan(&both, &Roster::new(), &old);
    assert_eq!(got.unwrap(), expected);
    // Without proof of the old settlement, retain the conservative stop.
    assert_eq!(
        plan(&[path(&a)], &Roster::new(), &old),
        Err(Hold::MissingEvidence)
    );
}

#[test]
fn never_move_an_approval_or_accept_an_unsupported_old_point() {
    let old_b = change(BASE, BOB, Evict(&[DAN.owner]), 205);
    let old_at = advance(old_b).unwrap();
    let mut old = saved(&[old_b]);
    let restored = change(old_at, BOB, Add(DAN), 209);
    let wrong = change(BASE, AP, Refresh, 218);
    let both = [path(&[REMOVE]), path(std::slice::from_ref(&old_b))];
    old.returns.insert((DAN, advance(restored).unwrap()));
    assert!(plan(&both, &Roster::new(), &old).is_err());
    let prior = [old_b, restored];
    assert!(plan(&[path(&[REMOVE]), path(&prior)], &Roster::new(), &old).is_err());
    old.returns.clear();
    let concurrent = [
        REMOVE,
        change(advance(REMOVE).unwrap(), AM, Add(e(4, 52)), 220),
    ];
    assert!(plan(&[path(&concurrent), both[1]], &Roster::new(), &old).is_err());
    old.settled.insert(removal(old_b), advance(wrong).unwrap());
    assert!(plan(&[both[0], both[1], path(&[wrong])], &Roster::new(), &old).is_err());
    assert!(plan(&both, &Roster::new(), &old).is_err());
}

// Carry the original evidence through cleanup, an explicit return, then
// replay. Local installation and verified human decisions are fixture inputs.
#[test]
fn a_new_accepted_settlement_survives_later_approved_return_and_replay() {
    let b = [change(BASE, BOB, Evict(&[DAN.owner]), 205)];
    let original = saved(&b);
    let old = removal(b[0]);
    let both = [path(&[REMOVE]), path(&b)];
    let work = plan(&both, &Roster::new(), &original).unwrap();
    assert_eq!(work.pending, Roster::from([DAN]));
    assert_eq!(work.outstanding, BTreeSet::from([old]));
    assert!(!work.settled.contains_key(&old));
    let complete = change(advance(REMOVE).unwrap(), AM, Evict(&[DAN.owner]), 206);
    let kept = [REMOVE, complete];
    let accepted = plan(&[path(&kept), path(&b)], &Roster::new(), &original).unwrap();
    assert!(accepted.pending.is_empty() && accepted.outstanding.is_empty());
    assert_ne!(original.settled[&old], accepted.settled[&old]);
    let mut current = Ledger {
        settled: accepted.settled,
        ..Ledger::default()
    };
    let back = change(advance(complete).unwrap(), AM, Add(DAN), 208);
    let joined = [REMOVE, complete, back];
    let branches = [path(&joined), path(&b)];
    assert_eq!(
        plan(&branches, &Roster::new(), &current),
        Err(Hold::ReviewReturn)
    );
    current.returns.insert((DAN, advance(back).unwrap()));
    let approved = plan(&branches, &Roster::new(), &current).unwrap();
    assert!(approved.remaining.contains(&DAN));
    assert!(!approved.continuous.contains(&DAN));
    current.pending.insert(old);
    let after = plan(&[branches[1], branches[0]], &Roster::new(), &current).unwrap();
    assert_eq!(approved, after);
    assert!(after.pending.is_empty());
}

#[test]
fn a_later_verified_completion_on_the_other_path_is_historical_only() {
    let lost = change(BASE, BOB, Evict(&[DAN.owner]), 201);
    let branch = [lost, change(advance(lost).unwrap(), BOB, Refresh, 202)];
    let journal = saved(&branch);
    let before = journal.settled.clone();
    let both = [path(&[REMOVE]), path(&branch)];
    let fresh = plan(&both, &Roster::new(), &journal).unwrap();
    assert_eq!(fresh.pending, Roster::from([DAN]));
    assert_eq!(fresh.outstanding, BTreeSet::from([removal(lost)]));
    assert_eq!(journal.settled, before);
    let incomplete = [both[0], path(&branch[..1])];
    assert_eq!(
        plan(&incomplete, &Roster::new(), &journal),
        Err(Hold::MissingEvidence)
    );
}
