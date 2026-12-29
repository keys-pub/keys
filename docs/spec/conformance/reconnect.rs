//! Reconciliation policy on top of checked MLS transitions. Values for transcript
//! hashes and proposal contents are provider stand-ins. This code holds no MLS keys.
use super::super::{bytes, context, fixtures, VERSION};
use super::*;
use std::collections::{BTreeMap, BTreeSet};

const FOUR: [Id; 4] = [ALICE, BOB, CAROL, DAN];

fn advance(item: Candidate) -> Option<Parent> {
    Some(Parent {
        group: item.parent.group,
        epoch: item.parent.epoch.checked_add(1)?,
        transcript: item.content, // fixture label for the provider's resulting hash
    })
}

// Each offered path must start at a previously verified common checkpoint.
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

#[derive(Debug, PartialEq, Eq)]
struct Plan {
    preferred: Parent,
    split: bool,
    // Execute pending removals as new MLS operations before replacing leaves.
    pending: BTreeSet<Id>,
    remaining: BTreeSet<Id>,
    invite_again: BTreeSet<Id>,
    sponsors: BTreeSet<Id>,
    continuous: BTreeSet<Id>,
    stranded: BTreeSet<(u64, Id)>,
}

// Public evidence can choose a path but cannot install it. Roster and admin
// bindings at BASE are local inputs. These examples have one target per change.
fn plan(members: &[Id], admins: &[Id], paths: &[Path], carried: &[Id]) -> Option<Plan> {
    let initial = BTreeSet::from_iter(members.iter().copied());
    let shared = paths
        .first()?
        .items
        .iter()
        .enumerate()
        .take_while(|(index, item)| paths.iter().all(|p| p.items.get(*index) == Some(*item)))
        .count();
    let mut at_split = initial.clone();
    let mut known = BTreeMap::new();
    let mut removals = BTreeSet::from_iter(carried.iter().copied());
    let mut admissions = BTreeSet::new();
    let mut readmitted = false;
    let mut checked = Vec::new();
    for path in paths {
        if path.items.len() > 1024 {
            return None;
        }
        let mut tip = BASE;
        let mut roster = initial.clone();
        let mut excluded = BTreeSet::new();
        for (index, &item) in path.items.iter().enumerate() {
            if item.parent != tip || !item.permitted(admins) || !roster.contains(&item.author) {
                return None;
            }
            let key = (tip.epoch, tip.transcript, item.author);
            if known.insert(key, item).is_some_and(|old| old != item) {
                return None;
            }
            match item.change {
                Remove(i) => {
                    if i == item.author || !roster.remove(&i) {
                        return None;
                    }
                    if index >= shared {
                        removals.insert(i);
                        excluded.insert(i);
                    }
                }
                Add(i) => {
                    if roster.len() >= 256 || !roster.insert(i) {
                        return None;
                    }
                    if index >= shared {
                        readmitted |= excluded.contains(&i);
                        admissions.insert(i);
                    }
                }
                Repair(i) if i == item.author || !roster.contains(&i) => return None,
                Refresh | RotateInPlace(_) | Repair(_) => {}
            }
            if index + 1 == shared {
                at_split = roster.clone();
            }
            tip = advance(item)?;
        }
        if tip != path.advertised {
            return None;
        }
        checked.push((path, roster));
    }
    let (chosen, roster) = checked.iter().min_by(|(a, _), (b, _)| {
        a.items
            .iter()
            .zip(b.items)
            .find(|(x, y)| x != y)
            .map(|(x, y)| x.rank().cmp(&y.rank()))
            // Only genuine prefixes use length.
            .unwrap_or_else(|| b.items.len().cmp(&a.items.len()))
    })?;
    let split = paths.iter().any(|p| !chosen.items.starts_with(p.items));
    if split && readmitted || admissions.iter().any(|i| carried.contains(i)) {
        return None;
    }
    if !split {
        // An authenticated ordinary re-admission on a single path is catch-up.
        removals.retain(|i| carried.contains(i));
        at_split = roster.clone();
    }
    let sponsors: BTreeSet<_> = admins
        .iter()
        .copied()
        .filter(|i| at_split.contains(i) && !removals.contains(i))
        .collect();
    if split && sponsors.is_empty() {
        return None;
    }
    Some(Plan {
        preferred: chosen.advertised,
        split,
        pending: roster.intersection(&removals).copied().collect(),
        remaining: roster.difference(&removals).copied().collect(),
        invite_again: admissions
            .difference(roster)
            .filter(|i| !removals.contains(*i))
            .copied()
            .collect(),
        sponsors,
        continuous: at_split.difference(&removals).copied().collect(),
        stranded: paths
            .iter()
            .filter(|p| !chosen.items.starts_with(p.items))
            .map(|p| (p.advertised.epoch, p.advertised.transcript))
            .collect(),
    })
}

fn change(parent: Parent, author: Id, change: Change, label: u8) -> Candidate {
    Candidate {
        parent,
        author,
        change,
        content: [label; HASH_LEN],
    }
}

#[test]
fn an_in_place_rotation_on_another_branch_never_reinstates_a_removed_member() {
    let rotate = [change(BASE, CAROL, RotateInPlace(CAROL), 61)];
    let removal = [REMOVE];
    for pair in [
        [path(&rotate), path(&removal)],
        [path(&removal), path(&rotate)],
    ] {
        let p = plan(&MEMBERS, &ADMINS, &pair, &[]).unwrap();
        assert!(p.split);
        assert_eq!(p.preferred, path(&removal).advertised);
        assert!(!p.remaining.contains(&CAROL));
        assert!(!p.continuous.contains(&CAROL));
        assert!(!p.invite_again.contains(&CAROL));
    }
    let wrong = [change(BASE, ALICE, RotateInPlace(CAROL), 62)];
    assert!(plan(&MEMBERS, &ADMINS, &[path(&wrong)], &[]).is_none());
}

#[test]
fn a_behind_peer_uses_the_existing_chain() {
    let short = [REMOVE];
    let long = [REMOVE, change(advance(REMOVE).unwrap(), BOB, Refresh, 11)];
    for pair in [[path(&short), path(&long)], [path(&long), path(&short)]] {
        let p = plan(&MEMBERS, &ADMINS, &pair, &[]).unwrap();
        assert!(!p.split);
        assert_eq!(p.preferred, path(&long).advertised);
        assert!(p.pending.is_empty());
    }
    assert!(
        !plan(&MEMBERS, &ADMINS, &[path(&short); 2], &[])
            .unwrap()
            .split
    );
}

#[test]
fn both_removals_survive_then_replace_the_stranded_leaf_in_place() {
    let a = [REMOVE];
    let b = [change(BASE, BOB, Remove(DAN), 12)];
    let pair = [path(&a), path(&b)];
    let p = plan(&FOUR, &ADMINS, &pair, &[]).unwrap();
    assert_eq!(
        plan(&FOUR, &ADMINS, &[pair[1], pair[0]], &[]).as_ref(),
        Some(&p)
    );
    assert!(p.split);
    assert_eq!(p.preferred, advance(REMOVE).unwrap());
    assert_eq!(p.pending, BTreeSet::from([DAN]));
    assert_eq!(p.remaining, BTreeSet::from(ADMINS));

    let remove_dan = change(p.preferred, ALICE, Remove(DAN), 13);
    let target = advance(remove_dan).unwrap();
    let repair = change(target, ALICE, Repair(BOB), 14);
    let repaired = [REMOVE, remove_dan, repair];
    let next = plan(&FOUR, &ADMINS, &[path(&repaired), path(&b)], &[]).unwrap();
    assert_eq!(next.remaining, p.remaining);
    assert!(next.pending.is_empty());
    assert_eq!(next.preferred.group, BASE.group);
    assert_eq!(next.preferred.epoch, BASE.epoch + 3);

    let mut round = Round::new(target, &ADMINS, &ADMINS, ALICE);
    round.observe(repair);
    assert_eq!(
        round.finish(true),
        Decision::Install {
            winner: ALICE,
            release_welcome: true,
            unresolved_removal: false,
        }
    );
}

#[test]
fn a_longer_fork_cannot_revive_a_removal_or_import_an_admission() {
    let a = [REMOVE];
    let b = [ADD, change(advance(ADD).unwrap(), BOB, Refresh, 15)];
    let p = plan(&MEMBERS, &ADMINS, &[path(&b), path(&a)], &[]).unwrap();
    assert!(p.split);
    assert_eq!(p.preferred, path(&a).advertised);
    assert_eq!(p.remaining, BTreeSet::from(ADMINS));
    assert_eq!(p.invite_again, BTreeSet::from([DAN]));
    // Another synchronization with only the preferred history cannot clear a duty.
    let p = plan(&FOUR, &ADMINS, &[path(&a)], &[DAN]).unwrap();
    assert_eq!(p.pending, BTreeSet::from([DAN]));
}

#[test]
fn three_forks_converge_on_the_same_plan_in_every_delivery_order() {
    let admins = [ALICE, BOB, CAROL];
    let a = [change(BASE, ALICE, Refresh, 20)];
    let b = [change(BASE, BOB, Remove(DAN), 21)];
    let c = [change(BASE, CAROL, Add([9; HASH_LEN]), 22)];
    let (a, b, c) = (path(&a), path(&b), path(&c));
    let expected = plan(&FOUR, &admins, &[a, b, c], &[]).unwrap();
    assert_eq!(expected.preferred, b.advertised);
    assert_eq!(expected.remaining, BTreeSet::from(admins));
    for order in [
        [a, b, c],
        [a, c, b],
        [b, a, c],
        [b, c, a],
        [c, a, b],
        [c, b, a],
    ] {
        assert_eq!(plan(&FOUR, &admins, &order, &[]).as_ref(), Some(&expected));
    }
}

#[test]
fn unresolved_authority_or_incomplete_evidence_never_selects_a_fallback() {
    let a = [REMOVE];
    for other in [
        change(BASE, ALICE, Refresh, 15), // same author, distinct signed action
        change(BASE, CAROL, Remove(BOB), 16), // not an administrator
        change(BASE, BOB, Repair(CAROL), 17), // checked separately below
        change(BASE, BOB, Repair(BOB), 18), // cannot replace one's own leaf
        change(
            Parent {
                transcript: [0; HASH_LEN],
                ..BASE
            },
            BOB,
            Refresh,
            19,
        ),
    ] {
        let b = [other];
        let decision = plan(&MEMBERS, &ADMINS, &[path(&a), path(&b)], &[]);
        if other.change == Repair(CAROL) {
            assert!(!decision.unwrap().remaining.contains(&CAROL));
        } else {
            assert!(decision.is_none());
        }
    }
    let missing = Path {
        items: &[],
        advertised: advance(REMOVE).unwrap(),
    };
    assert!(plan(&MEMBERS, &ADMINS, &[path(&a), missing], &[]).is_none());
    let x = [change(BASE, ALICE, Remove(BOB), 20)];
    let y = [change(BASE, BOB, Remove(ALICE), 21)];
    assert!(plan(&MEMBERS, &ADMINS, &[path(&x), path(&y)], &[]).is_none());
    let readmitted = [
        REMOVE,
        change(advance(REMOVE).unwrap(), BOB, Add(CAROL), 22),
    ];
    let concurrent = [change(BASE, BOB, Refresh, 23)];
    assert!(plan(
        &MEMBERS,
        &ADMINS,
        &[path(&readmitted), path(&concurrent)],
        &[]
    )
    .is_none());
    let catch_up = plan(&MEMBERS, &ADMINS, &[path(&readmitted), path(&a)], &[]).unwrap();
    assert!(!catch_up.split);
    assert!(catch_up.remaining.contains(&CAROL));
}

// Only after authentication on an independent direct channel. These bytes live
// inside the new KeyPackage's signature. Its reference must match the Welcome.
fn binding(target: Parent, sponsor: Id, exchange: [u8; 32]) -> Vec<u8> {
    [
        &[VERSION][..],
        &target.group,
        &target.epoch.to_be_bytes(),
        &target.transcript,
        &sponsor,
        &exchange,
    ]
    .concat()
}

#[test]
fn swift_probe_and_keypackage_extension_agree_on_the_target() {
    let v = fixtures();
    let ctx = context(&v);
    let target = Parent {
        group: ctx.group,
        epoch: ctx.epoch,
        transcript: [36; HASH_LEN],
    };
    let reference = bytes(&v["repair"]);
    let exchange = [37; 32];
    assert_eq!(reference.len(), 185);
    assert_eq!(reference, binding(target, ctx.sender, exchange));
    assert_ne!(reference, binding(target, BOB, exchange));
    assert_ne!(reference, binding(target, ctx.sender, [39; 32]));
    let probe = bytes(&v["probe"]);
    assert_eq!(probe.len(), 123);
    assert_eq!(
        probe,
        [
            &[VERSION, 7][..],
            &[38; 32],
            &ctx.group,
            &exchange,
            &[1],
            &[0; 8]
        ]
        .concat()
    );
    assert_eq!(assemble(ctx.group, exchange, 1, &[probe]), Some(Vec::new()));
}

// Bound each input before assembly. Authentication, message deduplication and
// matching the expected peer and exchange precede this framing check.
const PART: usize = 65_536;
fn assemble(group: Id, exchange: [u8; 32], op: u8, frames: &[Vec<u8>]) -> Option<Vec<u8>> {
    let mut total = None;
    let mut slices = BTreeMap::new();
    for frame in frames {
        let (hdr, data) = frame.split_at_checked(123)?;
        if hdr[..2] != [VERSION, 7]
            || hdr[34..82] != group
            || hdr[82..114] != exchange
            || hdr[114] != op
            || !(1..=6).contains(&op)
        {
            return None;
        }
        let size = u32::from_be_bytes(hdr[115..119].try_into().ok()?) as usize;
        let offset = u32::from_be_bytes(hdr[119..123].try_into().ok()?) as usize;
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
    a[114] = 4;
    a[115..119].copy_from_slice(&((PART + 1) as u32).to_be_bytes());
    let mut b = a.clone();
    b[2] ^= 1; // distinct message ID
    b[119..123].copy_from_slice(&(PART as u32).to_be_bytes());
    b.push(2);
    a.resize(123 + PART, 1);
    let read = |frames: &[Vec<u8>]| assemble(group, exchange, 4, frames);
    let result = read(&[b.clone(), a.clone(), b.clone()]).unwrap();
    assert_eq!(result.len(), PART + 1);
    assert!(result[..PART].iter().all(|&octet| octet == 1));
    assert_eq!(result[PART], 2);
    assert!(read(std::slice::from_ref(&a)).is_none());
    assert!(read(&[a.clone(), vec![1; 122]]).is_none());
    for i in [0, 1, 34, 81, 82, 113, 114, 115, 118, 119, 122, 123] {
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
    requester: Id,
    sponsor: Id,
    working_epoch: Id,
    package: Id,
}

#[derive(Clone, Copy)]
struct ResultView {
    transition: Candidate,
    welcome: Parent,
    signer: Id,
    package: Id,
    working_epoch: Id,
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
        || !plan.sponsors.contains(&r.sponsor)
        || !plan.remaining.contains(&r.requester)
        || !plan.continuous.contains(&r.requester)
        || !plan.stranded.contains(&(active.epoch, active.transcript))
        || r.sponsor == r.requester
        || active != r.source
        || active.group != r.target.group
        || plan.preferred != r.target
        || extension != binding(r.target, r.sponsor, r.exchange)
        || c.parent != r.target
        || c.author != r.sponsor
        || c.change != Repair(r.requester)
        || result.signer != r.sponsor
        || result.package != r.package
        || result.working_epoch != r.working_epoch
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
    let p = plan(&MEMBERS, &ADMINS, &[path(&a), path(&b)], &[]).unwrap();
    let r = Reservation {
        source: path(&b).advertised,
        target: p.preferred,
        exchange: [20; 32],
        requester: BOB,
        sponsor: ALICE,
        working_epoch: [21; HASH_LEN],
        package: [22; HASH_LEN],
    };
    let extension = binding(r.target, r.sponsor, r.exchange);
    let transition = change(r.target, ALICE, Repair(BOB), 23);
    let result = ResultView {
        transition,
        welcome: advance(transition).unwrap(),
        signer: ALICE,
        working_epoch: r.working_epoch,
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

    // A different parent, sponsor, invitation, working key or output cannot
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
            working_epoch: [0; HASH_LEN],
            ..result
        },
        ResultView {
            welcome: r.source,
            ..result
        },
        ResultView {
            transition: change(r.source, ALICE, Repair(BOB), 23),
            ..result
        },
        ResultView {
            transition: change(r.target, ALICE, Repair(CAROL), 23),
            ..result
        },
        ResultView {
            transition: change(r.target, ALICE, Add(BOB), 23),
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
