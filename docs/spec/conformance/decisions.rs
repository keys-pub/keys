//! Control framing plus policy over a locally verified parent. Test labels
//! stand for provider-authenticated actions, never for a remote "settled" bit.
use super::*;
#[path = "sync.rs"]
pub(super) mod wire;
use wire::{fetch, heads, path_data, reference, requested, Inventory, Point};

pub(super) fn point(p: Parent) -> Point {
    [&p.epoch.to_be_bytes()[..], &p.transcript]
        .concat()
        .try_into()
        .unwrap()
}
fn id(c: Candidate) -> Id {
    reference(
        &c.parent.group,
        &point(c.parent),
        &c.author.encode().try_into().unwrap(),
        &c.content,
    )
    .unwrap()
}
fn inventory(c: Candidate, tag: Id) -> Inventory {
    Inventory::from([(id(c), tag)])
}
fn encode_heads(points: &[Parent], list: &Inventory) -> Vec<u8> {
    let mut v = (points.len() as u16).to_be_bytes().to_vec();
    for p in points {
        v.extend(point(*p));
    }
    v.extend((list.len() as u16).to_be_bytes());
    for (k, t) in list {
        v.extend(k);
        v.extend(t);
    }
    v
}
fn side(c: Candidate, tag: Id) -> Vec<u8> {
    // Single synthetic action (48 bytes) and MLS V(tag) for the policy test.
    [
        &point(c.parent)[..],
        &[0, 0],
        &97u32.to_be_bytes(),
        &c.content,
        &[48],
        &tag,
    ]
    .concat()
}

// Equal-head case only. Use the application's verified action store at
// the known parent in place of MLS. Real records are exercised in mls/.
fn checked_sides(
    bytes: &[u8],
    requested: &BTreeSet<Id>,
    advertised: &Inventory,
    verified: &[Candidate],
) -> Option<BTreeSet<Removal>> {
    let mut missing = requested.clone();
    let mut result = BTreeSet::new();
    let mut prev = None;
    for (parent, record) in path_data(bytes, 0)?.sides {
        let c = verified
            .iter()
            .find(|c| point(c.parent) == parent && record.commit.get(..48) == Some(&c.content))?;
        if record.proposal.is_some()
            || prev.is_some_and(|p| p >= (parent, c.content))
            || !matches!(c.change, Evict(_))
            || c.parent != BASE
            || c.apply(&initial(), &ADMINS, &Roster::new()).is_none()
            || !missing.remove(&id(*c))
            || record.commit[48..] != [&[48][..], advertised.get(&id(*c))?].concat()
        {
            return None;
        }
        prev = Some((parent, c.content));
        result.extend(removals(*c));
    }
    missing.is_empty().then_some(result)
}

#[test]
fn never_installed_sibling_reaches_a_peer_with_the_same_head() {
    let loser = change(BASE, BOB, Evict(&[DAN.owner]), 46);
    let mut round = Round::new(AP);
    for c in [REMOVE, loser, loser] {
        round.observe(c);
    }
    assert!(matches!(
        round.finish(true),
        Decision::Install {
            unresolved_removal: true,
            ..
        }
    ));
    assert!(round.candidates.is_empty());
    assert_eq!(round.removals, [REMOVE, loser]);
    let tip = advance(REMOVE).unwrap();
    let same = [REMOVE];
    let paths = [path(&same), path(&same)];
    assert!(decide(&paths).unwrap().pending.is_empty());
    let mut advertised = inventory(REMOVE, [7; 48]);
    let local = advertised.clone();
    let tag = [8; 48];
    advertised.extend(inventory(loser, tag));
    let (points, hints) = heads(&encode_heads(&[BASE, tip], &advertised)).unwrap();
    let req = fetch(point(tip), &points, &hints, &local).unwrap();
    let (n, need) = requested(&req, &points, &advertised).unwrap();
    assert_eq!(n, 0);
    assert_eq!(need, BTreeSet::from([id(loser)]));
    let src = [&[0, 0, 0, 1][..], &side(loser, tag)].concat();
    let receive = |data: &[u8]| checked_sides(data, &need, &hints, &round.removals);
    let mut journal = Ledger {
        pending: receive(&src).unwrap(),
        ..Ledger::default()
    };
    let agreed = plan(&paths, &Roster::new(), &journal).unwrap();
    assert!(!agreed.split && agreed.preferred == tip);
    assert_eq!(agreed.pending, Roster::from([DAN]));
    for i in 0..src.len() {
        let mut wrong = src.clone();
        wrong[i] ^= 1;
        assert!(receive(&wrong).is_none(), "byte {i}");
    }
    assert!(receive(&[0, 0, 0, 0]).is_none());
    assert!(checked_sides(&src, &need, &hints, &[]).is_none());
    assert!(receive(&[&[0, 0, 0, 2][..], &src[4..], &src[4..]].concat()).is_none());
    assert!(receive(&[&[0, 0, 0, 1][..], &side(REMOVE, [7; 48])].concat()).is_none());

    // Both the carried and the on-path decision need local settlement.
    let exclude = change(tip, AM, Evict(&[DAN.owner]), 53);
    let excluded = [REMOVE, exclude];
    let done = plan(&[path(&excluded)], &Roster::new(), &journal).unwrap();
    assert!(done.outstanding.is_empty());
    journal.settled = done.settled;
    let back = change(advance(exclude).unwrap(), AM, Add(DAN), 54);
    let restored = [REMOVE, exclude, back];
    assert_eq!(
        plan(&[path(&restored)], &Roster::new(), &journal),
        Err(Hold::ReviewReturn)
    );
    journal.returns.insert((DAN, advance(back).unwrap()));
    journal.pending.extend(receive(&src).unwrap()); // old evidence replay
    let ok = plan(&[path(&restored)], &Roster::new(), &journal).unwrap();
    assert!(ok.pending.is_empty() && ok.remaining.contains(&DAN));
    assert!(fetch(point(tip), &points, &hints, &inventory(loser, [9; 48])).is_none());
}

#[test]
fn swift_equal_head_fetch_and_strict_bounds() {
    let v = fixtures();
    let msg = bytes(&v["sync"]["heads"]);
    let query = bytes(&v["sync"]["fetch"]);
    assert_eq!(msg.len(), 156);
    assert_eq!(query.len(), 162);
    let (points, hints) = heads(&msg).unwrap();
    assert_eq!(points.len(), 1);
    assert_eq!(hints, Inventory::from([([98; 48], [99; 48])]));
    assert_eq!(
        fetch(points[0], &points, &hints, &Inventory::new()),
        Some(query.clone())
    );
    assert_eq!(
        requested(&query, &points, &hints),
        Some((0, BTreeSet::from([[98; 48]])))
    );
    for n in 0..msg.len() {
        assert!(heads(&msg[..n]).is_none());
    }
    for n in 0..query.len() {
        assert!(requested(&query[..n], &points, &hints).is_none());
    }
    assert!(requested(&query, &points, &Inventory::new()).is_none());
    for n in [0, 1026, 65535u16] {
        let mut b = msg.clone();
        b[..2].copy_from_slice(&n.to_be_bytes());
        assert!(heads(&b).is_none());
    }
    let mut repeated = msg.clone();
    repeated[59] = 2;
    repeated.extend(&msg[60..]);
    assert!(heads(&repeated).is_none());
    repeated[156] = 3;
    assert!(heads(&repeated).is_none());
    assert!(heads(&encode_heads(&[BASE, BASE], &Inventory::new())).is_none());
    let ok = [0, 1, 0, 1, 0, 0, 0, 1, 7, 0, 0, 0, 1, 8, 0, 0];
    let data = path_data(&ok, 1).unwrap();
    assert_eq!(data.installed[0].proposal.unwrap(), [7]);
    assert_eq!(data.installed[0].commit, [8]);
    for n in 0..ok.len() {
        assert!(path_data(&ok[..n], 1).is_none());
    }
    assert!(path_data(&ok, 0).is_none());
    let mut bad = ok;
    bad[3] = 2;
    assert!(path_data(&bad, 1).is_none());
    bad = ok;
    bad[4] = 1;
    assert!(path_data(&bad, 1).is_none());
    bad = ok;
    bad[14] = 4;
    assert!(path_data(&bad, 1).is_none());
    assert!(path_data(&[&ok[..], &[0]].concat(), 1).is_none());
}

#[test]
fn conflicting_uninstalled_actions_from_one_author_require_review() {
    let a = change(BASE, BOB, Evict(&[CAROL.owner]), 81);
    let b = change(BASE, BOB, Evict(&[DAN.owner]), 82);
    let journal = Ledger {
        pending: BTreeSet::from([removal(a), removal(b)]),
        ..Ledger::default()
    };
    assert_eq!(
        plan(&[path(&[REMOVE])], &Roster::new(), &journal),
        Err(Hold::ConflictingActions)
    );
}

#[test]
fn same_tip_still_fetches_every_missing_hint() {
    let mut history = Vec::new();
    for n in 1u64..=1025 {
        history.push(Parent {
            group: BASE.group,
            epoch: n,
            transcript: hash(&n.to_be_bytes()),
        });
    }
    history[BASE.epoch as usize - 1] = BASE;
    let tip = *history.last().unwrap();
    let lost = change(BASE, BOB, Evict(&[DAN.owner]), 46);
    let marker = [8; 48];
    let local = Inventory::new();
    for list in [&local, &inventory(lost, marker)] {
        let large = encode_heads(&history, list);
        let ordered: Vec<_> = history.iter().copied().map(point).collect();
        let small = wire::advertise(&point(tip), &ordered, list).unwrap();
        assert_eq!(
            wire::advertise(&point(history[1023]), &ordered, list),
            Some(encode_heads(&history[1023..], list))
        );
        assert_eq!(small, encode_heads(&[tip], list));
        for wrong in [&[][..], &[0; 56], &[1; 55], &[1; 57]] {
            assert!(wire::advertise(wrong, &ordered, list).is_none());
        }
        let (all, inventory_a) = heads(&large).unwrap();
        let (current, inventory_b) = heads(&small).unwrap();
        assert_eq!(inventory_a, inventory_b);
        let query = fetch(point(tip), &all, &inventory_a, &local).unwrap();
        assert_eq!(
            query,
            fetch(point(tip), &current, &inventory_b, &local).unwrap()
        );
        let (distance, need) = requested(&query, &current, &inventory_b).unwrap();
        assert_eq!(distance, 0);
        assert_eq!(need.len(), list.len());
        assert_eq!(large.len() - small.len(), 56 * 1024);
        assert_eq!(small.len(), 60 + 96 * list.len());
        if !list.is_empty() {
            let msg = [&[0, 0, 0, 1][..], &side(lost, marker)].concat();
            let verified = checked_sides(&msg, &need, &inventory_b, &[lost]).unwrap();
            assert_eq!(verified, BTreeSet::from([removal(lost)]));
            assert!(fetch(
                point(tip),
                &current,
                &inventory_b,
                &inventory(lost, [9; 48])
            )
            .is_none());
        }
        let older = point(history[1023]);
        assert!(fetch(older, &current, &inventory_b, &local).is_none());
        assert!(fetch(older, &all, &inventory_a, &local).is_some());
    }
}

#[test]
fn one_signed_batch_produces_all_owner_obligations_and_separate_returns() {
    let action = change(BASE, AM, Evict(&[CAROL.owner, DAN.owner]), 128);
    let all = [CAROL, C2ND, DAN];
    assert!(action.matches_removes(&initial(), &all, &Roster::new()));
    for subset in [&all[1..], &all[..2]] {
        assert!(!action.matches_removes(&initial(), subset, &Roster::new()));
    }
    let covered: BTreeSet<_> = removals(action).collect();
    assert_eq!(covered.len(), 2);
    let tag = [11; 48];
    let hints = inventory(action, tag);
    assert_eq!(hints.len(), 1);
    let body = [&[0, 0, 0, 1][..], &side(action, tag)].concat();
    let batch = checked_sides(&body, &BTreeSet::from([id(action)]), &hints, &[action]).unwrap();
    assert_eq!(batch, covered);
    let mut ledger = Ledger {
        pending: batch,
        ..Ledger::default()
    };
    let held = plan(&[path(&[])], &Roster::new(), &ledger).unwrap();
    assert_eq!(held.outstanding, covered);
    assert_eq!(held.pending, Roster::from(all));
    let point = advance(action).unwrap();
    let closed = plan(&[path(&[action])], &Roster::new(), &ledger).unwrap();
    assert_eq!(closed.settled.len(), 2);
    ledger.settled = closed.settled;
    let admit = change(point, BOB, Add(CAROL), 129);
    let history = [action, admit];
    let path = [path(&history)];
    assert_eq!(
        plan(&path, &Roster::new(), &ledger),
        Err(Hold::ReviewReturn)
    );
    ledger.returns.insert((CAROL, advance(admit).unwrap()));
    let result = plan(&path, &Roster::new(), &ledger).unwrap();
    assert!(result.remaining.contains(&CAROL));
    assert!(!result.remaining.contains(&C2ND) && !result.remaining.contains(&DAN));
    assert!(result.outstanding.is_empty() && result.invite_again.is_empty());
    assert_eq!(result.settled, ledger.settled);
}

// Authentication supplies both endpoints and the independent route. The
// package checker supplies a binding for exactly the bytes it verified.
#[derive(Clone)]
struct Reserved {
    offer: Offer,
    route: Id,
    used: bool,
}
#[derive(Clone, Copy)]
struct Channel {
    sender: E,
    receiver: E,
    route: Id,
}
fn accept<'a>(
    frame: &'a [u8],
    channel: Channel,
    entries: &mut [Reserved],
    current: &Offer,
    parent: &[E],
    kind: u8,
    verify: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
) -> Option<&'a [u8]> {
    let (nonce, raw) = wire::acceptance(frame)?;
    let mut matches = entries.iter_mut().filter(|r| {
        r.offer.nonce == nonce
            && r.route == channel.route
            && r.offer.target == channel.sender
            && r.offer.initiator == channel.receiver
    });
    let only = matches.next()?;
    if matches.next().is_some()
        || only.used
        || only.offer.encode()? != current.encode()?
        || !current.valid(parent, kind, &verify(raw)?)
    {
        return None;
    }
    only.used = true;
    Some(raw)
}

#[test]
fn acceptance_needs_one_exact_approved_offer_on_the_verified_channel() {
    let r = super::repair::example_offer();
    let mut ordinary = r.clone();
    ordinary.intent = 2;
    ordinary.target = EVE;
    ordinary.roster = initial().into_iter().chain([EVE]).collect();
    ordinary.replacements.clear();
    for o in [ordinary, r] {
        let current = Reserved {
            offer: o.clone(),
            route: [45; 48],
            used: false,
        };
        let channel = Channel {
            sender: o.target,
            receiver: o.initiator,
            route: current.route,
        };
        let raw = vec![33; 65536]; // framing boundary only, real packages in mls/delivery.rs
        let frame = [&[C2, 6][..], &[53; 32], &o.nonce, &raw].concat();
        assert_eq!(frame.len(), 65602);
        let verify = |b: &[u8]| if b == raw { o.binding() } else { None };
        let read = |m: &[u8], route: Channel, reservations: &mut [Reserved], now: &Offer| {
            accept(m, route, reservations, now, &MEMBERS, 1, verify).is_some()
        };
        let mut live = [current.clone()];
        let mut stale = o.clone();
        stale.epoch += 1;
        assert!(!read(&frame, channel, &mut live, &stale));
        let mut wrong_group = o.clone();
        wrong_group.policy.random[0] ^= 1;
        assert!(!read(&frame, channel, &mut live, &wrong_group));
        for route in [
            Channel {
                sender: AM,
                ..channel
            },
            Channel {
                receiver: DAN,
                ..channel
            },
            Channel {
                route: [1; 48],
                ..channel
            },
        ] {
            assert!(!read(&frame, route, &mut live, &o));
        }
        let mut duplicate = [current.clone(), current.clone()];
        assert!(!read(&frame, channel, &mut duplicate, &o));
        for i in [0, 1, 34, 65, 66, 65601] {
            let mut different = frame.clone();
            different[i] ^= 1;
            assert!(!read(&different, channel, &mut live, &o));
        }
        let mut extra = frame.clone();
        extra.push(0);
        assert!(wire::acceptance(&extra).is_none() && wire::acceptance(&frame[..66]).is_none());
        assert!(
            accept(&frame, channel, &mut live, &o, &MEMBERS, 1, |_| Some(
                vec![1; 82]
            ))
            .is_none()
        );
        // Matching bytes alone cannot authorize the wrong kind of chat.
        let mut invalid = current.clone();
        invalid.offer.result_kind = 0;
        let offer = invalid.offer.clone();
        assert!(
            accept(&frame, channel, &mut [invalid], &offer, &MEMBERS, 1, |_| {
                offer.binding()
            })
            .is_none()
        );
        assert!(read(&frame, channel, &mut live, &o));
        assert!(!read(&frame, channel, &mut live, &o));
    }
}

#[test]
fn only_a_full_nonzero_probe_and_no_replace_operation_are_accepted() {
    let v = fixtures();
    let probe = bytes(&v["probe"]);
    let group = context(&v).group;
    let dest = examples(&v)[1];
    let exchange = [37; 32];
    for (op, n) in [
        (1, 0),
        (1, 55),
        (1, 56),
        (1, 57),
        (5, 56),
        (5, 1024),
        (8, 1),
    ] {
        let mut frame = probe.clone();
        frame[210] = op;
        frame[211..215].copy_from_slice(&(n as u32).to_be_bytes());
        frame.resize(219 + n, 0);
        if n == 56 {
            frame[219..227].fill(0);
        }
        assert!(assemble(group, dest, exchange, op, &[frame]).is_none());
    }
}

fn range() -> Vec<Point> {
    (1u64..=1025)
        .map(|epoch| {
            if epoch == BASE.epoch {
                point(BASE)
            } else {
                point(Parent {
                    group: BASE.group,
                    epoch,
                    transcript: hash(&epoch.to_be_bytes()),
                })
            }
        })
        .collect()
}
#[test]
fn all_recognized_positions_retain_the_same_fetch() {
    let h = range();
    let lost = change(BASE, BOB, Evict(&[DAN.owner]), 46);
    let mark = [8; 48];
    let none = Inventory::new();
    let one = inventory(lost, mark);
    let bad = inventory(lost, [9; 48]);
    let mut total = 0;
    for list in [&none, &one] {
        for (i, common) in h.iter().enumerate() {
            let old = wire::advertise(&h[0], &h, list).unwrap();
            let new = wire::advertise(common, &h, list).unwrap();
            let (prior, all) = heads(&old).unwrap();
            let (short, kept) = heads(&new).unwrap();
            assert_eq!(short, h[i..]);
            assert_eq!(kept, all);
            assert_eq!(&kept, list);
            assert_eq!(new.len(), 4 + 56 * (h.len() - i) + 96 * list.len());
            for local in [&none, &one, &bad] {
                let was = fetch(*common, &prior, &all, local);
                let now = fetch(*common, &short, &kept, local);
                assert_eq!(was, now);
                if let Some(query) = now {
                    let result = requested(&query, &short, &kept).unwrap();
                    assert_eq!(result, requested(&query, &prior, &all).unwrap());
                    assert_eq!(result.0, h.len() - i - 1);
                    assert_eq!(
                        result.1.len(),
                        usize::from(local.is_empty() && !list.is_empty())
                    );
                } else {
                    assert_eq!((list, local), (&one, &bad));
                }
                total += 1;
            }
            if i == 1023 && !list.is_empty() {
                assert_eq!((old.len(), new.len()), (57_500, 212));
            }
        }
    }
    assert_eq!(total, 6150);
}
#[test]
fn a_hint_from_before_the_common_point_is_still_required() {
    let h = range();
    let lost = change(BASE, BOB, Evict(&[DAN.owner]), 46);
    let mark = [8; 48];
    let list = inventory(lost, mark);
    let encoded = wire::advertise(&h[1023], &h, &list).unwrap();
    let (pts, hints) = heads(&encoded).unwrap();
    assert_eq!(pts, h[1023..]);
    let q = fetch(h[1023], &pts, &hints, &Inventory::new()).unwrap();
    let (n, need) = requested(&q, &pts, &hints).unwrap();
    assert_eq!((n, need.len()), (1, 1));
    // Existing side-only checker tests the separate required evidence
    // against an already verified parent. It does not check the main path.
    assert!(checked_sides(&[0; 4], &need, &hints, &[lost]).is_none());
    let ok = [&[0, 0, 0, 1][..], &side(lost, mark)].concat();
    let bad = [&[0, 0, 0, 1][..], &side(lost, [9; 48])].concat();
    assert!(checked_sides(&bad, &need, &hints, &[lost]).is_none());
    assert!(checked_sides(&ok, &need, &hints, &[]).is_none());
    assert_eq!(
        checked_sides(&ok, &need, &hints, &[lost]),
        Some(BTreeSet::from([removal(lost)]))
    );
}
#[test]
fn a_different_or_unrecognized_point_gets_the_whole_permitted_list() {
    let h = range();
    let full = Inventory::from_iter((0u32..1024).map(|i| (hash(&i.to_be_bytes()), [4; 48])));
    let mut other = h[1023];
    other[32] ^= 1;
    for item in [&other, &h[0]] {
        let reply = wire::advertise(item, &h[1..], &full).unwrap();
        let (pts, actual) = heads(&reply).unwrap();
        assert_eq!(pts, h[1..]);
        assert_eq!(full, actual);
    }
    let short = wire::advertise(&h[1023], &h, &full).unwrap();
    assert_eq!(short.len(), 98420);
    assert_eq!(heads(&short).unwrap().1, full);
    for wrong in [&[][..], &[0; 56], &[1; 55], &[1; 57]] {
        assert!(wire::advertise(wrong, &h, &full).is_none());
    }
    assert!(wire::advertise(&h[1023], &[h.as_slice(), &[h[0]]].concat(), &full).is_none());
    let mut gap = h.clone();
    gap.remove(5);
    assert!(wire::advertise(&h[1024], &gap, &full).is_none());
    let mut too_many = full;
    too_many.insert([1; 48], [2; 48]);
    assert!(wire::advertise(&h[1023], &h, &too_many).is_none());
}
