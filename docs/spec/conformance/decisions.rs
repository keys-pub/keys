//! Control framing plus policy over a locally verified parent. Test labels
//! stand for provider-authenticated actions, never for a remote "settled" bit.
use super::*;
#[path = "sync.rs"]
mod wire;
use wire::{fetch, heads, path_data, reference, requested, Inventory, Point};

fn point(p: Parent) -> Point {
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
        result.insert(removal(*c));
    }
    missing.is_empty().then_some(result)
}

#[test]
fn never_installed_sibling_reaches_a_peer_with_the_same_head() {
    let loser = change(BASE, BOB, Evict(DAN.owner), 46);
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
    let exclude = change(tip, AM, Evict(DAN.owner), 53);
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
    let a = change(BASE, BOB, Evict(CAROL.owner), 81);
    let b = change(BASE, BOB, Evict(DAN.owner), 82);
    let journal = Ledger {
        pending: BTreeSet::from([removal(a), removal(b)]),
        ..Ledger::default()
    };
    assert_eq!(
        plan(&[path(&[REMOVE])], &Roster::new(), &journal),
        Err(Hold::ConflictingActions)
    );
}
