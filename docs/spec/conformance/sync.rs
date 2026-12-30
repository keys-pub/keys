//! Shared C2 control framing. Call only on a bounded, authenticated handoff.
//! Decoding never verifies an MLS signature, establishes a parent or installs a Commit.
use sha2::{Digest, Sha384};
use std::collections::{BTreeMap, BTreeSet};
pub type Id = [u8; 48];
pub type Point = [u8; 56];
pub type Inventory = BTreeMap<Id, Id>;
const LIMIT: usize = 1024;

pub fn reference(group: &Id, parent: &Point, author: &[u8; 96], action: &[u8]) -> Option<Id> {
    if action.is_empty() || action.len() > 16 * 1024 * 1024 {
        return None;
    }
    Some(
        Sha384::new()
            .chain_update(b"keys.pub/2/evict\0")
            .chain_update(group)
            .chain_update(parent)
            .chain_update(author)
            .chain_update((action.len() as u32).to_be_bytes())
            .chain_update(action)
            .finalize()
            .into(),
    )
}
fn take<const N: usize>(input: &mut &[u8]) -> Option<[u8; N]> {
    let (a, b) = input.split_at_checked(N)?;
    *input = b;
    a.try_into().ok()
}
fn count(input: &mut &[u8], max: usize) -> Option<usize> {
    let n = u16::from_be_bytes(take(input)?) as usize;
    (n <= max).then_some(n)
}
pub fn heads(mut input: &[u8]) -> Option<(Vec<Point>, Inventory)> {
    let n = count(&mut input, LIMIT + 1)?;
    if n == 0 {
        return None;
    }
    let mut points = Vec::with_capacity(n);
    let mut prev: Option<u64> = None;
    for _ in 0..n {
        let p: Point = take(&mut input)?;
        let epoch = u64::from_be_bytes(p[..8].try_into().ok()?);
        if epoch == 0 || prev.is_some_and(|i| i.checked_add(1) != Some(epoch)) {
            return None;
        }
        points.push(p);
        prev = Some(epoch);
    }
    let mut hints = Inventory::new();
    for _ in 0..count(&mut input, LIMIT)? {
        let id = take(&mut input)?;
        if hints.keys().next_back().is_some_and(|k| k >= &id) {
            return None;
        }
        hints.insert(id, take(&mut input)?);
    }
    input.is_empty().then_some((points, hints))
}

// A missing reference requires proof. A different tag for a known reference
// is a conflict. This output can never certify that all decisions are known.
pub fn fetch(
    common: Point,
    points: &[Point],
    peer: &Inventory,
    local: &Inventory,
) -> Option<Vec<u8>> {
    if !points.contains(&common) || peer.len() > LIMIT {
        return None;
    }
    let mut out = [&common[..], points.last()?, &[0, 0]].concat();
    let mut n = 0u16;
    for (id, tag) in peer {
        match local.get(id) {
            Some(own) if tag != own => return None,
            Some(_) => {}
            None => {
                out.extend(id);
                n += 1;
            }
        }
    }
    out[112..114].copy_from_slice(&n.to_be_bytes());
    Some(out)
}
pub fn requested(
    mut input: &[u8],
    points: &[Point],
    advertised: &Inventory,
) -> Option<(usize, BTreeSet<Id>)> {
    let base: Point = take(&mut input)?;
    let tip: Point = take(&mut input)?;
    let start = points.iter().position(|p| p == &base)?;
    if points.last() != Some(&tip) {
        return None;
    }
    let mut refs = BTreeSet::new();
    for _ in 0..count(&mut input, LIMIT)? {
        let r: Id = take(&mut input)?;
        if !advertised.contains_key(&r) || refs.last().is_some_and(|k| k >= &r) {
            return None;
        }
        refs.insert(r);
    }
    input.is_empty().then_some((points.len() - start - 1, refs))
}

#[derive(Debug, PartialEq)]
pub struct Record<'a> {
    pub proposal: Option<&'a [u8]>,
    pub commit: &'a [u8],
}
fn field<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let n = u32::from_be_bytes(take(input)?) as usize;
    if !(1..=16 * 1024 * 1024).contains(&n) {
        return None;
    }
    let (v, tail) = input.split_at_checked(n)?;
    *input = tail;
    Some(v)
}
fn record<'a>(input: &mut &'a [u8]) -> Option<Record<'a>> {
    let proposal = if count(input, 1)? == 1 {
        Some(field(input)?)
    } else {
        None
    };
    Some(Record {
        proposal,
        commit: field(input)?,
    })
}

#[derive(Debug, PartialEq)]
pub struct PathData<'a> {
    pub installed: Vec<Record<'a>>,
    pub sides: Vec<(Point, Record<'a>)>,
}
pub fn path_data(mut input: &[u8], expected: usize) -> Option<PathData<'_>> {
    if input.len() > 256 * 1024 * 1024 {
        return None;
    }
    let n = count(&mut input, LIMIT)?;
    if n != expected {
        return None;
    }
    let mut installed = Vec::new();
    for _ in 0..n {
        installed.push(record(&mut input)?);
    }
    let mut sides = Vec::new();
    for _ in 0..count(&mut input, LIMIT - n)? {
        let point = take(&mut input)?;
        sides.push((point, record(&mut input)?));
    }
    input.is_empty().then_some(PathData { installed, sides })
}

// The same authenticated application frame is used on an independent direct
// chat or confidential handoff. This is only a bound on framing. Check the
// one exact reservation and the signed package before accepting any action.
pub fn acceptance(frame: &[u8]) -> Option<([u8; 32], &[u8])> {
    if !(67..=66 + 65536).contains(&frame.len()) || frame[..2] != [2, 6] {
        return None;
    }
    Some((frame[34..66].try_into().ok()?, &frame[66..]))
}

// Only the reply length depends on Probe. The caller computes the complete
// shareable inventory for the agreed interval before compacting the list.
pub fn advertise(probe: &[u8], history: &[Point], verified: &Inventory) -> Option<Vec<u8>> {
    let announced: Point = probe.try_into().ok()?;
    if announced[..8] == [0; 8]
        || !(1..=LIMIT + 1).contains(&history.len())
        || verified.len() > LIMIT
    {
        return None;
    }
    // Validate the complete permitted interval before omitting a prefix.
    // The caller also verifies the parent links and allowable recipients.
    let mut previous: Option<u64> = None;
    for p in history {
        let epoch = u64::from_be_bytes(p[..8].try_into().ok()?);
        if epoch == 0 || previous.is_some_and(|v| v.checked_add(1) != Some(epoch)) {
            return None;
        }
        previous = Some(epoch);
    }
    let first = history.iter().position(|p| p == &announced).unwrap_or(0);
    let points = &history[first..];
    let mut out = (points.len() as u16).to_be_bytes().to_vec();
    for point in points {
        out.extend(point);
    }
    out.extend((verified.len() as u16).to_be_bytes());
    for (id, tag) in verified {
        out.extend(id);
        out.extend(tag);
    }
    Some(out)
}
