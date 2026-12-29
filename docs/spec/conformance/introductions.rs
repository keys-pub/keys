//! A private, single-hop assertion. No network lookup and no grant side effects.
use super::history::{alice, compare, issue, replay, Change, History, ENDS, MAX_BUNDLE};
use super::*;

fn take<'a>(buf: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (a, b) = buf.split_at_checked(n)?;
    *buf = b;
    Some(a)
}
fn bundle<'a>(buf: &mut &'a [u8]) -> Option<History<'a>> {
    let n = u32::from_be_bytes(take(buf, 4)?.try_into().ok()?) as usize;
    if n > MAX_BUNDLE {
        return None;
    }
    replay(take(buf, n)?)
}
fn label<'a>(buf: &mut &'a [u8]) -> Option<&'a str> {
    let n = usize::from(take(buf, 1)?[0]);
    let s = take(buf, n)?;
    if !(1..=64).contains(&n)
        || s[0] == b'-'
        || s[n - 1] == b'-'
        || !s
            .iter()
            .all(|x| x.is_ascii_lowercase() || x.is_ascii_digit() || *x == b'-')
    {
        return None;
    }
    std::str::from_utf8(s).ok()
}
fn commitment(issuer: &HashBytes, opening: &[u8]) -> HashBytes {
    hash(&input(
        "introduction",
        &[&issuer[..], &[I2], opening].concat(),
    ))
}

struct Introduction<'a> {
    issuer: History<'a>,
    subject: History<'a>,
    reference: HashBytes,
    sequence: u64,
    scope: &'a str,
    handle: &'a str,
}

fn read<'a>(mut buf: &'a [u8], on_decode: impl FnOnce()) -> Option<Introduction<'a>> {
    if take(&mut buf, 1)? != [I2] {
        return None;
    }
    let issuer = bundle(&mut buf)?;
    let subject = bundle(&mut buf)?;
    let n = u16::from_be_bytes(take(&mut buf, 2)?.try_into().ok()?) as usize;
    if !(140..=266).contains(&n) || n != buf.len() || issuer.pin.id == subject.pin.id {
        return None;
    }
    let reference = commitment(&issuer.pin.id, buf);
    if !issuer.introductions.contains(&reference) && !issuer.withdrawn.contains(&reference) {
        return None;
    }
    on_decode();
    take(&mut buf, 32)?;
    if take(&mut buf, HASH_LEN)? != subject.pin.id {
        return None;
    }
    let sequence = u64::from_be_bytes(take(&mut buf, 8)?.try_into().ok()?);
    let pos = usize::try_from(sequence.checked_sub(1)?).ok()?;
    if subject.heads.get(pos)? != take(&mut buf, HASH_LEN)? {
        return None;
    }
    let scope = label(&mut buf)?;
    let handle = label(&mut buf)?;
    buf.is_empty().then_some(Introduction {
        issuer,
        subject,
        reference,
        sequence,
        scope,
        handle,
    })
}

#[derive(Clone, Copy)]
struct Trust<'a> {
    issuer: &'a [u8],
    directly_compared: bool,
    scope: &'a str,
}

impl Introduction<'_> {
    // Caller supplies the latest already reconciled local evidence and local rule.
    fn introduced(
        &self,
        issuer: &History,
        subject: &History,
        trust: Trust,
        scope: &str,
        handle: &str,
    ) -> bool {
        let includes = |a: &History, b: &History| {
            matches!(compare(a, b), Change::Identical | Change::Extension)
        };
        trust.directly_compared
            && trust.issuer == issuer.owner
            && trust.scope == scope
            && scope == self.scope
            && handle == self.handle
            && includes(&self.issuer, issuer)
            && includes(&self.subject, subject)
            && !issuer.retired
            && !subject.retired
            && issuer.introductions.contains(&self.reference)
    }
}

fn packet(issuer: &[u8], subject: &[u8], opening: &[u8]) -> Vec<u8> {
    [
        &[I2][..],
        &(issuer.len() as u32).to_be_bytes(),
        issuer,
        &(subject.len() as u32).to_be_bytes(),
        subject,
        &(opening.len() as u16).to_be_bytes(),
        opening,
    ]
    .concat()
}

#[test]
fn the_introducer_has_to_be_compared_for_this_scope() {
    let b = bytes(&fixtures()["introduction"]);
    let t = read(&b, || {}).unwrap();
    assert_eq!(t.sequence, 2);
    assert_eq!(t.issuer.pin.sequence, 6);
    let rule = Trust {
        issuer: t.issuer.owner,
        directly_compared: true,
        scope: "orchard",
    };
    let check =
        |rule, scope: &str, name: &str| t.introduced(&t.issuer, &t.subject, rule, scope, name);
    assert!(check(rule, "orchard", "carol"));
    assert!(!check(rule, "orchard", "Carol"));
    assert!(!check(rule, "garden", "carol"));
    assert!(!check(
        Trust {
            scope: "garden",
            ..rule
        },
        "orchard",
        "carol"
    ));
    assert!(!check(
        Trust {
            directly_compared: false,
            ..rule
        },
        "orchard",
        "carol"
    ));
    assert!(!check(
        Trust {
            issuer: t.subject.owner,
            ..rule
        },
        "orchard",
        "carol"
    ));
}

#[test]
fn a_newer_withdrawal_or_retirement_overrides_an_old_introduction() {
    let v = fixtures();
    let b = bytes(&v["introduction"]);
    let raw = bytes(&v["contact"]);
    let t = read(&b, || {}).unwrap();
    let rule = Trust {
        issuer: t.issuer.owner,
        directly_compared: true,
        scope: "orchard",
    };
    for seq in [6, 7, 8, 9, 11] {
        let current = alice(&raw, seq);
        assert_eq!(
            t.introduced(&current, &t.subject, rule, "orchard", "carol"),
            seq <= 7
        );
    }
    let closed = issue(&bytes(&v["carol"]), 30, 3, &[]);
    assert!(!t.introduced(
        &t.issuer,
        &replay(&closed).unwrap(),
        rule,
        "orchard",
        "carol"
    ));
    let fork = issue(&raw[..ENDS[4]], 1, 4, &[7; 48]);
    assert!(!t.introduced(
        &replay(&fork).unwrap(),
        &t.subject,
        rule,
        "orchard",
        "carol"
    ));
}

#[test]
fn the_opaque_opening_must_be_authenticated_before_parsing() {
    let v = fixtures();
    let b = bytes(&v["introduction"]);
    assert_eq!(b.len(), 39936);
    for i in [0, 1, 4, 5, 54, ENDS[5] + 5, b.len() - 1, b.len() - 139] {
        let mut bad = b.clone();
        bad[i] ^= 1;
        assert!(read(&bad, || panic!("parsed unauthenticated data")).is_none());
    }
    for n in [0, 1, 5, b.len() - 1] {
        assert!(read(&b[..n], || panic!()).is_none());
    }
    let mut extra = b.clone();
    extra.push(0);
    assert!(read(&extra, || panic!()).is_none());
}

#[test]
fn a_site_claim_cannot_act_as_an_introduction_and_vice_versa() {
    let v = fixtures();
    let raw = bytes(&v["contact"]);
    let b = bytes(&v["introduction"]);
    let t = read(&b, || {}).unwrap();
    let opening = &b[b.len() - 150..]; // 136 + 1 + 7 + 1 + 5
    let same = issue(&raw[..ENDS[4]], 1, 4, &t.reference);
    let site = packet(&same, &bytes(&v["carol"]), opening);
    assert!(read(&site, || panic!()).is_none());
    for (pos, op) in [(6, 4), (6, 5), (6, 9), (8, 9), (8, 10)] {
        assert!(replay(&issue(&raw[..ENDS[pos - 1]], 1, op, &t.reference)).is_none());
    }
    let claim = hash(&input(
        "claim",
        &[t.issuer.pin.id.as_slice(), &[I2], opening].concat(),
    ));
    assert_ne!(t.reference, claim);
}

#[test]
fn even_signed_openings_require_canonical_subject_and_scope() {
    let v = fixtures();
    let raw = bytes(&v["contact"]);
    let b = bytes(&v["introduction"]);
    let from = alice(&raw, 5);
    let subject = bytes(&v["carol"]);
    let opening = &b[b.len() - 150..];
    for (index, value) in [
        (32, 0),
        (87, 0),
        (88, 0),
        (136, 65),
        (137, b'O'),
        (143, b'-'),
        (144, 0),
        (149, b'/'),
    ] {
        let mut bad = opening.to_vec();
        bad[index] = if bad[index] == value {
            value + 1
        } else {
            value
        };
        let signed = issue(&raw[..ENDS[4]], 1, 9, &commitment(&from.pin.id, &bad));
        assert!(read(&packet(&signed, &subject, &bad), || {}).is_none());
    }
    assert!(read(&packet(&raw[..ENDS[5]], &raw[..ENDS[5]], opening), || {}).is_none());
}
