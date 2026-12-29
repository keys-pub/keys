//! Offline examples only. HTTP observations below are synthetic, with no network I/O.
use super::history::{append, compare, replay, Change, History, CREATED_END, MAX_BUNDLE};
use super::*;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as URL;
use serde_json::json;

const MIN_FULL: usize = text_size(history::ONE_KEY_END);
const MAX_FULL: usize = text_size(MAX_BUNDLE);
const MAX_OPENING: usize = 287;
const MAX_POST: usize = 7 * 1024 * 1024;
const MAX_GIST: usize = 1_000_000;
const MARKER: &str = "keys.pub/1/claim ";

const fn text_size(bundle: usize) -> usize {
    89 + ((bundle - ID_LEN) * 4).div_ceil(3)
}

fn full(bundle: &[u8]) -> String {
    let (id, suffix) = bundle.split_at(ID_LEN);
    let short = display_id("keys", &id.try_into().unwrap());
    format!("{short}.{}", URL.encode(suffix))
}

// The caller only sees the reconstructed bundle after full replay.
fn with_full<T>(text: &str, inspect: impl FnOnce(&History) -> Option<T>) -> Option<T> {
    if !(MIN_FULL..=MAX_FULL).contains(&text.len()) {
        return None;
    }
    let (short, suffix) = text.split_once('.')?;
    let id = parse_identity(short)?;
    let mut bundle = id.0.to_vec();
    URL.decode_vec(suffix, &mut bundle).ok()?;
    if bundle.len() > MAX_BUNDLE || full(&bundle) != text {
        return None;
    }
    inspect(&replay(&bundle)?)
}

#[test]
fn one_pasted_id_reconstructs_both_working_keys_offline() {
    assert_eq!((MIN_FULL, MAX_FULL), (5211, 6901595));
    let v = fixtures();
    let bundle = bytes(&v["contact"]);
    let first = full(&bundle[..CREATED_END]);
    let second = full(&bundle[..history::ROTATED_END]);
    assert_eq!(first.len(), 8581);
    assert_eq!(first[..88], second[..88]);
    assert_ne!(first, second);
    for (text, seed) in [(&first, 4), (&second, 19)] {
        with_full(text, |h| {
            assert_eq!(h.owner, signing(1).encode().as_slice());
            let (signer, archive) = h.working_keys?;
            let public = Public::decode(&signer.try_into().ok()?);
            let recipient = <Wing as Kem>::PublicKey::from_bytes(archive).ok()?;
            assert_eq!(public.encode(), signing(seed).encode());
            assert_eq!(
                recipient.to_bytes(),
                Wing::sk_to_pk(&wing(seed + 1)).to_bytes()
            );
            let signature = bytes(&v["detached"]);
            assert_eq!(
                authenticated(&signature, TRAILER, "content", &public).is_some(),
                seed == 4
            );
            Some(())
        })
        .unwrap();
    }
    assert_eq!(
        with_full(&full(&bundle), |h| h.working_keys.map(|_| ())),
        None
    );
    let wrong = display_id("ksig", &bundle[..ID_LEN].try_into().unwrap());
    // Even a valid 88-character prefix must not rescue a damaged full form.
    for bad in [
        first[..88].to_owned(),
        format!("{wrong}{}", &first[88..]),
        format!("{first}="),
        format!("{first}\n"),
        first.replacen('.', "..", 1),
        first.replace('.', ""),
        first[..first.len() - 1].to_owned(),
        format!("{first}AA"),
        first.to_ascii_uppercase(),
        format!(
            "{}{}",
            full(&bytes(&v["claims"]["contact"])).get(..88).unwrap(),
            &first[88..]
        ),
    ] {
        assert!(with_full(&bad, |_| Some(())).is_none());
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Site {
    GitHub(u64, String, String),
    GitLab(u64, String, u64),
    Https(String),
}

fn field<'a>(data: &mut &'a [u8]) -> Option<&'a str> {
    let (&len, rest) = data.split_first()?;
    let (word, tail) = rest.split_at_checked(usize::from(len))?;
    *data = tail;
    std::str::from_utf8(word).ok()
}

fn number(data: &mut &[u8]) -> Option<u64> {
    let (n, tail) = data.split_at_checked(8)?;
    *data = tail;
    let value = u64::from_be_bytes(n.try_into().ok()?);
    (value != 0).then_some(value)
}

fn name(s: &str, max: usize, punctuation: &str) -> bool {
    let word = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    (1..=max).contains(&s.len())
        && word(s.as_bytes()[0])
        && word(s.as_bytes()[s.len() - 1])
        && s.bytes()
            .all(|b| word(b) || punctuation.contains(char::from(b)))
}

fn host(s: &str) -> bool {
    s.len() <= 253
        && s.rsplit_once('.')
            .is_some_and(|(_, tld)| tld.bytes().all(|b| b.is_ascii_lowercase()))
        && s.split('.')
            .all(|label| name(label, 63, "-") && !label.starts_with("xn--"))
}

fn parse_opening(data: &[u8]) -> Option<Site> {
    let (&site, mut rest) = data.get(32..)?.split_first()?;
    let subject = match site {
        1 => {
            let uid = number(&mut rest)?;
            let login = field(&mut rest)?;
            let gist = field(&mut rest)?;
            if !name(login, 39, "-")
                || login.contains("--")
                || !(1..=64).contains(&gist.len())
                || !gist
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                return None;
            }
            Site::GitHub(uid, login.into(), gist.into())
        }
        2 => {
            let uid = number(&mut rest)?;
            let user = field(&mut rest)?;
            if !name(user, 64, "-._") {
                return None;
            }
            Site::GitLab(uid, user.into(), number(&mut rest)?)
        }
        3 => {
            let value = field(&mut rest)?;
            if !host(value) {
                return None;
            }
            Site::Https(value.into())
        }
        _ => return None,
    };
    rest.is_empty().then_some(subject)
}

fn commitment(owner: &HashBytes, opening: &[u8]) -> HashBytes {
    hash(&input("claim", &[&owner[..], &[VERSION], opening].concat()))
}

fn post(contact: &[u8], opening: &[u8]) -> String {
    format!("{MARKER}{} {}", full(contact), URL.encode(opening))
}

// A valid Claim in the supplied history must authenticate the bytes before decoding.
fn with_claim<T>(
    post: &str,
    decode: impl FnOnce(&History, HashBytes, &[u8]) -> Option<T>,
) -> Option<T> {
    if post.len() > MAX_POST {
        return None;
    }
    let line = post
        .strip_suffix("\r\n")
        .or_else(|| post.strip_suffix('\n'))
        .unwrap_or(post);
    let (id, encoded) = line.strip_prefix(MARKER)?.split_once(' ')?;
    if encoded.len() > (MAX_OPENING * 4).div_ceil(3) {
        return None;
    }
    with_full(id, |h| {
        let raw = URL.decode(encoded).ok()?;
        if raw.len() > MAX_OPENING || URL.encode(&raw) != encoded {
            return None;
        }
        let c = commitment(&h.pin.id, &raw);
        if !h.active.contains(&c) && !h.revoked.contains(&c) {
            return None;
        }
        decode(h, c, &raw)
    })
}

#[derive(Debug, PartialEq, Eq)]
enum Status {
    Active,
    Revoked,
    Retired,
    Conflict,
}

// Signed status and an optional direct site match. Neither is a key approval.
fn check(
    text: &str,
    saved: Option<&History>,
    observed: Option<&Site>,
) -> Option<(Status, Option<bool>)> {
    with_claim(text, |incoming, c, raw| {
        let site = parse_opening(raw)?;
        if matches!(site, Site::GitHub(..)) && text.len() > MAX_GIST {
            return None;
        }
        let latest = match saved {
            None => incoming,
            Some(known) => match compare(known, incoming) {
                Change::Unrelated => return None,
                Change::Conflict => return Some((Status::Conflict, None)),
                Change::Older | Change::Identical => known,
                _ => incoming,
            },
        };
        if latest.retired {
            return Some((Status::Retired, None));
        }
        if latest.revoked.contains(&c) {
            return Some((Status::Revoked, None));
        }
        latest
            .active
            .contains(&c)
            .then(|| (Status::Active, observed.map(|s| *s == site)))
    })
}

// Model the checked fields of already bounded, unambiguous API responses.
fn gist<'a>(requested: &str, data: &'a Value) -> Option<(&'a str, Site)> {
    let file = &data["files"]["keys-pub.txt"];
    let owner = &data["owner"];
    let content = file["content"].as_str()?;
    let uid = owner["id"].as_u64()?;
    let login = owner["login"].as_str()?.to_ascii_lowercase();
    (data["id"] == requested
        && data["public"] == true
        && owner["type"] == "User"
        && data.get("truncated").is_none_or(|v| *v == false)
        && data["files"].as_object()?.len() == 1
        && file["filename"] == "keys-pub.txt"
        && file["truncated"] == false
        && content.len() <= MAX_GIST
        && file["size"].as_u64()? == content.len() as u64)
        .then(|| (content, Site::GitHub(uid, login, requested.into())))
}

fn snippet(id: u64, before: &Value, after: &Value) -> Option<Site> {
    let read = |data: &Value| {
        let author = &data["author"];
        let uid = author["id"].as_u64()?;
        let name = author["username"].as_str()?.to_ascii_lowercase();
        let updated = data["updated_at"].as_str()?.to_owned();
        (data["id"].as_u64()? == id
            && data["visibility"] == "public"
            && data.get("project_id")?.is_null()
            && data["imported"] == false
            && author["state"] == "active"
            && data["file_name"] == "keys-pub.txt")
            .then_some((Site::GitLab(uid, name, id), updated))
    };
    let initial = read(before)?;
    (read(after)? == initial).then_some(initial.0)
}

// Cumulative signed history sizes for the eight Swift records.
pub(super) const ENDS: [usize; 8] = [6417, 8993, 11569, 14145, 19201, 21777, 24353, 26881];

fn examples() -> (Vec<u8>, [Vec<u8>; 4]) {
    let v = fixtures();
    let raw = &v["claims"];
    (
        bytes(&raw["contact"]),
        std::array::from_fn(|i| bytes(&raw["openings"][i])),
    )
}

const USER: u64 = 9_007_199_254_740_993;
const GIST: &str = "abababababababababababababababab";

#[test]
fn one_key_signs_and_proves_a_site_before_enabling_encryption() {
    let v = fixtures();
    let data = &v["oneKey"];
    let bundle = bytes(&data["contact"]);
    let signed = bytes(&data["detached"]);
    let message = v["message"].as_str().unwrap().as_bytes();
    let start = &bundle[..history::ONE_KEY_END];
    let claimed = &bundle[..6465];
    let extended = &bundle[..11521];
    let full_start = full(start);
    assert_eq!(
        (start.len(), full_start.len(), bundle.len()),
        (3889, 5211, 14097)
    );
    assert!(with_full(&full_start[..MIN_FULL - 1], |_| Some(())).is_none());
    let initial = replay(start).unwrap();
    let claim = replay(claimed).unwrap();
    let pair = replay(extended).unwrap();
    let revoked = replay(&bundle).unwrap();
    let zero = [0; HASH_LEN];
    assert_eq!(compare(&initial, &claim), Change::ClaimsOnly);
    assert_eq!(compare(&claim, &pair), Change::ReviewRotation);
    assert_eq!(compare(&pair, &initial), Change::Older);
    assert!(!history::planned_successor(&claim, &pair));
    assert_eq!(compare(&pair, &revoked), Change::ClaimsOnly);
    for (contact, size) in [
        (start, 5211),
        (claimed, 8645),
        (extended, 15387),
        (&bundle[..], 18821),
    ] {
        let id = full(contact);
        assert_eq!(id.len(), size);
        assert_eq!(id[..88], full_start[..88]);
        with_full(&id, |h| {
            let direct = h.pin.sequence <= 2;
            assert_eq!(h.working_keys.is_none(), direct);
            assert_eq!(h.working_epoch == initial.pin.head, direct);
            assert_eq!(h.signer(0)? == h.owner, direct);
            assert_eq!(h.signer(1).is_none(), direct);
            assert!(h.signer(2).is_none());
            assert_eq!(authorized_signature(h, message, &signed, 0, zero), direct);
            assert!(!authorized_signature(h, b"changed", &signed, 0, zero));
            assert!(!authorized_signature(h, message, &signed, 1, zero));
            Some(())
        })
        .unwrap();
    }
    let site = Site::Https("example.net".into());
    let text = post(claimed, &bytes(&data["opening"]));
    assert_eq!(check(&text, None, None), Some((Status::Active, None)));
    assert_eq!(
        check(&text, Some(&pair), Some(&site)),
        Some((Status::Active, Some(true)))
    );
    assert_eq!(
        check(&text, Some(&revoked), Some(&site)),
        Some((Status::Revoked, None))
    );
}

#[test]
fn github_matches_the_specific_account_and_post() {
    let (bundle, openings) = examples();
    let text = post(&bundle[..ENDS[1]], &openings[0]);
    assert_eq!(text.len(), 12141);
    assert_eq!(
        URL.encode(commitment(&identity_id(&signing(40)).0, &openings[0])),
        "RwKvTbqDj5yASupZr8KMESoul2I__ZHMaYhtewWxu_Mnoi2vv7y4r7m-Ce3eAydg"
    );
    let data = json!({
        "id":GIST,"public":true,"owner":{"type":"User","login":"Alice","id":USER},
        "files":{"keys-pub.txt":{"filename":"keys-pub.txt","content":text,"size":text.len(),"truncated":false}}
    });
    let (body, site) = gist(GIST, &data).unwrap();
    assert_eq!(check(body, None, None), Some((Status::Active, None)));
    assert_eq!(
        check(body, None, Some(&site)),
        Some((Status::Active, Some(true)))
    );
    assert!(gist("ff", &data).is_none());
    for (path, bad) in [
        ("/public", json!(false)),
        ("/owner/type", json!("Organization")),
        ("/owner/id", json!(1.5)),
        ("/files/keys-pub.txt/truncated", json!(true)),
        ("/files/keys-pub.txt/size", json!(0)),
        ("/files/keys-pub.txt/filename", json!("other")),
    ] {
        let mut changed = data.clone();
        *changed.pointer_mut(path).unwrap() = bad;
        assert!(gist(GIST, &changed).is_none());
    }
    for (path, bad) in [
        ("/owner/id", json!(USER - 1)),
        ("/owner/login", json!("new")),
        ("/id", json!("ff")),
    ] {
        let mut changed = data.clone();
        *changed.pointer_mut(path).unwrap() = bad;
        let (body, other) = gist(changed["id"].as_str().unwrap(), &changed).unwrap();
        assert_eq!(
            check(body, None, Some(&other)),
            Some((Status::Active, Some(false)))
        );
    }
    let mut changed = data;
    changed["truncated"] = json!(true);
    assert!(gist(GIST, &changed).is_none());
    changed["truncated"] = json!(false);
    changed["files"]["other.txt"] = json!({});
    assert!(gist(GIST, &changed).is_none());
}

#[test]
fn gitlab_and_host_have_distinct_observations() {
    let (bundle, openings) = examples();
    let data = json!({"id":7, "project_id":null, "visibility":"public", "imported":false,
        "updated_at":"2026-12-01T12:00:00Z", "file_name":"keys-pub.txt",
        "author":{"id":42,"username":"ALICE.dev","state":"active"}});
    let site = snippet(7, &data, &data).unwrap();
    assert!(snippet(8, &data, &data).is_none());
    for (path, bad) in [
        ("/visibility", json!("private")),
        ("/project_id", json!(3)),
        ("/imported", json!(true)),
        ("/author/state", json!("blocked")),
        ("/author/id", json!(41)),
        ("/updated_at", json!("changed")),
    ] {
        let mut changed = data.clone();
        *changed.pointer_mut(path).unwrap() = bad;
        assert!(snippet(7, &data, &changed).is_none());
    }
    let at = &bundle[..ENDS[3]];
    let host = Site::Https("example.org".into());
    let other = Site::Https("www.example.org".into());
    for (i, observed, matched) in [
        (1, &site, true),
        (1, &host, false),
        (2, &host, true),
        (2, &other, false),
    ] {
        let text = post(at, &openings[i]);
        assert_eq!(
            check(&text, None, Some(observed)),
            Some((Status::Active, Some(matched)))
        );
    }
}

#[test]
fn a_stale_or_reissued_post_cannot_undo_a_withdrawal() {
    let (bundle, openings) = examples();
    assert_eq!(bundle.len(), ENDS[7]);
    let states = ENDS.map(|end| replay(&bundle[..end]).unwrap());
    let [created, claimed, _, all, rotated, withdrawn, reissued, retired] = &states;
    assert_eq!(compare(created, all), Change::ClaimsOnly);
    assert_eq!(created.working_epoch, all.working_epoch);
    assert_ne!(created.pin, all.pin);
    assert_eq!(compare(all, withdrawn), Change::ReviewRotation);
    assert_eq!(compare(rotated, reissued), Change::ClaimsOnly);
    assert_eq!(compare(claimed, retired), Change::Retire);
    assert_eq!(reissued.working_epoch, rotated.pin.head);
    let old = post(&bundle[..ENDS[1]], &openings[0]);
    let notice = post(&bundle[..ENDS[5]], &openings[0]);
    let fresh = post(&bundle[..ENDS[6]], &openings[3]);
    let site = Site::GitHub(USER, "alice".into(), GIST.into());
    let matched = Some((Status::Active, Some(true)));
    assert_eq!(check(&old, Some(rotated), Some(&site)), matched);
    assert_eq!(
        check(&notice, Some(claimed), None),
        Some((Status::Revoked, None))
    );
    for newer in [withdrawn, reissued] {
        assert_eq!(
            check(&old, Some(newer), Some(&site)),
            Some((Status::Revoked, None))
        );
    }
    assert_eq!(check(&fresh, Some(withdrawn), Some(&site)), matched);
    assert_eq!(
        check(&fresh, Some(retired), Some(&site)),
        Some((Status::Retired, None))
    );
    let other = bytes(&fixtures()["contact"]);
    assert!(check(&old, Some(&replay(&other).unwrap()), Some(&site)).is_none());
}

#[test]
fn a_valid_owner_signature_still_requires_a_valid_claim_transition() {
    let (bundle, openings) = examples();
    let c = commitment(&identity_id(&signing(40)).0, &openings[0]);
    let issue = |step: usize, op: u8, arg: &[u8]| {
        let base = &bundle[..ENDS[step - 1]];
        let pin = replay(base).unwrap().pin;
        let p = [
            pin.id.as_slice(),
            &[VERSION],
            &(pin.sequence + 1).to_be_bytes(),
            &pin.head,
            &[op],
            arg,
        ]
        .concat();
        append(base, &sign_test(40, "history", &p))
    };
    for (step, op) in [(1, 5), (2, 4), (6, 5), (6, 4), (8, 4)] {
        assert!(replay(&issue(step, op, &c)).is_none());
    }
    let foreign = commitment(&identity_id(&signing(1)).0, &openings[0]);
    assert!(replay(&issue(2, 5, &foreign)).is_none());
    assert!(check(&post(&issue(1, 4, &foreign), &openings[0]), None, None).is_none());
    let fork = issue(2, 5, &c);
    let old = post(&bundle[..ENDS[4]], &openings[0]);
    assert_eq!(
        check(&old, Some(&replay(&fork).unwrap()), None),
        Some((Status::Conflict, None))
    );
    let invalid = [0; 41];
    let bad = commitment(&identity_id(&signing(40)).0, &invalid);
    assert!(check(&post(&issue(1, 4, &bad), &invalid), None, None).is_none());
}

#[test]
fn only_authenticated_openings_are_decoded() {
    let (bundle, openings) = examples();
    let good = &bundle[..ENDS[1]];
    let raw = &openings[0];
    let text = post(good, raw);
    for suffix in ["", "\n", "\r\n"] {
        assert!(check(&format!("{text}{suffix}"), None, None).is_some());
    }
    let reject = |s: &str| {
        assert_eq!(
            with_claim(s, |_, _, _| panic!("unauthenticated opening")),
            None::<()>
        )
    };
    for suffix in ["=", "\r", " ", "\n\n", "\ncomment", "\t"] {
        reject(&format!("{text}{suffix}"));
    }
    reject(&text.replacen("/1/", "/2/", 1));
    reject(&post(&good[..CREATED_END], raw));
    reject(&post(good, &openings[1]));
    reject(&post(good, &[0; MAX_OPENING + 1]));
    for i in [0, 32, 40, 44, raw.len() - 1] {
        let mut changed = raw.clone();
        changed[i] ^= 1;
        reject(&post(good, &changed));
    }
    for i in [CREATED_END + 2 + SIGNED_HEADER, ENDS[1] - 1] {
        let mut changed = good.to_vec();
        changed[i] ^= 1;
        reject(&post(&changed, raw));
    }
}

#[test]
fn exact_canonical_subjects_only() {
    let (_, openings) = examples();
    for opening in openings {
        for n in 0..opening.len() {
            assert!(parse_opening(&opening[..n]).is_none());
        }
        assert!(parse_opening(&[opening.as_slice(), &[0]].concat()).is_none());
    }
    let github = |login: &str, gist: &str| {
        let raw = [
            &[1; 32][..],
            &[1],
            &USER.to_be_bytes(),
            &[login.len() as u8],
            login.as_bytes(),
            &[gist.len() as u8],
            gist.as_bytes(),
        ]
        .concat();
        parse_opening(&raw)
    };
    assert!(github("a-1", "00af").is_some());
    for login in [
        "",
        "-a",
        "a-",
        "a--b",
        "Alice",
        "a/b",
        "a.b",
        "аlice",
        &"a".repeat(40),
    ] {
        assert!(github(login, GIST).is_none());
    }
    for gist in ["", "aB", "ag", "a/b", &"a".repeat(65)] {
        assert!(github("alice", gist).is_none());
    }
    assert!(host("a-b.example.org"));
    for bad in [
        "example.org.",
        "EXAMPLE.org",
        "localhost",
        "127.0.0.1",
        "[::1]",
        "a..b",
        "xn--1.example",
        "-a.example",
        "a-.example",
        "host:443.example",
        "https://example.org",
        "u@e.org",
        "a/b.c",
    ] {
        assert!(!host(bad));
    }
}
