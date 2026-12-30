//! Offline examples only. HTTP observations below are synthetic, with no network I/O.
use super::history::{
    append, compare, replay, Change, History, Proof, ProofStatus, CREATED_END, MAX_BUNDLE,
};
use super::*;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as URL;
use serde_json::json;

const MIN_FULL: usize = text_size(CREATED_END);
const MAX_FULL: usize = text_size(MAX_BUNDLE);
const MAX_OPENING: usize = 287;
const MAX_POST: usize = 17 + MAX_FULL + 1 + (MAX_OPENING * 4).div_ceil(3) + 2;
const MAX_GIST_FILE: usize = 1_000_000;
const PART: usize = MAX_GIST_FILE - 2; // allow an editor to append CRLF
const MAX_PARTS: usize = MAX_POST.div_ceil(PART);
const MARKER: &str = "keys.pub/2/claim ";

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
fn full_contact_contains_only_the_owner_and_public_history() {
    assert_eq!((MIN_FULL, MAX_FULL), (7804, 5301424));
    let v = fixtures();
    let bundle = bytes(&v["contact"]);
    let first = full(&bundle[..CREATED_END]);
    let second = full(&bundle[..history::ENDS[1]]);
    assert_eq!(second.len(), 12979);
    assert_eq!(first[..88], second[..88]);
    assert_ne!(first, second);
    for n in 1..=5 {
        let text = full(&bundle[..history::ENDS[n - 1]]);
        assert_eq!(first[..88], text[..88]);
        with_full(&text, |h| {
            assert_eq!(h.owner, signing(1).encode().as_slice());
            assert_eq!(h.pin.sequence, n as u64);
            assert_eq!(full(h.bundle), text);
            Some(())
        })
        .unwrap();
    }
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
    Proof::Claim.commitment(owner, opening)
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
        h.proofs.status(Proof::Claim, &c)?;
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
        Some(match latest.proofs.status(Proof::Claim, &c)? {
            ProofStatus::Withdrawn => (Status::Revoked, None),
            ProofStatus::Active => (Status::Active, observed.map(|s| *s == site)),
        })
    })
}

// Model the checked fields of already bounded, unambiguous API responses.
fn filename(i: usize, count: usize) -> String {
    if count == 1 {
        "keys-pub.txt".into()
    } else {
        format!("keys-pub-{i:02}-of-{count:02}.txt")
    }
}

// One complete response. The JSON reader rejects duplicate keys before this step.
fn gist(requested: &str, data: &Value) -> Option<(String, Site)> {
    let files = data["files"].as_object()?;
    let line = assemble_gist(files.iter())?;
    let owner = &data["owner"];
    let uid = owner["id"].as_u64()?;
    let login = owner["login"].as_str()?.to_ascii_lowercase();
    if data["id"] != requested
        || data["public"] != true
        || owner["type"] != "User"
        || data.get("truncated").is_some_and(|v| *v != false)
    {
        return None;
    }
    Some((line, Site::GitHub(uid, login, requested.into())))
}

// Take entries before a JSON map could silently replace a duplicate name.
fn assemble_gist<'a>(parts: impl IntoIterator<Item = (&'a String, &'a Value)>) -> Option<String> {
    let mut files = std::collections::BTreeMap::new();
    for (key, file) in parts {
        if files.len() == MAX_PARTS || files.insert(key.as_str(), file).is_some() {
            return None;
        }
    }
    let count = files.len();
    if count == 0 {
        return None;
    }
    let mut line = String::new();
    for i in 1..=count {
        let name = filename(i, count);
        let file = files.get(name.as_str())?;
        let content = file["content"].as_str()?;
        if file["filename"] != name
            || file["truncated"] != false
            || content.len() > MAX_GIST_FILE
            || file["size"].as_u64()? != content.len() as u64
        {
            return None;
        }
        let part = content
            .strip_suffix("\r\n")
            .or_else(|| content.strip_suffix('\n'))
            .unwrap_or(content);
        if !(1..=PART).contains(&part.len())
            || (i < count && part.len() != PART)
            || !part.is_ascii()
            || part.contains(['\r', '\n'])
            || line.len().checked_add(part.len())? > MAX_POST
        {
            return None;
        }
        line.push_str(part);
    }
    Some(line)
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

// Seven public events, independent of the owner's private permissions.
pub(super) const ENDS: [usize; 7] = [5834, 9715, 13596, 17477, 21358, 25239, 29072];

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
fn a_registry_change_advances_the_contact_without_reposting_a_claim() {
    use permissions::{statement, Authority, CHAT, DOCUMENT};
    let (bundle, openings) = examples();
    let public = &bundle[..ENDS[3]];
    let original = post(public, &openings[0]);
    let key = signing(43).encode();
    let secret = [72; 48];
    let grant = statement(40, 1, &[&[3][..], key.as_slice(), &secret].concat());
    let id = hash(&input("grant", &grant[..grant.len() - SIG]));
    let archive = statement(
        40,
        2,
        &[
            &[A2][..],
            &id,
            Wing::sk_to_pk(&wing(90)).to_bytes().as_slice(),
        ]
        .concat(),
    );
    let added = history::with_devices(public, 40, 11, &[], &[(id, secret)]);
    let removed = history::issue(&added, 40, 11, &[]);
    let mut state = Authority::new(replay(public).unwrap());
    for f in [&grant, &archive] {
        state.import(f).unwrap();
        assert!(replay(&append(public, f)).is_none());
    }
    let j = hash(&input("grant", &archive[..archive.len() - SIG]));
    for (bytes, active) in [
        (public, false),
        (added.as_slice(), true),
        (removed.as_slice(), false),
    ] {
        state.update(replay(bytes).unwrap()).unwrap();
        assert_eq!(state.signer(&id, CHAT).is_some(), active);
        assert_eq!(state.a2(&j).is_some(), active);
        assert_eq!(
            state.signer(&state.contact.heads[0], DOCUMENT),
            Some(state.contact.owner)
        );
        assert_eq!(
            check(&original, Some(&state.contact), None),
            Some((Status::Active, None))
        );
        assert!(Authority::new(replay(bytes).unwrap())
            .signer(&id, CHAT)
            .is_none());
        for private in [key.as_slice(), &secret, &id] {
            assert!(!bytes.windows(private.len()).any(|w| w == private));
        }
    }
    state.update(replay(public).unwrap()).unwrap();
    assert_eq!(state.contact.bundle, removed);
    assert_eq!(post(public, &openings[0]), original);
}

#[test]
fn github_matches_the_specific_account_and_post() {
    let (bundle, openings) = examples();
    let text = post(&bundle[..ENDS[1]], &openings[0]);
    assert_eq!(text.len(), 13104);
    assert_eq!(
        URL.encode(commitment(&identity_id(&signing(40)).0, &openings[0])),
        "7wAWCc4VqO_7q4rc_Pa6CUj0sLaQb-icEw7lQCWRWn00Ncw_iVnXcPt6sTILBgK-"
    );
    let data = json!({
        "id":GIST,"public":true,"owner":{"type":"User","login":"Alice","id":USER},
        "files":{"keys-pub.txt":{"filename":"keys-pub.txt","content":text,"size":text.len(),"truncated":false}}
    });
    let (body, site) = gist(GIST, &data).unwrap();
    assert_eq!(check(&body, None, None), Some((Status::Active, None)));
    assert_eq!(
        check(&body, None, Some(&site)),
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
            check(&body, None, Some(&other)),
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
    assert_eq!(bundle.len(), ENDS[6]);
    let states = ENDS.map(|end| replay(&bundle[..end]).unwrap());
    let [created, claimed, _, all, withdrawn, reissued, retired] = &states;
    assert_eq!(compare(created, all), Change::Extension);
    assert_ne!(created.pin, all.pin);
    assert_eq!(compare(all, withdrawn), Change::Extension);
    assert_eq!(compare(all, reissued), Change::Extension);
    assert_eq!(compare(claimed, retired), Change::Retire);
    let old = post(&bundle[..ENDS[1]], &openings[0]);
    let notice = post(&bundle[..ENDS[4]], &openings[0]);
    let fresh = post(&bundle[..ENDS[5]], &openings[3]);
    let site = Site::GitHub(USER, "alice".into(), GIST.into());
    let matched = Some((Status::Active, Some(true)));
    assert_eq!(check(&old, Some(all), Some(&site)), matched);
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
        history::issue(base, 40, op, arg)
    };
    for (step, op) in [(1, 5), (2, 4), (5, 5), (5, 4), (7, 4)] {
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
    reject(&text.replacen("/2/", "/1/", 1));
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

// Simulate an editor adding a final newline to each file. No extra requests.
fn published(line: &str) -> Value {
    let count = line.len().div_ceil(PART);
    let mut files = json!({});
    let chunks: Vec<_> = line.as_bytes().chunks(PART).collect();
    for (i, bytes) in chunks.into_iter().enumerate().rev() {
        let name = filename(i + 1, count);
        let content = format!("{}\r\n", std::str::from_utf8(bytes).unwrap());
        files[&name] =
            json!({"filename":name,"truncated":false,"size":content.len(),"content":content});
    }
    json!({"id":GIST,"public":true,"owner":{"id":USER,"type":"User","login":"alice"},"files":files})
}

#[test]
fn one_gist_covers_the_largest_possible_claim_in_six_files() {
    assert_eq!(text_size(CREATED_END + 191 * 3881), 996165);
    assert_eq!(text_size(CREATED_END + 192 * 3881), 1001340);
    let upper = MARKER.len() + MAX_FULL + 1 + (4 * MAX_OPENING).div_ceil(3);
    assert!(upper + 2 <= MAX_POST);
    assert_eq!(upper.div_ceil(PART), 6);
    for len in [PART - 1, PART, PART + 1, PART * 2, upper] {
        let line = "A".repeat(len);
        let data = published(&line);
        assert_eq!(data["files"].as_object().unwrap().len(), len.div_ceil(PART));
        assert_eq!(gist(GIST, &data).unwrap().0, line);
    }
    assert!(gist(GIST, &published(&"a".repeat(MAX_POST + 1))).is_none());
}

#[test]
fn multipart_never_accepts_a_partial_gist_or_requests_another_url() {
    let mut data = published(&"a".repeat(PART + 5));
    let one = filename(1, 2);
    let two = filename(2, 2);
    data["files"][&two]["raw_url"] = json!("ignored");
    for (key, value) in [
        ("truncated", json!(true)),
        ("size", json!(0)),
        ("filename", json!(&one)),
        ("content", json!("x\nyzz\r\n")),
    ] {
        let mut bad = data.clone();
        bad["files"][&two][key] = value;
        assert!(gist(GIST, &bad).is_none());
    }
    let mut bad = data.clone();
    bad["files"][&one]["content"] = json!("short");
    bad["files"][&one]["size"] = json!(5);
    assert!(gist(GIST, &bad).is_none());
    bad = data.clone();
    bad["files"]["extra.txt"] = data["files"][&one].clone();
    assert!(gist(GIST, &bad).is_none());
    data["files"].as_object_mut().unwrap().remove(&two);
    assert!(gist(GIST, &data).is_none());
}

// Build a real sequence-193 signed history in one pass.
#[test]
fn long_gist_verifies_offline_and_a_later_withdrawal_wins() {
    let (bundle, openings) = examples();
    let mut contact = bundle[..ENDS[1]].to_vec();
    let pin = replay(&contact).unwrap().pin;
    let mut head = pin.head;
    for n in 3..=193u64 {
        let c = hash(&n.to_be_bytes());
        let mut p = [pin.id.as_slice(), &[I3], &n.to_be_bytes(), &head, &[4], &c].concat();
        p.extend(registry::build(&p[..registry::CONTEXT], &[]).unwrap());
        let frame = sign_test(40, "history", &p);
        contact.extend_from_slice(&(frame.len() as u16).to_be_bytes());
        contact.extend_from_slice(&frame);
        head = hash(&input("head", &p));
    }
    let line = post(&contact, &openings[0]);
    let data = published(&line);
    assert_eq!(data["files"].as_object().unwrap().len(), 2);
    let (body, site) = gist(GIST, &data).unwrap();
    let parts = data["files"].as_object().unwrap();
    assert_eq!(assemble_gist(parts.iter().rev()).unwrap(), body);
    assert!(assemble_gist(parts.iter().chain(parts.iter().take(1))).is_none());
    assert_eq!(
        check(&body, None, Some(&site)),
        Some((Status::Active, Some(true)))
    );
    // Object order has no meaning. Moving bytes between file numbers does.
    let mut swapped = data.clone();
    for (i, j) in [(1, 2), (2, 1)] {
        for k in ["size", "content"] {
            swapped["files"][filename(i, 2)][k] = parts[&filename(j, 2)][k].clone();
        }
    }
    assert!(gist(GIST, &swapped).is_none());
    let notice = history::issue(&contact, 40, 5, &commitment(&pin.id, &openings[0]));
    assert_eq!(
        check(&body, Some(&replay(&notice).unwrap()), Some(&site)),
        Some((Status::Revoked, None))
    );
    let mut mixed = data;
    let last = &mut mixed["files"][filename(2, 2)]["content"];
    let mut altered = last.as_str().unwrap().to_owned();
    altered.replace_range(0..1, if altered.starts_with('A') { "B" } else { "A" });
    *last = json!(altered);
    let (other, _) = gist(GIST, &mixed).unwrap();
    assert!(check(&other, None, Some(&site)).is_none());
}
