//! Public shape and private checks are separate invariants. These tests do
//! not claim to measure indistinguishability or hide traffic side channels.
use super::*;
use permissions::{record, reference, sample, Authority, CHAT, DOCUMENT};
use registry::{build, build_with, contains, BYTES, CAPACITY, CONTEXT, NONCE};

fn pair(v: &Value, name: &str) -> (HashBytes, HashBytes) {
    let cert = record(v, name);
    (
        reference(v, name),
        cert[cert.len() - SIG - 48..cert.len() - SIG]
            .try_into()
            .unwrap(),
    )
}

#[test]
fn empty_through_full_have_the_same_envelope_and_fresh_sorted_slots() {
    assert_eq!((BYTES, NONCE, CAPACITY, CONTEXT), (416, 32, 8, 105));
    let b = bytes(&fixtures()["contact"]);
    let devices: Vec<_> = (0..9).map(|n| ([n; 48], [n + 40; 48])).collect();
    let mut seen = BTreeSet::new();
    for count in 0..=CAPACITY {
        let mut u = b[..CREATED_END].to_vec();
        for _ in 0..2 {
            u = with_devices(&u, 1, 11, &[], &devices[..count]);
            let h = replay(&u).unwrap();
            let p = h.prefixes.last().unwrap();
            assert_eq!(p.len(), 522);
            assert_eq!(p[CONTEXT], 11);
            let s = &p[CONTEXT + 1..];
            assert_eq!(s.len(), BYTES);
            assert!(seen.insert(s[..NONCE].to_vec()));
            let slots: Vec<_> = s[NONCE..].chunks_exact(48).collect();
            assert_eq!(slots.len(), CAPACITY);
            assert!(slots.windows(2).all(|w| w[0] < w[1]));
            assert!(slots.iter().all(|t| seen.insert(t.to_vec())));
            for (n, (g, key)) in devices.iter().enumerate() {
                assert_eq!(contains(&p[..CONTEXT], s, g, key), n < count);
                assert!(!s.windows(48).any(|v| v == g || v == key));
            }
        }
    }
    assert!(build(&[1; CONTEXT], &devices).is_none());
}

#[test]
fn no_partial_padding_or_repeated_grants_on_randomness_failure() {
    let c = &[2; CONTEXT];
    for stop in 0..=8 {
        let mut i = 0;
        assert!(build_with(c, &[], |out| {
            if i == stop {
                return None;
            }
            out.fill(i);
            i += 1;
            Some(())
        })
        .is_none());
    }
    assert!(build_with(c, &[], |out| {
        out.fill(9);
        Some(())
    })
    .is_none());
    for (g, k) in [(1, 2), (1, 3), (2, 2)] {
        assert!(build(c, &[([1; 48], [2; 48]), ([g; 48], [k; 48])]).is_none());
    }
    assert!(build(&c[1..], &[]).is_none());
}

#[test]
fn checks_bind_owner_version_sequence_parent_nonce_grant_and_secret() {
    let v = fixtures();
    let b = bytes(&v["contact"]);
    let (g, key) = pair(&v, "mac");
    let h = alice(&b, 3);
    let p = h.prefixes[1];
    let c = &p[..CONTEXT];
    let s = &p[p.len() - BYTES..];
    assert!(contains(c, s, &g, &key));
    for i in [0, 47, 48, 49, 56, 57, 104] {
        let mut bad = c.to_vec();
        bad[i] ^= 1;
        assert!(!contains(&bad, s, &g, &key));
    }
    let mut bad = s.to_vec();
    bad[0] ^= 1;
    assert!(!contains(c, &bad, &g, &key));
    assert!(!contains(c, &s[1..], &g, &key));
    assert!(!contains(&c[1..], s, &g, &key));
    assert!(!contains(c, s, &g, &pair(&v, "phone").1));
    assert!(!contains(c, s, &pair(&v, "phone").0, &key));
    let cert = record(&v, "mac");
    let mut p = cert[..cert.len() - SIG].to_vec();
    p[TYPED_HEADER] ^= 1;
    let mut only = Authority::new(h);
    let other = only.import(&sign_test(1, "permission", &p)).unwrap();
    assert_ne!(other, g);
    assert!(only.signer(&other, CHAT).is_none());
    assert!(only.import(&cert).is_none());
}

#[test]
fn authenticate_before_inspecting_the_registry_then_check_canonical_form() {
    let v = fixtures();
    let b = bytes(&v["contact"]);
    let start = &b[..CREATED_END];
    let valid = issue(start, 1, 11, &[]);
    let frame = &valid[start.len() + 2..];
    let p = &frame[..frame.len() - SIG];
    let first = &start[HEADER + 2..CREATED_END - SIG];
    let nonce = CONTEXT + 1;
    let tag = nonce + NONCE;
    for i in [nonce, tag - 1, tag, tag + 47, p.len() - 1] {
        let mut bad = frame.to_vec();
        bad[i] ^= 1;
        assert!(
            receive(&bad, &identity_id(&signing(1)), &signing(1), |_| panic!(
                "snapshot decoded before verification"
            ))
            .is_none()
        );
    }
    let reject =
        |bad: &[u8]| assert!(replay(&append(start, &sign_test(1, "history", bad))).is_none());
    reject(&p[..nonce]);
    reject(&p[..p.len() - 48]);
    reject(&[p, &[0; 48]].concat()); // length fits a proof, operation does not
    let mut bad = p.to_vec();
    bad[tag..tag + 96].rotate_right(48);
    reject(&bad);
    let mut bad = p.to_vec();
    bad.copy_within(tag..tag + 48, tag + 48);
    reject(&bad);
    let mut bad = p.to_vec();
    bad[nonce..tag].copy_from_slice(&first[nonce..tag]);
    reject(&bad);
    let mut bad = p.to_vec();
    bad[tag..tag + 48].copy_from_slice(&first[tag..tag + 48]);
    let mut copied: Vec<_> = bad[tag..].chunks_exact(48).collect();
    copied.sort_unstable();
    reject(&[&p[..tag], &copied.concat()].concat());
    let mut old = valid.clone();
    old[ID_LEN] = 2;
    assert!(replay(&old).is_none());
    let mut old = p.to_vec();
    old[ID_LEN] = 2;
    reject(&old);
}

#[test]
fn public_omission_closes_linked_rights_without_private_delivery() {
    let v = fixtures();
    let b = bytes(&v["contact"]);
    let (mac, m) = pair(&v, "mac");
    let (phone, f) = pair(&v, "phone");
    let (new, n) = pair(&v, "replacement");
    let linked = reference(&v, "linked");
    let cold = reference(&v, "recovery");
    let mut state = sample(&v, &b, 1, &["mac", "linked", "recovery"]);
    use Registration::*;
    for (seq, ms, ps, ns) in [
        (1, Never, Never, Never),
        (2, Active, Active, Never),
        (3, Active, Active, Never),
        (4, Closed, Active, Active),
        (5, Closed, Closed, Closed),
    ] {
        state.update(alice(&b, seq)).unwrap();
        let h = &state.contact;
        assert_eq!(h.registration(&mac, &m), ms);
        assert_eq!(h.registration(&phone, &f), ps);
        assert_eq!(h.registration(&new, &n), ns);
        assert_eq!(state.signer(&mac, CHAT).is_some(), ms == Active);
        assert_eq!(state.a2(&linked).is_some(), ms == Active);
        assert_eq!(state.a2(&cold).is_some(), seq < 5);
        assert!(state.signer(&phone, CHAT).is_none());
        assert_eq!(state.signer(&h.heads[0], DOCUMENT).is_some(), seq < 5);
        let late = sample(&v, &b, seq, &["phone", "replacement"]);
        assert_eq!(late.signer(&phone, CHAT).is_some(), ps == Active);
        assert_eq!(late.signer(&new, DOCUMENT).is_some(), ns == Active);
        if seq >= 4 {
            state.update(alice(&b, 2)).unwrap();
            assert!(state.signer(&mac, CHAT).is_none());
            assert!(state.a2(&linked).is_none());
        }
    }
}

#[test]
fn a_tip_match_cannot_hide_a_gap_even_at_first_disclosure() {
    let v = fixtures();
    let b = bytes(&v["contact"]);
    let mac = pair(&v, "mac");
    let phone = pair(&v, "phone");
    let restored = with_devices(&b[..ENDS[3]], 1, 11, &[], &[mac, phone]);
    let hidden = with_devices(&restored, 1, 11, &[], &[phone]);
    for raw in [&restored, &hidden] {
        let h = replay(raw).unwrap();
        assert_eq!(h.registration(&mac.0, &mac.1), Registration::Reappeared);
        let mut early = sample(&v, &b, 2, &["mac", "phone"]);
        assert!(early.update(h).is_none());
        let mut late = Authority::new(replay(raw).unwrap());
        late.import(&record(&v, "phone")).unwrap();
        assert!(late.import(&record(&v, "mac")).is_none());
        for s in [&mut early, &mut late] {
            s.update(alice(&b, 3)).unwrap();
            assert!(s.signer(&mac.0, CHAT).is_none());
            assert!(s.signer(&phone.0, CHAT).is_none());
            assert!(s.signer(&s.contact.heads[0], DOCUMENT).is_none());
        }
    }
}

#[test]
fn ordinary_writes_keep_eight_removals_and_retirement_available() {
    let raw = bytes(&fixtures()["contact"]);
    let mut h = alice(&raw, 2); // one open introduction
    h.pin.sequence = 1013;
    assert!(h.writer_room(11, true, false));
    assert!(!h.writer_room(4, false, false));
    for seq in 1014..1022 {
        h.pin.sequence = seq;
        assert!(!h.writer_room(11, false, false));
        assert!(!h.writer_room(11, true, true));
        assert!(h.writer_room(11, false, true));
        assert!(h.writer_room(10, false, false));
    }
    h.pin.sequence = 1022;
    assert!(!h.writer_room(11, false, true));
    assert!(h.writer_room(10, false, false));
    assert!(h.writer_room(3, false, false));
}
