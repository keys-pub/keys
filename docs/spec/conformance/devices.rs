//! Enrollment proofs are private. Only the owner-signed grant goes on the chain.
use super::history::{alice, issue, replay, History, CHAT, CREATED_END, DOCUMENT, ENDS};
use super::*;

struct Request {
    previous: history::Checkpoint,
    candidate: Public,
    rights: u8,
    challenge: [u8; 32],
    consumed: bool,
}
impl Request {
    fn confirm(&mut self, state: &History, proof: &[u8], compared: &HashBytes) -> bool {
        if self.consumed
            || self.previous != state.pin
            || state.retired
            || !matches!(self.rights, 1..=3)
            || proof.len() != 3495
            || proof[..48] != signer_id(&self.candidate).0
            || proof[48] != I2
        {
            return false;
        }
        let (q, sig) = proof.split_at(proof.len() - SIG);
        if !verify(&self.candidate, "enroll", q, sig) {
            return false;
        }
        let p = self.previous;
        let body = [
            p.id.as_slice(),
            &(p.sequence + 1).to_be_bytes(),
            &p.head,
            &[self.rights],
            &self.challenge,
        ]
        .concat();
        if q[SIGNED_HEADER..] != body
            || hash(&input(
                "pair",
                &[q, self.candidate.encode().as_slice()].concat(),
            )) != *compared
        {
            return false;
        }
        self.consumed = true;
        true
    }
}

#[test]
fn one_confirmed_device_proof_one_grant() {
    let v = fixtures();
    let raw = bytes(&v["contact"]);
    let state = alice(&raw, 1);
    let proof = bytes(&v["proof"]);
    let pair = bytes(&v["pair"]).try_into().unwrap();
    let mut r = Request {
        previous: state.pin,
        candidate: signing(4),
        rights: 3,
        challenge: [3; 32],
        consumed: false,
    };
    assert!(!r.confirm(&state, &proof, &[0; 48]));
    assert!(r.confirm(&state, &proof, &pair));
    assert!(!r.confirm(&state, &proof, &pair));
    // Possession and comparison alone cannot activate the signer.
    assert!(state.devices.is_empty());
    let granted = alice(&raw, 2);
    assert_eq!(
        granted.signer(&granted.pin.head, CHAT),
        Some(r.candidate.encode().as_slice())
    );
}

#[test]
fn proof_is_scoped_to_owner_challenge_rights_key_and_predecessor() {
    let v = fixtures();
    let raw = bytes(&v["contact"]);
    let state = alice(&raw, 1);
    let proof = bytes(&v["proof"]);
    let pair = bytes(&v["pair"]).try_into().unwrap();
    let request = || Request {
        previous: state.pin,
        candidate: signing(4),
        rights: 3,
        challenge: [3; 32],
        consumed: false,
    };
    for i in [0, 48, 49, 97, 105, 153, 154, 186, 3494] {
        let mut bad = proof.clone();
        bad[i] ^= 1;
        assert!(!request().confirm(&state, &bad, &pair));
    }
    for mut r in [
        Request {
            candidate: signing(19),
            ..request()
        },
        Request {
            challenge: [1; 32],
            ..request()
        },
        Request {
            rights: 1,
            ..request()
        },
    ] {
        assert!(!r.confirm(&state, &proof, &pair));
    }
    assert!(!request().confirm(&alice(&raw, 2), &proof, &pair));
    let bob = bytes(&v["bob"]);
    let other = replay(&bob[..CREATED_END]).unwrap();
    assert!(!Request {
        previous: other.pin,
        ..request()
    }
    .confirm(&other, &proof, &pair));
    let wrong = sign_test(4, "content", &proof[..proof.len() - SIG]);
    assert!(!request().confirm(&state, &wrong, &pair));
}

#[test]
fn devices_have_least_privilege_and_retirement_closes_all() {
    let v = fixtures();
    let raw = bytes(&v["contact"]);
    let h = alice(&raw, 9);
    let g = h.heads[2];
    let replacement = h.heads[8];
    assert_eq!(h.signer(&g, CHAT), Some(signing(19).encode().as_slice()));
    assert_eq!(h.signer(&g, DOCUMENT), None);
    assert_eq!(
        h.signer(&replacement, DOCUMENT),
        Some(signing(21).encode().as_slice())
    );
    assert_eq!(h.signer(&replacement, CHAT), None);
    assert_eq!(h.signer(&h.heads[0], CHAT), None);
    assert_eq!(h.signer(&h.heads[4], DOCUMENT), None);
    let ended = alice(&raw, 11);
    assert!(ended.devices.is_empty() && ended.archives.is_empty());
    assert_eq!(ended.signer(&replacement, DOCUMENT), None);
}

#[test]
fn lost_laptop_closes_linked_keys_only() {
    let v = fixtures();
    let raw = bytes(&v["contact"]);
    let old = alice(&raw, 6);
    let known = alice(&raw, 7);
    let [owner, mac, phone, bound, cold] = old.heads[..5].try_into().unwrap();
    assert_eq!(known.pin.id, old.pin.id);
    assert!(old.signer(&mac, CHAT).is_some());
    assert!(old.signer(&mac, DOCUMENT).is_some());
    assert!(known.signer(&mac, CHAT).is_none());
    assert!(known.signer(&mac, DOCUMENT).is_none());
    assert_eq!(known.signer(&phone, CHAT), old.signer(&phone, CHAT));
    assert_eq!(
        old.a2(&bound),
        Some(Wing::sk_to_pk(&wing(5)).to_bytes().as_slice())
    );
    assert!(known.a2(&bound).is_none());
    assert_eq!(
        known.a2(&cold),
        Some(Wing::sk_to_pk(&wing(20)).to_bytes().as_slice())
    );
    assert_eq!(known.archives[&cold].custodian, owner);
    assert_eq!(old.introductions, known.introductions);
    assert!(alice(&raw, 10).a2(&cold).is_none());
    let still_readable = bytes(&v["archive"]);
    assert!(open_archive(&v, &still_readable, &wing(20)).is_some());
    assert!(open_archive(&v, &still_readable, &wing(5)).is_some());
    assert!(open_archive(&v, &still_readable, &wing(21)).is_none());
}

fn grant(n: u8, rights: u8) -> Vec<u8> {
    [&[rights][..], signing(n).encode().as_slice()].concat()
}

#[test]
fn no_implicit_owner_fallback_or_key_recycling() {
    let b = bytes(&fixtures()["contact"]);
    let old = alice(&b, 2);
    let end = issue(&b[..ENDS[1]], 1, 6, &old.pin.head);
    let h = replay(&end).unwrap();
    assert!(h.devices.is_empty() && h.delegated);
    assert!(h.signer(&h.heads[0], DOCUMENT).is_none());
    for arg in [
        grant(1, 1),
        grant(4, 2),
        grant(6, 0),
        grant(6, 4),
        grant(8, 255),
        vec![],
    ] {
        assert!(replay(&issue(&end, 1, 2, &arg)).is_none());
    }
    assert!(replay(&issue(&end, 1, 6, &old.pin.head)).is_none());
    assert!(replay(&issue(&end, 1, 2, &grant(6, 1))).is_some());
}

#[test]
fn cannot_withdraw_someone_elses_grant_or_replace_owner_authority() {
    let v = fixtures();
    let b = bytes(&v["contact"]);
    let base = &b[..ENDS[4]];
    let h = replay(base).unwrap();
    let bob = bytes(&v["bob"]);
    let other = replay(&bob).unwrap();
    for (op, key) in [
        (6, other.heads[1]),
        (6, h.heads[0]),
        (6, h.heads[3]),
        (8, h.heads[1]),
        (8, other.heads[2]),
    ] {
        assert!(replay(&issue(base, 1, op, &key)).is_none())
    }
    for op in [2, 3, 4, 6, 7, 8, 9, 10] {
        let arg = if op == 2 {
            grant(7, 3)
        } else {
            h.heads[1].to_vec()
        };
        assert!(replay(&issue(base, 4, op, &arg)).is_none());
    }
}

fn recipient(custodian: HashBytes, n: u8) -> Vec<u8> {
    [
        &[A2][..],
        &custodian,
        Wing::sk_to_pk(&wing(n)).to_bytes().as_slice(),
    ]
    .concat()
}

#[test]
fn archive_rights_do_not_enable_signing_or_require_a_device() {
    let b = bytes(&fixtures()["contact"]);
    let first = &b[..CREATED_END];
    let owner = replay(first).unwrap().pin.head;
    let bytes = issue(first, 1, 7, &recipient(owner, 20));
    let h = replay(&bytes).unwrap();
    assert_eq!(h.signer(&owner, DOCUMENT), Some(h.owner));
    assert!(h.devices.is_empty() && h.a2(&h.pin.head).is_some());
    let ended = issue(&bytes, 1, 8, &h.pin.head);
    assert!(replay(&ended).unwrap().a2(&h.pin.head).is_none());
    assert!(replay(&issue(&ended, 1, 7, &recipient(owner, 20))).is_none());
}

#[test]
fn revoked_archive_components_and_closed_custodians_stay_closed() {
    let b = bytes(&fixtures()["contact"]);
    let state = alice(&b, 7);
    let base = &b[..ENDS[6]];
    let old = recipient(state.heads[0], 5);
    let new = recipient(state.heads[0], 77);
    let split = 49 + 1184;
    for bad in [
        [&old[..split], &new[split..]].concat(),
        [&new[..split], &old[split..]].concat(),
        recipient(state.heads[1], 77),
        old[..old.len() - 1].to_vec(),
    ] {
        assert!(replay(&issue(base, 1, 7, &bad)).is_none());
    }
    assert!(replay(&issue(base, 1, 8, &state.heads[3])).is_none());
}

#[test]
fn unsupported_archive_formats_are_inert_but_revocable() {
    let b = bytes(&fixtures()["contact"]);
    let state = alice(&b, 3);
    let arg = [&[0xfe][..], &state.heads[2], b"opaque"].concat();
    let next = issue(&b[..ENDS[2]], 1, 7, &arg);
    let h = replay(&next).unwrap();
    assert!(h.a2(&h.pin.head).is_none());
    assert_eq!(h.devices, state.devices);
    let after = issue(&next, 1, 8, &h.pin.head);
    assert!(replay(&after).unwrap().archives.is_empty());
    let mut invalid = arg;
    invalid[0] = 0;
    assert!(replay(&issue(&next, 1, 7, &invalid)).is_none());
}

#[test]
fn device_and_recipient_counts_are_independent_and_bounded() {
    let b = bytes(&fixtures()["contact"]);
    let initial = alice(&b, 1);
    let mut current = b[..CREATED_END].to_vec();
    for n in 100..108 {
        current = issue(&current, 1, 2, &grant(n, 3));
        current = issue(&current, 1, 7, &recipient(initial.pin.head, n + 10));
    }
    let all = replay(&current).unwrap();
    assert_eq!((all.devices.len(), all.archives.len()), (8, 8));
    assert!(replay(&issue(&current, 1, 2, &grant(132, 3))).is_none());
    assert!(replay(&issue(&current, 1, 7, &recipient(initial.pin.head, 130))).is_none());
}
