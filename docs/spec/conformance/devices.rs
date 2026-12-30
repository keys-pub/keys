//! Device enrollment and loss with private certificates.
use super::history::{alice, replay, History, CREATED_END};
use super::permissions::{record, reference, sample, statement, Authority, CHAT, DOCUMENT};
use super::*;

struct Request {
    previous: history::Checkpoint,
    revision: u64,
    candidate: Public,
    rights: u8,
    challenge: [u8; 32],
    consumed: bool,
}
impl Request {
    fn confirm(
        &mut self,
        state: &History,
        current: u64,
        proof: &[u8],
        compared: &HashBytes,
    ) -> bool {
        !state.retired && self.verify_request(state.pin, current, proof, compared)
    }
    fn confirm_creation(
        &mut self,
        owner: &Public,
        current: u64,
        proof: &[u8],
        compared: &HashBytes,
    ) -> bool {
        let id = identity_id(owner).0;
        self.verify_request(
            history::Checkpoint {
                profile: I3,
                id,
                head: id,
                sequence: 0,
            },
            current,
            proof,
            compared,
        )
    }
    fn verify_request(
        &mut self,
        pin: history::Checkpoint,
        current: u64,
        proof: &[u8],
        compared: &HashBytes,
    ) -> bool {
        if self.consumed
            || self.revision != current
            || self.previous != pin
            || !matches!(self.rights, 1..=3)
            || proof.len() != 3495
            || proof[..48] != signer_id(&self.candidate).0
            || proof[48] != I3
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
            &p.sequence.to_be_bytes(),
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
        revision: 7,
        candidate: signing(4),
        rights: 3,
        challenge: [3; 32],
        consumed: false,
    };
    assert!(!r.confirm(&state, 7, &proof, &[0; 48]));
    assert!(r.confirm(&state, 7, &proof, &pair));
    assert!(!r.confirm(&state, 7, &proof, &pair));
    // Possession and comparison alone cannot activate the signer.
    let mut granted = Authority::new(state);
    let g = reference(&v, "mac");
    assert!(granted.signer(&g, CHAT).is_none());
    assert_eq!(granted.import(&record(&v, "mac")), Some(g));
    assert!(granted.signer(&g, CHAT).is_none());
    granted.update(alice(&raw, 2)).unwrap();
    assert_eq!(
        granted.signer(&g, CHAT),
        Some(r.candidate.encode().as_slice())
    );
}

#[test]
fn prepaired_device_only_activates_with_a_verified_create() {
    let v = fixtures();
    let bundle = bytes(&v["bob"]);
    let created = replay(&bundle).unwrap();
    let id = created.pin.id;
    let owner = Public::decode(&created.owner.try_into().unwrap());
    let cert = record(&v, "bob");
    let candidate = Public::decode(&cert[51..51 + PUBLIC_KEY].try_into().unwrap());
    let mut r = Request {
        previous: history::Checkpoint {
            profile: I3,
            id,
            head: id,
            sequence: 0,
        },
        revision: 0,
        candidate: candidate.clone(),
        rights: cert[50],
        challenge: [73; 32],
        consumed: false,
    };
    let q = [
        signer_id(&candidate).0.as_slice(),
        &[I3],
        &id,
        &0u64.to_be_bytes(),
        &id,
        &[r.rights],
        &r.challenge,
    ]
    .concat();
    let pair = hash(&input(
        "pair",
        &[q.as_slice(), candidate.encode().as_slice()].concat(),
    ));
    let proof = sign_test(17, "enroll", &q);
    assert!(!r.confirm_creation(&signing(1), 0, &proof, &pair));
    assert!(!r.confirm(&created, 0, &proof, &pair));
    assert!(r.confirm_creation(&owner, 0, &proof, &pair));
    assert!(!r.confirm_creation(&owner, 0, &proof, &pair));
    assert!(replay(&bundle[..2001]).is_none());
    let mut known = Authority::new(created);
    let g = known.import(&cert).unwrap();
    assert_eq!(known.signer(&g, CHAT), Some(candidate.encode().as_slice()));
}

#[test]
fn proof_is_scoped_to_owner_challenge_rights_key_and_current_state() {
    let v = fixtures();
    let raw = bytes(&v["contact"]);
    let state = alice(&raw, 1);
    let proof = bytes(&v["proof"]);
    let pair = bytes(&v["pair"]).try_into().unwrap();
    let request = || Request {
        previous: state.pin,
        revision: 7,
        candidate: signing(4),
        rights: 3,
        challenge: [3; 32],
        consumed: false,
    };
    for i in [0, 48, 49, 97, 105, 153, 154, 186, 3494] {
        let mut bad = proof.clone();
        bad[i] ^= 1;
        assert!(!request().confirm(&state, 7, &bad, &pair));
    }
    assert!(!request().confirm(&state, 8, &proof, &pair));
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
        assert!(!r.confirm(&state, 7, &proof, &pair));
    }
    assert!(!request().confirm(&alice(&raw, 2), 7, &proof, &pair));
    let bob = bytes(&v["bob"]);
    let other = replay(&bob[..CREATED_END]).unwrap();
    assert!(!Request {
        previous: other.pin,
        ..request()
    }
    .confirm(&other, 7, &proof, &pair));
    let wrong = sign_test(4, "content", &proof[..proof.len() - SIG]);
    assert!(!request().confirm(&state, 7, &wrong, &pair));
}

#[test]
fn devices_have_least_privilege_and_retirement_closes_all() {
    let v = fixtures();
    let raw = bytes(&v["contact"]);
    let mut h = sample(&v, &raw, 4, &["phone", "replacement", "recovery"]);
    let g = reference(&v, "phone");
    let replacement = reference(&v, "replacement");
    let j = reference(&v, "recovery");
    assert_eq!(h.signer(&g, CHAT), Some(signing(19).encode().as_slice()));
    assert_eq!(h.signer(&g, DOCUMENT), None);
    assert_eq!(
        h.signer(&replacement, DOCUMENT),
        Some(signing(21).encode().as_slice())
    );
    assert_eq!(h.signer(&replacement, CHAT), None);
    assert_eq!(h.signer(&g, 3), None);
    assert_eq!(h.signer(&h.contact.heads[0], CHAT), None);
    assert!(h.signer(&j, DOCUMENT).is_none());
    h.update(alice(&raw, 5)).unwrap();
    h.update(alice(&raw, 1)).unwrap();
    assert!(h.contact.retired);
    assert!(h.a2(&j).is_none());
    for grant in [replacement, h.contact.heads[0], g] {
        assert!(h.signer(&grant, DOCUMENT).is_none());
    }
    assert!(h.signer(&g, CHAT).is_none());
}

#[test]
fn lost_laptop_closes_linked_keys_only() {
    let v = fixtures();
    let raw = bytes(&v["contact"]);
    let mut known = sample(&v, &raw, 2, &["mac", "phone", "linked", "recovery"]);
    let [mac, phone, bound, cold] =
        ["mac", "phone", "linked", "recovery"].map(|n| reference(&v, n));
    let before = known.contact.pin;
    assert!(known.signer(&mac, CHAT).is_some() && known.signer(&mac, DOCUMENT).is_some());
    assert_eq!(
        known.a2(&bound),
        Some(Wing::sk_to_pk(&wing(5)).to_bytes().as_slice())
    );
    assert_eq!(known.import(&record(&v, "withdrawMac")), Some(mac));
    assert_eq!(known.contact.pin, before);
    assert!(known.signer(&mac, DOCUMENT).is_none() && known.signer(&mac, CHAT).is_none());
    assert!(known.signer(&phone, CHAT).is_some());
    assert!(known.a2(&bound).is_none());
    assert_eq!(
        known.a2(&cold),
        Some(Wing::sk_to_pk(&wing(20)).to_bytes().as_slice())
    );
    assert_eq!(known.import(&record(&v, "withdrawRecovery")), Some(cold));
    assert!(known.a2(&cold).is_none());
    let file = bytes(&v["archive"]);
    for seed in [20, 5] {
        assert!(open_archive(&v, &file, &wing(seed)).is_some());
    }
    assert!(open_archive(&v, &file, &wing(21)).is_none());
}

#[test]
fn private_withdrawals_and_custody_converge_in_every_order() {
    let v = fixtures();
    let raw = bytes(&v["contact"]);
    let mac = reference(&v, "mac");
    let bound = reference(&v, "linked");
    let mut permutations = 0;
    for i in 0..3 {
        for j in 0..3 {
            if i == j {
                continue;
            }
            let mut h = sample(&v, &raw, 2, &[]);
            let mut sent = [false; 3];
            for n in [i, j, 3 - i - j] {
                let name = ["mac", "linked", "withdrawMac"][n];
                let frame = record(&v, name);
                let r = h.import(&frame).unwrap();
                assert_eq!(h.import(&frame), Some(r));
                sent[n] = true;
                assert_eq!(h.a2(&bound).is_some(), sent[0] && sent[1] && !sent[2]);
                assert_eq!(h.signer(&mac, CHAT).is_some(), sent[0] && !sent[2]);
            }
            h.update(alice(&raw, 3)).unwrap();
            h.update(alice(&raw, 1)).unwrap();
            assert_eq!(h.import(&record(&v, "mac")), Some(mac));
            assert!(h.signer(&mac, CHAT).is_none() && h.a2(&bound).is_none());
            permutations += 1;
        }
    }
    assert_eq!(permutations, 6);
}

fn grant(n: u8, rights: u8) -> Vec<u8> {
    statement(
        1,
        1,
        &[&[rights][..], signing(n).encode().as_slice(), &[n; 48]].concat(),
    )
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
fn owner_document_authority_independent_of_enrollment_and_no_key_recycling() {
    let v = fixtures();
    let b = bytes(&v["contact"]);
    let mut h = sample(&v, &b, 2, &["mac", "withdrawMac"]);
    let g0 = h.contact.heads[0];
    assert_eq!(h.signer(&g0, DOCUMENT), Some(h.contact.owner));
    assert!(h.signer(&g0, CHAT).is_none());
    for bad in [
        grant(1, 1),
        grant(4, 2),
        grant(4, 3),
        grant(6, 0),
        grant(6, 4),
        grant(8, 255),
    ] {
        assert!(!h.can_issue(&bad));
    }
    assert!(h.can_issue(&grant(6, 1)));
    // A contradictory owner-signed re-use must freeze the conflicting view.
    assert!(h.import(&grant(4, 2)).is_none());
    assert!(h.signer(&g0, DOCUMENT).is_none());
}
#[test]
fn wrong_owner_role_and_wrong_domain_have_no_authority() {
    let v = fixtures();
    let b = bytes(&v["contact"]);
    let mut h = sample(&v, &b, 2, &["mac"]);
    let g = reference(&v, "mac");
    for wrong in [
        record(&v, "bob"),
        statement(14, 3, &g),
        statement(1, 3, &h.contact.heads[0]),
        statement(4, 3, &g),
        sign_test(
            4,
            "permission",
            &[h.contact.pin.id.as_slice(), &[I3, 3], &g].concat(),
        ),
    ] {
        assert!(h.import(&wrong).is_none());
    }
    assert!(h.signer(&g, CHAT).is_some());
    assert!(!h.can_issue(&record(&v, "bobArchive")));
}
#[test]
fn archive_rights_do_not_enable_signing_or_require_a_device() {
    let v = fixtures();
    let b = bytes(&v["contact"]);
    let mut h = sample(&v, &b, 1, &["recovery"]);
    let j = reference(&v, "recovery");
    assert!(h.a2(&j).is_some() && h.signer(&j, DOCUMENT).is_none());
    h.import(&record(&v, "withdrawRecovery")).unwrap();
    assert!(h.a2(&j).is_none());
    assert!(!h.can_issue(&record(&v, "recovery")));
}
#[test]
fn revoked_archive_components_and_closed_custodians_stay_closed() {
    let v = fixtures();
    let b = bytes(&v["contact"]);
    let state = sample(&v, &b, 2, &["mac", "linked", "withdrawMac"]);
    let old = recipient(state.contact.heads[0], 5);
    let new = recipient(state.contact.heads[0], 77);
    let split = 49 + 1184;
    for bad in [
        [&old[..split], &new[split..]].concat(),
        [&new[..split], &old[split..]].concat(),
        recipient(reference(&v, "mac"), 77),
        old[..old.len() - 1].to_vec(),
    ] {
        assert!(!state.can_issue(&statement(1, 2, &bad)));
    }
    assert!(state.can_issue(&statement(1, 2, &new)));
}
#[test]
fn unsupported_archive_formats_are_inert_but_revocable() {
    let v = fixtures();
    let b = bytes(&v["contact"]);
    let mut state = sample(&v, &b, 2, &["phone"]);
    let phone = reference(&v, "phone");
    let mut arg = [&[0xfe][..], &phone, b"opaque"].concat();
    let frame = statement(1, 2, &arg);
    assert!(state.can_issue(&frame));
    let j = state.import(&frame).unwrap();
    assert!(state.a2(&j).is_none());
    assert_eq!(state.import(&statement(1, 3, &j)), Some(j));
    assert!(state.signer(&phone, CHAT).is_some());
    arg[0] = 0;
    assert!(state.import(&statement(1, 2, &arg)).is_none());
}
#[test]
fn writer_limits_are_independent_and_release_slots_after_loss() {
    let v = fixtures();
    let b = bytes(&v["contact"]);
    let mut h = sample(&v, &b, 1, &[]);
    let custodian = h.contact.heads[0];
    for n in 100..108 {
        for f in [grant(n, 3), statement(1, 2, &recipient(custodian, n + 10))] {
            assert!(h.can_issue(&f));
            h.import(&f).unwrap();
        }
    }
    assert!(!h.can_issue(&grant(132, 3)));
    assert!(!h.can_issue(&statement(1, 2, &recipient(custodian, 130))));
    let g = h.import(&grant(100, 3)).unwrap();
    h.import(&statement(1, 3, &g)).unwrap();
    assert!(h.can_issue(&grant(132, 3)));
    assert!(!h.can_issue(&statement(1, 2, &recipient(custodian, 130))));
}
