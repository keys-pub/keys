//! Fixture checks, not a complete session or MLS implementation. All inputs are public.
use super::*;
use aes_gcm_siv::{
    aead::{Aead as SivAead, KeyInit as SivInit, Payload as SivPayload},
    Aes256GcmSiv,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};

fn expand<const N: usize>(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, &mut out)
        .unwrap();
    out
}

fn signed(role: &str, seed: u8, body: &[u8]) -> Vec<u8> {
    let sk = SigningKey::<MlDsa65>::from_seed(&[seed; 32].into());
    let id = hash(&input("signer", &sk.verifying_key().encode()));
    let mut p = [id.as_slice(), &[VERSION], body].concat();
    let signature: Signature<MlDsa65> = sk.sign(&input(role, &p));
    p.extend_from_slice(&signature.encode());
    p
}

#[test]
fn invitation_and_independent_roots() {
    let v = fixtures();
    let bob = bob_at_creation(&v);
    let handle = pinned_prekey(&bytes(&v["sessionPrekey"]), bob, ISSUED, WEEK, 29).unwrap();
    let x0 = x25519([28; 32], X25519_BASEPOINT_BYTES);
    let transcript = [
        &[VERSION][..],
        &bytes(&v["identity"]),
        &bytes(&v["heads"][0]),
        &bob.0,
        &bob.1,
        &x0,
        &handle,
    ]
    .concat();
    let text = [transcript.as_slice(), &[27; 32]].concat();
    let object = bytes(&v["invite"]);
    assert_eq!((text.len(), object.len()), (225, 6887));
    let mut pending = Some(wing(29));
    assert!(open_single(&v, &object, &mut pending, &text, handle, 5).is_none());
    assert!(open_single(&v, &object, &mut pending, &text, handle, 9).is_some());
    assert!(open_single(&v, &object, &mut pending, &text, handle, 9).is_none());
    let sid = hash(&input("session-id", &transcript));
    assert_eq!(sid.as_slice(), bytes(&v["sessionID"]));
    let roots = expand::<64>(&sid, &text[193..], &input("session-init", &[]));
    assert_eq!(roots.as_slice(), bytes(&v["sessionRoots"]));
    assert_ne!(roots[..32], roots[32..]);
}

// First classical step, plus Signal's first SPQR output recorded by the optional probe.
fn first_key(root: &[u8], dh: &[u8], pq: &[u8], sid: &[u8]) -> [u8; 32] {
    let next = expand::<64>(root, dh, &input("session-root", &[]));
    let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&next[32..]).unwrap();
    mac.update(&[1]);
    expand(
        pq,
        &mac.finalize().into_bytes(),
        &input("session-hybrid", sid),
    )
}

#[test]
fn hybrid_acceptance_requires_both_keys_and_valid_frame() {
    let v = fixtures();
    let roots = bytes(&v["sessionRoots"]);
    let sid = bytes(&v["sessionID"]);
    let probe: Value = serde_json::from_str(include_str!("spqr.json")).unwrap();
    let pq = bytes(&probe[0]["key"]);
    let q = bytes(&probe[0]["wire"]);
    assert_eq!(q[0], 1);
    let u = x25519([28; 32], X25519_BASEPOINT_BYTES);
    let v_dh = x25519([31; 32], X25519_BASEPOINT_BYTES);
    let e = x25519([31; 32], u);
    let mk = first_key(&roots[..32], &e, &pq, &sid);
    let peer = first_key(&roots[..32], &x25519([28; 32], v_dh), &pq, &sid);
    assert_eq!(mk, peer);
    let nonce = [32; 12];
    let sender = signing(17);
    let id = hash(&input("signer", &sender.encode()));
    let header = [
        id.as_slice(),
        &[VERSION],
        &sid,
        &[0],
        &0u64.to_be_bytes(),
        &v_dh,
        &[0; 8],
        &(q.len() as u16).to_be_bytes(),
        &q,
        &nonce,
    ]
    .concat();
    let aad = input("session-aad", &header);
    let cipher = Aes256GcmSiv::new_from_slice(&mk).unwrap();
    let ct = cipher
        .encrypt(
            &nonce.into(),
            SivPayload {
                msg: &[1],
                aad: &aad,
            },
        )
        .unwrap();
    let body = [&header[33..], &ct].concat();
    let frame = signed("session-frame", 17, &body);
    let mut expected = 0u64;
    let mut accept = |f: &[u8], key: &[u8]| -> Option<()> {
        if !(3455..=71037).contains(&f.len()) {
            return None;
        }
        let b = authenticated(f, f.len(), "session-frame", &sender)?;
        if b[..32] != sid || b[32] != 0 || b[33..41] != expected.to_be_bytes() {
            return None;
        }
        let n = u16::from_be_bytes(b[81..83].try_into().ok()?) as usize;
        if !(1..=2048).contains(&n) || b.get(83..83 + n)? != q {
            return None;
        }
        let end = 116 + n + 12;
        let a = f.get(..end)?;
        let data = f.get(end..f.len() - SIG)?;
        let plain = Aes256GcmSiv::new_from_slice(key)
            .ok()?
            .decrypt(
                a[end - 12..].into(),
                SivPayload {
                    msg: data,
                    aad: &input("session-aad", a),
                },
            )
            .ok()?;
        if plain != [1] {
            return None;
        }
        expected += 1;
        Some(())
    };
    let mut bad = frame.clone();
    bad[116] ^= 1;
    assert!(accept(&bad, &peer).is_none());
    let mut changed = body.clone();
    changed[41] ^= 1;
    assert!(accept(&signed("session-frame", 17, &changed), &peer).is_none());
    assert!(accept(&frame, &first_key(&roots[..32], &e, &[0; 32], &sid)).is_none());
    assert!(accept(&frame, &first_key(&roots[..32], &[0; 32], &pq, &sid)).is_none());
    assert!(accept(&frame, &peer).is_some());
    assert!(accept(&frame, &peer).is_none());
}

#[test]
fn mls_leaf_authority_and_roster_policy() {
    let v = fixtures();
    let leaf = SigningKey::<ml_dsa::MlDsa44>::from_seed(&[33; 32].into())
        .verifying_key()
        .encode();
    let id = bytes(&v["identity"]);
    let epoch = bytes(&v["heads"][0]);
    let credential = signed(
        "mls-leaf",
        4,
        &[id.as_slice(), &epoch, &hash(&leaf)].concat(),
    );
    let authorized = |key: &[u8], era: &[u8]| {
        authenticated(&credential, 3438, "mls-leaf", &signing(4))
            == Some([id.as_slice(), era, &hash(key)].concat().as_slice())
    };
    assert!(authorized(&leaf, &epoch));
    assert!(!authorized(&leaf, &bytes(&v["heads"][4])));
    assert!(!authorized(&[0; 1312], &epoch));
    let alice: [u8; 32] = id.try_into().unwrap();
    let bob = bob_at_creation(&v).0;
    let carol = [34; 32];
    let members = [alice, bob, carol];
    let can_remove = |sender, remove: &[[u8; 32]]| {
        let admins = [alice, bob];
        members.contains(&sender)
            && admins.contains(&sender)
            && remove.iter().all(|i| members.contains(i))
            && !remove.contains(&sender)
            && admins.iter().any(|i| !remove.contains(i))
    };
    assert!(can_remove(alice, &[bob][..]));
    assert!(!can_remove(carol, &[bob][..]));
    assert!(!can_remove(alice, &[alice, bob][..]));
}

#[test]
fn batch_binds_request_and_counts_quorum_per_identity() {
    let v = fixtures();
    let (bob, bob_head) = bob_at_creation(&v);
    let mut ordered = [
        (bytes(&v["identity"]), bytes(&v["heads"][0])),
        (bob.to_vec(), bob_head.to_vec()),
    ];
    ordered.sort();
    let request = [
        &[1u8][..],
        &[35; 32],
        &2u16.to_be_bytes(),
        &ordered[0].0,
        &ordered[1].0,
    ]
    .concat();
    let commitment = hash(&input("batch-request", &request));
    let mut seen = [0u8; 2];
    // Five votes for the first ID and four for the second, including two abstentions.
    for i in [0u8, 1, 2, 3, 4, 5, 6, 2] {
        let mut body = [commitment.as_slice(), &2u16.to_be_bytes()].concat();
        for (j, (_, head)) in ordered.iter().enumerate() {
            if i >= 5 - j as u8 {
                body.extend_from_slice(&[0; 40]);
            } else {
                body.extend_from_slice(&1u64.to_be_bytes());
                body.extend_from_slice(head);
            }
        }
        let receipt = signed("witness-batch", 40 + i, &body);
        let b = authenticated(&receipt, 3376 + 40 * 2, "witness-batch", &signing(40 + i)).unwrap();
        let matches =
            |r: &[u8]| b[..32] == hash(&input("batch-request", r)) && b[32..34] == r[33..35];
        assert!(matches(&request));
        let mut changed = request.clone();
        changed[1] ^= 1;
        assert!(!matches(&changed));
        let mut swapped = request.clone();
        swapped[35..].rotate_left(32);
        assert!(!matches(&swapped));
        for (j, entry) in b[34..].chunks_exact(40).enumerate() {
            if entry[..8] == 1u64.to_be_bytes() && entry[8..] == ordered[j].1 {
                seen[j] |= 1 << i;
            }
        }
    }
    assert_eq!(seen.map(u8::count_ones), [5, 4]);
    assert_eq!(7 * (3376 + 40 * 256), 95_312);
}

#[test]
fn group_commit_conflict_requires_roster_reconfirmation() {
    // Application ordering model only. Assume the MLS provider has verified each proposal.
    let mut epoch = 7u64;
    let mut roster = vec!["Alice", "Bob", "Carol"];
    let draft = (epoch, roster.clone());
    let mut commit = |parent, next: Vec<&'static str>| {
        if parent != epoch {
            return false;
        }
        roster = next;
        epoch += 1;
        true
    };
    assert!(commit(7, vec!["Alice", "Bob"]));
    assert!(!commit(7, vec!["Alice", "Bob", "Carol", "Dana"]));
    assert_eq!(roster, ["Alice", "Bob"]);
    assert_ne!(draft, (epoch, roster));
}

// Application policy over MLS-provider-verified events, not an MLS wire decoder.
// The proposal reference commits to the signed Add, including its exact KeyPackage.
mod expansion {
    type Id = [u8; 32];
    type ProposalRef = [u8; 48]; // SHA-384 for the proposed suite
    const ALICE: Id = [1; 32];
    const BOB: Id = [2; 32];
    const CAROL: Id = [3; 32];
    const DIRECT: [u8; 2] = [1, 0];
    const GROUP: [u8; 2] = [1, 1];

    #[derive(Clone, Debug, PartialEq)]
    struct Audience {
        id: Id,
        epoch: u64,
        kind: [u8; 2],
        members: Vec<Id>,
    }

    #[derive(Clone, Copy)]
    struct PendingAdd {
        id: Id,
        epoch: u64,
        proposer: Id,
        entrant: Id,
        reference: ProposalRef,
    }

    // A provider extracts this shape only for one Add and one kind change
    // with an UpdatePath. No other changes are allowed in this transition.
    #[derive(Clone, Copy)]
    struct Commit {
        author: Id,
        reference: Option<ProposalRef>,
        next_kind: [u8; 2],
    }

    fn expand(parent: &Audience, add: PendingAdd, commit: Commit) -> Option<Audience> {
        if parent.kind != DIRECT
            || parent.members.len() != 2
            || parent.id != add.id
            || parent.epoch != add.epoch
            || !parent.members.contains(&add.proposer)
            || !parent.members.contains(&commit.author)
            || add.proposer == commit.author
            || parent.members.contains(&add.entrant)
            || commit.reference != Some(add.reference)
            || commit.next_kind != GROUP
        {
            return None;
        }
        let mut next = parent.clone();
        next.epoch = parent.epoch.checked_add(1)?;
        next.kind = GROUP;
        next.members.push(add.entrant);
        Some(next)
    }

    fn example() -> (Audience, PendingAdd, Commit) {
        let id = [8; 32];
        let reference = [9; 48];
        (
            Audience {
                id,
                epoch: 7,
                kind: DIRECT,
                members: vec![ALICE, BOB],
            },
            PendingAdd {
                id,
                epoch: 7,
                proposer: ALICE,
                entrant: CAROL,
                reference,
            },
            Commit {
                author: BOB,
                reference: Some(reference),
                next_kind: GROUP,
            },
        )
    }

    #[test]
    fn two_authors_and_exact_proposal_required() {
        let (direct, add, commit) = example();
        for author in [ALICE, CAROL] {
            assert!(expand(&direct, add, Commit { author, ..commit }).is_none());
        }
        for reference in [None, Some([7; 48])] {
            assert!(expand(
                &direct,
                add,
                Commit {
                    reference,
                    ..commit
                }
            )
            .is_none());
        }
        for next_kind in [DIRECT, [1, 2], [2, 1]] {
            assert!(expand(
                &direct,
                add,
                Commit {
                    next_kind,
                    ..commit
                }
            )
            .is_none());
        }
        for other in [
            PendingAdd { id: [7; 32], ..add },
            PendingAdd { epoch: 6, ..add },
            PendingAdd {
                proposer: CAROL,
                ..add
            },
            PendingAdd {
                entrant: BOB,
                ..add
            },
        ] {
            assert!(expand(&direct, other, commit).is_none());
        }
        let reversed = expand(
            &direct,
            PendingAdd {
                proposer: BOB,
                ..add
            },
            Commit {
                author: ALICE,
                ..commit
            },
        );
        assert_eq!(reversed, expand(&direct, add, commit));
        assert!(reversed.is_some());
    }

    #[test]
    fn expansion_invalidates_private_draft_and_has_no_automatic_reverse() {
        let (direct, add, commit) = example();
        let draft_approval = direct.clone();
        let mut group = expand(&direct, add, commit).unwrap();
        assert_eq!(group.id, direct.id);
        assert_eq!((group.epoch, group.kind), (8, GROUP));
        assert_eq!(group.members, [ALICE, BOB, CAROL]);
        assert_ne!(draft_approval, group);
        let join_epoch = group.epoch;
        let visible: Vec<_> = [6, 7, 8, 9]
            .into_iter()
            .filter(|e| *e >= join_epoch)
            .collect();
        assert_eq!(visible, [8, 9]);
        // A later ordinary Remove changes membership only.
        group.members.retain(|member| *member != CAROL);
        group.epoch += 1;
        assert_eq!(group.members, direct.members);
        assert_eq!(group.kind, GROUP);
        assert!(expand(
            &group,
            PendingAdd {
                epoch: group.epoch,
                ..add
            },
            commit
        )
        .is_none());
    }

    #[test]
    fn path_refresh_cancels_pending_expansion() {
        let (mut direct, add, commit) = example();
        direct.epoch += 1;
        assert_eq!(expand(&direct, add, commit), None);
        assert_eq!(direct.kind, DIRECT);
        assert_eq!(direct.members, [ALICE, BOB]);
    }
}
