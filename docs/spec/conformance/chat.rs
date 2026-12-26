//! MLS policy and batch witness checks with public test inputs.
use super::*;

fn signed(role: &str, seed: u8, body: &[u8]) -> Vec<u8> {
    let sk = SigningKey::<MlDsa44>::from_seed(&[seed; 32].into());
    let id = signer_id(&sk.verifying_key());
    let mut p = [id.0.as_slice(), &[VERSION], body].concat();
    let signature: Signature<MlDsa44> = sk.sign(&input(role, &p));
    p.extend_from_slice(&signature.encode());
    p
}

#[test]
fn mls_leaf_authority_and_roster_policy() {
    let v = fixtures();
    let leaf = signing(33).encode();
    let id = bytes(&v["identity"]);
    let epoch = bytes(&v["heads"][0]);
    let credential = bytes(&v["credential"]);
    assert_eq!(credential.len(), 2581);
    let content = signing(4);
    let authorized = |record: &[u8], key: &[u8], era: &[u8]| {
        key.len() == PUBLIC_KEY
            && key != content.encode().as_slice()
            && authenticated(record, CREDENTIAL, "mls-leaf", &content)
                == Some([id.as_slice(), era, &hash(key)].concat().as_slice())
    };
    assert!(authorized(&credential, &leaf, &epoch));
    assert!(!authorized(&credential, &leaf, &bytes(&v["heads"][4])));
    assert!(!authorized(&credential, &[0; PUBLIC_KEY], &epoch));
    assert!(authenticated(&credential, CREDENTIAL, "content", &content).is_none());
    assert!(authenticated(&credential, CREDENTIAL, "mls-leaf", &signing(33)).is_none());

    // This credential is correctly signed but reuses the authorizing key as the leaf.
    let reused = signed(
        "mls-leaf",
        4,
        &[id.as_slice(), &epoch, &hash(&content.encode())].concat(),
    );
    assert!(authenticated(&reused, CREDENTIAL, "mls-leaf", &content).is_some());
    assert!(!authorized(&reused, &content.encode(), &epoch));
    let alice = root_hash(&roots(1));
    assert_eq!(identity_id(&alice).0.as_slice(), id);
    let bob = bob_at_creation(&v).0;
    let carol = [34; HASH_LEN];
    let members = [alice, bob, carol];
    let can_remove = |roster: &[HashBytes], sender, remove: &[HashBytes]| {
        let admins = [alice, bob];
        roster.contains(&sender)
            && admins.contains(&sender)
            && remove.iter().all(|i| roster.contains(i))
            && !remove.contains(&sender)
            && admins
                .iter()
                .any(|i| roster.contains(i) && !remove.contains(i))
    };
    assert!(can_remove(&members, alice, &[carol]));
    assert!(!can_remove(&members, carol, &[bob]));
    assert!(!can_remove(&members, alice, &[alice, bob]));
    // A current member with the same compact ID cannot inherit Alice's authority.
    let mut other = alice;
    other[HASH_LEN - 1] ^= 1;
    assert_eq!(identity_id(&other), identity_id(&alice));
    assert!(!can_remove(&[other, bob, carol], other, &[carol]));
}

#[test]
fn batch_binds_request_and_counts_quorum_per_identity() {
    let v = fixtures();
    let (bob, bob_head) = bob_at_creation(&v);
    let mut ordered = [
        (bytes(&v["identity"]), bytes(&v["heads"][0])),
        (identity_id(&bob).0.to_vec(), bob_head.to_vec()),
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
    // Five votes for the first ID and four for the second. Repeating operator 2 adds none.
    for i in [0u8, 1, 2, 3, 4, 5, 6, 2] {
        let mut body = [commitment.as_slice(), &2u16.to_be_bytes()].concat();
        for (j, (_, head)) in ordered.iter().enumerate() {
            if i >= 5 - j as u8 {
                body.extend_from_slice(&[0; ENTRY]);
            } else {
                body.extend_from_slice(&1u64.to_be_bytes());
                body.extend_from_slice(head);
            }
        }
        let receipt = signed("witness-batch", 40 + i, &body);
        let key = signing(40 + i);
        let entries = witness_entries(&request, &receipt, &key).unwrap();
        let mut changed = request.clone();
        changed[1] ^= 1;
        assert!(witness_entries(&changed, &receipt, &key).is_none());
        let mut swapped = request.clone();
        swapped[35..].rotate_left(ID_LEN);
        assert!(witness_entries(&swapped, &receipt, &key).is_none());
        for (j, entry) in entries.chunks_exact(ENTRY).enumerate() {
            if entry[..8] == 1u64.to_be_bytes() && entry[8..] == ordered[j].1 {
                seen[j] |= 1 << i;
            }
        }
    }
    assert_eq!(seen.map(u8::count_ones), [5, 4]);
}

#[test]
fn witness_receipts_require_exact_request_and_valid_entries() {
    let key = signing(40);
    let request_for = |count: u16| {
        let mut r = [&[VERSION][..], &[35; 32], &count.to_be_bytes()].concat();
        for i in 0..count {
            r.extend_from_slice(&[0; ID_LEN - 2]);
            r.extend_from_slice(&i.to_be_bytes());
        }
        r
    };
    let request = request_for(256);
    let receipt = |r: &[u8], count: u16, entries: &[u8]| {
        let commitment = hash(&input("batch-request", r));
        signed(
            "witness-batch",
            40,
            &[commitment.as_slice(), &count.to_be_bytes(), entries].concat(),
        )
    };
    let mut entries = vec![0; ENTRY * 256];
    let full = receipt(&request, 256, &entries);
    assert_eq!(request.len(), 8_227);
    assert_eq!(full.len(), 16_839);
    assert_eq!(7 * full.len(), 117_873);
    assert_eq!(
        witness_entries(&request, &full, &key),
        Some(entries.as_slice())
    );
    for cut in [0, 35, full.len() - 1] {
        assert!(witness_entries(&request, &full[..cut], &key).is_none());
    }
    // Even a correctly signed receipt cannot change the count or attach a head
    // to an abstention. A malformed last entry invalidates the entire receipt.
    assert!(witness_entries(&request, &receipt(&request, 255, &entries), &key).is_none());
    let mut duplicate = request.clone();
    duplicate.copy_within(35..35 + ID_LEN, 35 + ID_LEN);
    assert!(witness_entries(&duplicate, &receipt(&duplicate, 256, &entries), &key).is_none());
    *entries.last_mut().unwrap() = 1;
    assert!(witness_entries(&request, &receipt(&request, 256, &entries), &key).is_none());
    for count in [0u16, 257] {
        let invalid = request_for(count);
        let signed = receipt(&invalid, count, &vec![0; ENTRY * usize::from(count)]);
        assert!(witness_entries(&invalid, &signed, &key).is_none());
    }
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
    use super::{identity_id, HashBytes, HASH_LEN};
    type Root = HashBytes;
    type ProposalRef = [u8; 48]; // SHA-384 for the proposed suite
    const ALICE: Root = [1; HASH_LEN];
    const BOB: Root = [2; HASH_LEN];
    const CAROL: Root = [3; HASH_LEN];
    const DIRECT: [u8; 2] = [1, 0];
    const GROUP: [u8; 2] = [1, 1];

    #[derive(Clone, Debug, PartialEq)]
    struct Audience {
        id: HashBytes,
        epoch: u64,
        kind: [u8; 2],
        members: Vec<Root>,
    }

    #[derive(Clone, Copy)]
    struct PendingAdd {
        id: HashBytes,
        epoch: u64,
        proposer: Root,
        entrant: Root,
        reference: ProposalRef,
    }

    // A provider extracts this shape only for one Add and one kind change
    // with an UpdatePath. No other changes are allowed in this transition.
    #[derive(Clone, Copy)]
    struct Commit {
        author: Root,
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
            || parent
                .members
                .iter()
                .any(|m| identity_id(m) == identity_id(&add.entrant))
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
        let id = [8; HASH_LEN];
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
            PendingAdd {
                id: [7; HASH_LEN],
                ..add
            },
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
    fn expansion_checks_full_permissions_and_unique_ids() {
        let (direct, add, commit) = example();
        let mut other = BOB;
        other[HASH_LEN - 1] ^= 1;
        assert_eq!(identity_id(&other), identity_id(&BOB));
        let unrecognized = Commit {
            author: other,
            ..commit
        };
        assert!(expand(&direct, add, unrecognized).is_none());
        let duplicate = PendingAdd {
            entrant: other,
            ..add
        };
        assert!(expand(&direct, duplicate, commit).is_none());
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
