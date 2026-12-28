//! Peer delivery and MLS application policy with public test inputs.
use super::*;

fn signed(role: &str, seed: u8, body: &[u8]) -> Vec<u8> {
    let id = signer_id(&signing(seed));
    sign_test(seed, role, &[id.0.as_slice(), &[VERSION], body].concat())
}

#[test]
fn mls_leaf_authority_and_roster_policy() {
    let v = fixtures();
    let leaf = signing(33).encode();
    let id = bytes(&v["identity"]);
    let epoch = bytes(&v["heads"][0]);
    let credential = bytes(&v["credential"]);
    assert_eq!(credential.len(), 2613);
    let owner = signing(1);
    let content = signing(4);
    let authorized = |record: &[u8], key: &[u8], era: &[u8]| {
        key.len() == PUBLIC_KEY
            && key != owner.encode().as_slice()
            && key != content.encode().as_slice()
            && authenticated(record, CREDENTIAL, "mls-leaf", &content)
                == Some([id.as_slice(), era, &hash(key)].concat().as_slice())
    };
    assert!(authorized(&credential, &leaf, &epoch));
    assert!(!authorized(&credential, &leaf, &bytes(&v["heads"][1])));
    assert!(!authorized(&credential, &[0; PUBLIC_KEY], &epoch));
    assert!(authenticated(&credential, CREDENTIAL, "content", &content).is_none());
    assert!(authenticated(&credential, CREDENTIAL, "mls-leaf", &signing(33)).is_none());

    // Reuse of either longer-lived key is invalid, even with a valid credential.
    for key in [owner.encode(), content.encode()] {
        let reused = signed(
            "mls-leaf",
            4,
            &[id.as_slice(), &epoch, &hash(&key)].concat(),
        );
        assert!(authenticated(&reused, CREDENTIAL, "mls-leaf", &content).is_some());
        assert!(!authorized(&reused, &key, &epoch));
    }
    let alice = identity_id(&owner).0;
    assert_eq!(alice.as_slice(), id);
    let bob = history::bob_at_creation(&v).id;
    let carol = [34; HASH_LEN];
    let members = [alice, bob, carol];
    let mut admins = [alice, bob];
    admins.sort();
    let [selected, other_admin] = admins;
    let can_remove = |roster: &[HashBytes], sender, remove: &[HashBytes]| {
        committer(2, &admins, roster) == Some(sender)
            && !remove.is_empty()
            && !remove.contains(&sender)
            && remove
                .iter()
                .enumerate()
                .all(|(i, id)| roster.contains(id) && !remove[..i].contains(id))
    };
    assert!(can_remove(&members, selected, &[carol]));
    assert!(!can_remove(&members, other_admin, &[carol]));
    assert!(!can_remove(&members, carol, &[bob]));
    assert!(!can_remove(&members, selected, &[alice, bob]));
    assert!(!can_remove(&members, selected, &[carol, carol]));
    // Compare the last byte of each administrator ID too.
    let mut other = selected;
    other[HASH_LEN - 1] ^= 1;
    assert!(!can_remove(&[other, other_admin, carol], other, &[carol]));
}

// Inputs are the authenticated parent snapshot, never reachability or order of arrival.
fn committer(epoch: u64, admins: &[HashBytes], roster: &[HashBytes]) -> Option<HashBytes> {
    if !(1..=8).contains(&admins.len()) || !admins.is_sorted_by(|a, b| a < b) {
        return None;
    }
    let present: Vec<_> = admins
        .iter()
        .copied()
        .filter(|id| roster.contains(id))
        .collect();
    Some(present[epoch.checked_rem(present.len() as u64)? as usize])
}

#[test]
fn committer_rotates_only_with_authenticated_epochs() {
    let [a, b, c, d] = [1, 2, 3, 4].map(|i| [i; HASH_LEN]);
    let admins = [a, b, d];
    assert_eq!(committer(0, &admins, &[b]), Some(b));
    assert_eq!(committer(1, &admins, &[c, a, b]), Some(b));
    assert_eq!(committer(1, &admins, &[b, c, a]), Some(b));
    assert_eq!(committer(2, &admins, &[c, a, b]), Some(a));
    assert_eq!(committer(2, &admins, &[a, b, c, d]), Some(d));
    assert_eq!(committer(2, &admins, &[c]), None);
    assert_eq!(committer(2, &[a, a], &[a]), None);
    assert_eq!(committer(2, &[b, a], &[a, b]), None);
}

#[test]
fn every_active_admin_gets_one_turn_per_cycle() {
    let admins: [HashBytes; 8] = std::array::from_fn(|i| [i as u8; HASH_LEN]);
    for mask in 1u16..=255 {
        let seats: Vec<_> = admins
            .iter()
            .enumerate()
            .filter(|(i, _)| mask & (1 << i) != 0)
            .map(|(_, &id)| id)
            .collect();
        let mut roster = seats.clone();
        roster.push([9; HASH_LEN]); // ordinary member
        roster.reverse();
        for (i, &expected) in seats.iter().cycle().take(2 * seats.len()).enumerate() {
            assert_eq!(committer(i as u64, &admins, &roster), Some(expected));
        }
    }
}

#[test]
fn local_journal_allows_only_one_successor_per_parent() {
    // The provider supplies valid staged changes for the exact parent.
    let [a, b, c] = [1, 2, 3].map(|i| [i; HASH_LEN]);
    let admins = [a, b];
    let members = [a, b, c];
    let mut stored = None;
    let mut admit = |sender, parent, item| {
        if parent != 7 || Some(sender) != committer(parent, &admins, &members) {
            return false;
        }
        *stored.get_or_insert(item) == item
    };
    assert!(!admit(a, 7, 1));
    assert!(!admit(c, 7, 1));
    assert!(!admit(b, 6, 1));
    assert!(admit(b, 7, 1));
    assert!(admit(b, 7, 1)); // retry the original ciphertext
    assert!(!admit(b, 7, 2));
    assert_eq!(stored, Some(1));
}

#[test]
fn direct_package_matches_one_inviter_and_one_welcome() {
    // The receiver saved this intent before handing off a package privately.
    let [a, b, c] = [1, 2, 3].map(|i| [i; HASH_LEN]);
    let package = [9; HASH_LEN];
    for approve in [false, true] {
        let mut pending = Some((package, a, [a, b]));
        let mut join = |reference, inviter, roster, valid: bool, review: Option<bool>| {
            if !valid || pending != Some((reference, inviter, roster)) {
                return false;
            }
            let Some(accepted) = review else {
                return false; // still waiting for the local user's decision
            };
            pending.take(); // consume on explicit acceptance or refusal
            accepted
        };
        assert!(!join(package, c, [c, b], true, Some(true)));
        assert!(!join(package, a, [a, c], true, Some(true)));
        assert!(!join([8; HASH_LEN], a, [a, b], true, Some(true)));
        assert!(!join(package, a, [a, b], false, Some(true)));
        assert!(!join(package, a, [a, b], true, None));
        assert_eq!(join(package, a, [a, b], true, Some(approve)), approve);
        assert!(!join(package, a, [a, b], true, Some(true)));
        assert!(pending.is_none());
    }
}

#[test]
fn expansion_invitation_matches_the_agreed_welcome() {
    let v = fixtures();
    let invitation = bytes(&v["invitation"]);
    let parent = context(&v);
    let mut founders = [parent.sender, history::bob_at_creation(&v).id];
    founders.sort();
    let carol = identity_id(&signing(34)).0;
    let mut roster = [founders[0], founders[1], carol];
    roster.sort();
    let author = committer(parent.epoch, &founders, &founders).unwrap();
    assert_eq!(author, founders[1]);

    // Match only this authenticated, approved invitation and a provider-verified
    // Welcome. Carol knows the agreed signer but cannot inspect the parent epoch.
    let matches = |raw: &[u8], group: HashBytes, signer: HashBytes, ids: &[HashBytes]| {
        if raw.len() != 361 || ids.len() != 3 || !ids.is_sorted_by(|a, b| a < b) {
            return false;
        }
        let (header, body) = raw.split_at(36);
        let (policy, outcome) = body.split_at(131);
        header == [&[VERSION, 5][..], &[35; 32], &131u16.to_be_bytes()].concat()
            && policy[..2] == [VERSION, 0]
            && policy[34] == 2
            && policy[35..] == founders.concat()
            && hash(&input("mls-group", policy)) == group
            && signer == author
            && ids == roster
            && outcome == [signer.as_slice(), &3u16.to_be_bytes(), &ids.concat()].concat()
    };
    let approved = |raw: &[u8]| matches(raw, parent.group, author, &roster);
    assert!(approved(&invitation));
    assert!(!matches(&invitation, parent.group, founders[0], &roster));
    assert!(!matches(&invitation, [0; HASH_LEN], author, &roster));
    assert!(!matches(&invitation, parent.group, author, &founders));
    for i in 0..invitation.len() {
        let mut changed = invitation.clone();
        changed[i] ^= 1;
        assert!(!approved(&changed));
    }
    assert!(!approved(&invitation[..invitation.len() - 1]));
    let mut trailing = invitation.clone();
    trailing.push(0);
    assert!(!approved(&trailing));
}

#[test]
fn roster_review_is_scoped_to_one_group_and_checkpoint() {
    let v = fixtures();
    let contact = bytes(&v["contact"]);
    let first = history::replay(&contact[..history::CREATED_END])
        .unwrap()
        .pin;
    let next = history::replay(&contact[..history::ROTATED_END])
        .unwrap()
        .pin;
    let group = [17; HASH_LEN];
    let other = [18; HASH_LEN];
    // Personal use (including direct chat and Archive) has no group ID.
    let reviewed = (Some(group), first);
    let permits = |scope, checkpoint| reviewed == (scope, checkpoint);
    assert!(permits(Some(group), first));
    assert!(!permits(Some(other), first));
    assert!(!permits(None, first));
    assert!(!permits(Some(group), next));
}

// Application policy over MLS-provider-verified events, not an MLS wire decoder.
// The proposal reference commits to the signed Add, including its exact KeyPackage.
mod expansion {
    use super::{committer, HashBytes, HASH_LEN};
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
            || committer(parent.epoch, &[ALICE, BOB], &parent.members) != Some(commit.author)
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
        assert!(reversed.is_none());
        // The other founder may commit in the following epoch, with a fresh proposal.
        let next = Audience { epoch: 8, ..direct };
        assert!(expand(
            &next,
            PendingAdd {
                epoch: 8,
                proposer: BOB,
                ..add
            },
            Commit {
                author: ALICE,
                ..commit
            }
        )
        .is_some());
    }

    #[test]
    fn expansion_checks_the_entire_id() {
        let (direct, add, commit) = example();
        let mut other = BOB;
        other[HASH_LEN - 1] ^= 1;
        let unrecognized = Commit {
            author: other,
            ..commit
        };
        assert!(expand(&direct, add, unrecognized).is_none());
        let distinct = PendingAdd {
            entrant: other,
            ..add
        };
        assert!(expand(&direct, distinct, commit).is_some());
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
