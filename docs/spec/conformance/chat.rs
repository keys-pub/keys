//! Peer delivery and MLS application policy with public test inputs.
use super::*;

fn signed(role: &str, seed: u8, body: &[u8]) -> Vec<u8> {
    let id = signer_id(&signing(seed));
    sign_test(seed, role, &[id.0.as_slice(), &[VERSION], body].concat())
}

fn authorized_leaf(state: &history::History, record: &[u8], key: &[u8]) -> bool {
    let Some(content) = state.active_signer() else {
        return false;
    };
    let signer = Public::decode(&content.try_into().unwrap());
    key.len() == PUBLIC_KEY
        && !state.installed_keys.contains(key)
        && authenticated(record, CREDENTIAL, "mls-leaf", &signer)
            == Some(
                [state.pin.id.as_slice(), &state.working_epoch, &hash(key)]
                    .concat()
                    .as_slice(),
            )
}

#[test]
fn active_signer_issues_leaf_credentials_but_only_a_working_signer_can_sign_archives() {
    let v = fixtures();
    let bundle = bytes(&v["oneKey"]["contact"]);
    let simple = history::replay(&bundle[..history::ONE_KEY_END]).unwrap();
    let extended = history::replay(&bundle).unwrap();
    let leaf = signing(33).encode();
    let message = v["message"].as_str().unwrap().as_bytes();
    let binding = hash(b"test archive header");
    for h in [&simple, &extended] {
        for seed in [60, 61] {
            let signer = signing(seed);
            let is_issuer = (h.working_keys.is_none() && seed == 60)
                || (h.working_keys.is_some() && seed == 61);
            let credential = signed(
                "mls-leaf",
                seed,
                &[h.pin.id.as_slice(), &h.working_epoch, &hash(&leaf)].concat(),
            );
            assert!(authenticated(&credential, CREDENTIAL, "mls-leaf", &signer).is_some());
            assert_eq!(authorized_leaf(h, &credential, &leaf), is_issuer);
            let wrong_role = sign_test(seed, "content", &credential[..CREDENTIAL - SIG]);
            assert!(!authorized_leaf(h, &wrong_role, &leaf));
            let reused = signed(
                "mls-leaf",
                seed,
                &[h.pin.id.as_slice(), &h.working_epoch, &hash(h.owner)].concat(),
            );
            assert!(!authorized_leaf(h, &reused, h.owner));
            let archived = signed(
                "content",
                seed,
                &[
                    signer.encode().as_slice(),
                    &h.pin.id,
                    &h.working_epoch,
                    &[1],
                    &binding,
                    &(message.len() as u64).to_be_bytes(),
                    &hash(message),
                ]
                .concat(),
            );
            assert!(authenticated(&archived, TRAILER, "content", &signer).is_some());
            assert_eq!(
                authorized_signature(h, message, &archived, 1, binding),
                is_issuer && h.working_keys.is_some()
            );
        }
    }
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
    let can_remove = |roster: &[HashBytes], sender, remove: &[HashBytes]| {
        ordering::can_administer(&admins, roster, sender)
            && !remove.is_empty()
            && !remove.contains(&sender)
            && remove
                .iter()
                .enumerate()
                .all(|(i, id)| roster.contains(id) && !remove[..i].contains(id))
    };
    assert!(can_remove(&members, alice, &[carol]));
    assert!(can_remove(&members, bob, &[carol]));
    assert!(can_remove(&members, bob, &[alice]));
    assert!(!can_remove(&[bob, carol], alice, &[carol]));
    assert!(!can_remove(&members, carol, &[bob]));
    assert!(!can_remove(&members, alice, &[alice, bob]));
    assert!(!can_remove(&members, alice, &[carol, carol]));
    // Compare the last byte of each administrator ID too.
    let mut other = alice;
    other[HASH_LEN - 1] ^= 1;
    assert!(!can_remove(&[other, bob, carol], other, &[carol]));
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

// Compare the authenticated type-05 bytes with the approved invitation and the
// provider-verified outcome. The joiner does not know the parent's secrets.
fn agreed_invitation(
    raw: &[u8],
    invitation_id: [u8; 32],
    initial_kind: u8,
    founders: [HashBytes; 2],
    group: HashBytes,
    signer: HashBytes,
    ids: &[HashBytes],
) -> bool {
    if initial_kind > 1
        || raw.len() != 361
        || ids.len() != 3
        || !ids.is_sorted_by(|a, b| a < b)
        || founders[0] >= founders[1]
        || !founders.contains(&signer)
        || !founders.iter().all(|id| ids.contains(id))
    {
        return false;
    }
    let (header, body) = raw.split_at(36);
    let (policy, outcome) = body.split_at(131);
    header == [&[VERSION, 5][..], &invitation_id, &131u16.to_be_bytes()].concat()
        && policy[..2] == [VERSION, initial_kind]
        && policy[34] == 2
        && policy[35..] == founders.concat()
        && hash(&input("mls-group", policy)) == group
        && outcome == [signer.as_slice(), &3u16.to_be_bytes(), &ids.concat()].concat()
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
    // The invitation names a specific signer regardless of the parent epoch.
    let author = founders[1];

    // Match only this authenticated, approved invitation and a provider-verified
    // Welcome. Carol knows the agreed signer but cannot inspect the parent epoch.
    let matches = |raw: &[u8], group: HashBytes, signer: HashBytes, ids: &[HashBytes]| {
        signer == author
            && ids == roster
            && agreed_invitation(raw, [35; 32], 0, founders, group, signer, ids)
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

// In this alternative Alice keeps both direct threads and creates a third group.
// All three owners certify new leaves. Only the authenticated direct controls
// and provider-verified package reservations can associate them with this plan.
#[test]
fn a_separate_group_keeps_the_direct_threads_independent() {
    let v = fixtures();
    let g = &v["oneKey"]["group"];
    let fresh = &g["separate"];
    let a = bytes(&v["oneKey"]["contact"]);
    let b = bytes(&g["bob"]);
    let c = bytes(&g["carol"]);
    let alice = history::replay(&a[..6465]).unwrap();
    let bob = history::replay(&b[..history::ONE_KEY_END]).unwrap();
    let carol = history::replay(&c).unwrap();
    let mut admins = [alice.pin.id, bob.pin.id];
    admins.sort();
    let mut roster = [alice.pin.id, bob.pin.id, carol.pin.id];
    roster.sort();

    let group: HashBytes = bytes(&fresh["groupID"]).try_into().unwrap();
    let direct: HashBytes = bytes(&g["groupID"]).try_into().unwrap();
    assert_ne!(group, direct);
    for (who, key, seed, private_leaf) in [
        (&alice, "alice", 80, 68),
        (&bob, "bob", 81, 69),
        (&carol, "carol", 82, 71),
    ] {
        assert!(who.working_keys.is_none());
        let cert = bytes(&fresh[key]);
        assert!(authorized_leaf(who, &cert, &signing(seed).encode()));
        assert!(!authorized_leaf(
            who,
            &cert,
            &signing(private_leaf).encode()
        ));
    }
    let invite_b = bytes(&fresh["inviteBob"]);
    let invite_c = bytes(&fresh["inviteCarol"]);
    assert_ne!(invite_b[2..34], invite_c[2..34]);
    assert_eq!(invite_b[34..], invite_c[34..]);
    for (raw, id) in [(&invite_b, 78), (&invite_c, 79)] {
        let check = |kind, gid, author, members: &[HashBytes]| {
            agreed_invitation(raw, [id; 32], kind, admins, gid, author, members)
        };
        assert!(check(1, group, alice.pin.id, &roster));
        assert!(!check(0, group, alice.pin.id, &roster));
        assert!(!check(1, direct, alice.pin.id, &roster));
        assert!(!check(1, group, bob.pin.id, &roster));
        assert!(!check(1, group, alice.pin.id, &admins));
        let mut changed = roster;
        changed[2] = [255; HASH_LEN];
        assert!(!check(1, group, alice.pin.id, &changed));
    }
}

#[test]
fn founding_requires_every_current_acceptance_in_either_order() {
    use std::collections::{BTreeMap, BTreeSet};
    // The provider has verified the peer and one-time package. These local
    // records are erased on decline, expiry or cancellation of the plan.
    #[derive(Clone, Copy)]
    struct Accepted {
        peer: HashBytes,
        invitation: [u8; 32],
        package: HashBytes,
    }

    let v = fixtures();
    let fresh = &v["oneKey"]["group"]["separate"];
    let invitation = |name: &str| bytes(&fresh[name])[2..34].try_into().unwrap();
    // Distinct stand-ins for package references from an MLS provider.
    let bob = Accepted {
        peer: identity_id(&signing(64)).0,
        invitation: invitation("inviteBob"),
        package: [1; HASH_LEN],
    };
    let carol = Accepted {
        peer: identity_id(&signing(65)).0,
        invitation: invitation("inviteCarol"),
        package: [2; HASH_LEN],
    };
    let ready = |requests: &[(HashBytes, [u8; 32])], current: &[Accepted]| {
        let mut pending = BTreeMap::new();
        let mut issued = BTreeSet::new();
        let mut packages = BTreeSet::new();
        (1..=255).contains(&requests.len())
            && requests
                .iter()
                .all(|&(peer, id)| issued.insert(id) && pending.insert(peer, id).is_none())
            && current.iter().all(|a| {
                pending.remove(&a.peer) == Some(a.invitation) && packages.insert(a.package)
            })
            && pending.is_empty()
    };
    let plan = [(bob.peer, bob.invitation), (carol.peer, carol.invitation)];
    assert!(ready(&plan, &[bob, carol]));
    assert!(ready(&plan, &[carol, bob]));
    assert!(!ready(&plan, &[bob])); // Carol declined or her package expired.
    assert!(!ready(&plan, &[bob, bob]));
    assert!(!ready(&plan, &[bob, carol, bob]));
    assert!(!ready(
        &plan,
        &[
            bob,
            Accepted {
                package: bob.package,
                ..carol
            }
        ]
    ));
    assert!(!ready(
        &plan,
        &[
            bob,
            Accepted {
                invitation: bob.invitation,
                ..carol
            }
        ]
    ));
    // After changing the founding roster Alice sends Bob a fresh invitation.
    let restarted = [(bob.peer, [83; 32])];
    assert!(!ready(&restarted, &[bob]));
    assert!(ready(
        &restarted,
        &[Accepted {
            invitation: [83; 32],
            package: [3; HASH_LEN],
            ..bob
        }]
    ));
    let duplicate_id = [(bob.peer, bob.invitation), (carol.peer, bob.invitation)];
    assert!(!ready(
        &duplicate_id,
        &[
            bob,
            Accepted {
                invitation: bob.invitation,
                ..carol
            }
        ]
    ));
}

#[test]
fn a_planned_rotation_binds_the_next_leaf_to_the_verified_owner_and_epoch() {
    let v = fixtures();
    let bundle = bytes(&v["claims"]["contact"]);
    let at = |i: usize| history::replay(&bundle[..claims::ENDS[i]]).unwrap();
    let parent = at(3);
    let credential = bytes(&v["claims"]["successor"]);
    let leaf = signing(49).encode();
    // This tests the Keys credential inside a provider-validated self Commit.
    // A result here does not by itself authorize application sends.
    let matches = |next: &history::History, record: &[u8], key: &[u8]| {
        history::planned_successor(&parent, next) && authorized_leaf(next, record, key)
    };
    // Even a currently valid issuer cannot turn a previous content signer into a leaf.
    let prior = signing(41).encode();
    let reused = signed(
        "mls-leaf",
        43,
        &[
            parent.pin.id.as_slice(),
            &at(4).working_epoch,
            &hash(&prior),
        ]
        .concat(),
    );
    assert!(authenticated(&reused, CREDENTIAL, "mls-leaf", &signing(43)).is_some());
    assert!(!matches(&at(4), &reused, &prior));
    assert!(matches(&at(4), &credential, &leaf));
    assert!(matches(&at(6), &credential, &leaf)); // Later claims do not change the working epoch.
    assert!(!matches(&at(3), &credential, &leaf));
    assert!(!matches(&at(7), &credential, &leaf));
    assert!(!matches(&at(4), &credential, &signing(50).encode()));
    assert!(!matches(&at(4), &bytes(&v["credential"]), &leaf));
    let next = at(4);
    for (signer, id, epoch) in [
        (41, parent.pin.id, next.working_epoch), // superseded content signer
        (43, parent.pin.id, parent.working_epoch),
        (43, parent.pin.id, at(6).pin.head), // a claim head
        (43, [0; HASH_LEN], next.working_epoch),
    ] {
        let record = signed(
            "mls-leaf",
            signer,
            &[id.as_slice(), &epoch, &hash(&leaf)].concat(),
        );
        assert!(!matches(&next, &record, &leaf));
    }
}

#[test]
fn roster_review_survives_claims_for_one_group_and_working_epoch() {
    let v = fixtures();
    let contact = bytes(&v["claims"]["contact"]);
    let at = |i: usize| history::replay(&contact[..claims::ENDS[i]]).unwrap();
    let first = at(0);
    let group = [17; HASH_LEN];
    let other = [18; HASH_LEN];
    // Personal use (including direct chat and Archive) has no group ID.
    let permits = |scope, observed: &history::History| {
        scope == Some(group)
            && matches!(
                history::compare(&first, observed),
                history::Change::Identical | history::Change::ClaimsOnly
            )
    };
    assert!(permits(Some(group), &first));
    assert!(permits(Some(group), &at(3)));
    assert!(!permits(Some(other), &first));
    assert!(!permits(None, &first));
    assert!(!permits(Some(group), &at(4)));
    assert!(!permits(Some(group), &at(6))); // A later claim cannot approve the rotation.
    assert!(!permits(Some(group), &at(7)));
}

// Application policy over MLS-provider-verified events, not an MLS wire decoder.
// The proposal reference commits to the signed Add, including its exact KeyPackage.
mod expansion {
    use super::{HashBytes, HASH_LEN};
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
    fn one_sigchain_per_person_from_direct_to_group_and_delegation() {
        use super::{
            agreed_invitation, authorized_leaf, bytes, fixtures, history, ordering, signing,
        };
        let examples = fixtures();
        let g = &examples["oneKey"]["group"];
        let a = bytes(&examples["oneKey"]["contact"]);
        let b = bytes(&g["bob"]);
        let c = bytes(&g["carol"]);
        let simple = |raw: &[u8]| history::replay(&raw[..history::ONE_KEY_END]).unwrap().pin;
        let alice = history::replay(&a[..6465]).unwrap(); // A claim after Create.
        let bob = history::replay(&b[..history::ONE_KEY_END]).unwrap();
        let carol = history::replay(&c).unwrap();
        assert_eq!((b.len(), c.len()), (8945, 3889));
        for state in [&alice, &bob, &carol] {
            assert!(state.working_keys.is_none());
            assert_eq!(state.active_signer(), Some(state.owner));
            assert!(state.signer(1).is_none());
        }
        let [aid, bid, cid] = [simple(&a).id, simple(&b).id, simple(&c).id];
        assert_eq!(alice.pin.id, aid);
        assert_eq!(alice.working_epoch, simple(&a).head);
        assert_ne!(alice.pin.head, alice.working_epoch);
        let matches = |h: &history::History, name: &str, seed| {
            authorized_leaf(h, &bytes(&g[name]), &signing(seed).encode())
        };
        for (h, name, seed) in [
            (&alice, "aliceAB", 68),
            (&bob, "bobAB", 69),
            (&alice, "aliceAC", 70),
            (&carol, "carolAC", 71),
            (&carol, "carolABC", 72),
        ] {
            assert!(matches(h, name, seed));
            assert!(!matches(h, name, seed + 1));
        }
        assert!(!matches(&bob, "aliceAB", 68));
        assert!(!matches(&carol, "carolAC", 72));
        let mut founders = [aid, bid];
        founders.sort();
        let group_id = bytes(&g["groupID"]).try_into().unwrap();
        let direct = Audience {
            id: group_id,
            epoch: 1,
            kind: DIRECT,
            members: founders.to_vec(),
        };
        // Placeholder for the exact ProposalRef returned by the MLS provider.
        let reference = [7; HASH_LEN];
        let add = PendingAdd {
            id: direct.id,
            epoch: direct.epoch,
            proposer: aid,
            entrant: cid,
            reference,
        };
        let commit = Commit {
            author: bid,
            reference: Some(reference),
            next_kind: GROUP,
        };
        assert!(expand(
            &direct,
            add,
            Commit {
                author: aid,
                ..commit
            }
        )
        .is_none());
        let mut joined = expand(&direct, add, commit).unwrap();
        joined.members.sort();
        let invite = bytes(&g["invitation"]);
        let agrees = |signer, audience: &Audience| {
            agreed_invitation(
                &invite,
                [75; 32],
                0,
                founders,
                audience.id,
                signer,
                &audience.members,
            )
        };
        assert!(agrees(bid, &joined));
        assert!(!agrees(aid, &joined));
        assert!(!agrees(bid, &direct));
        assert_eq!(
            (joined.id, joined.epoch, joined.kind),
            (direct.id, 2, GROUP)
        );
        assert_ne!(direct, joined); // A draft prepared for the pair needs fresh approval.
        for author in [aid, bid, cid] {
            assert_eq!(
                ordering::can_administer(&founders, &joined.members, author),
                author != cid
            );
        }
        let payload = bytes(&g["text"]);
        assert_eq!(
            payload,
            [&[super::VERSION, 1][..], &[76; 32], b"Hello, group!"].concat()
        );
        // Only Bob signs a history event to delegate. The MLS handoff is separate.
        let delegated = history::replay(&b).unwrap();
        assert!(history::planned_successor(&bob, &delegated));
        assert_eq!(delegated.pin.id, bid);
        assert!(!matches(&delegated, "bobAB", 69));
        assert!(!matches(&bob, "bobSuccessor", 73));
        assert!(matches(&delegated, "bobSuccessor", 73));
        assert!(ordering::can_administer(
            &founders,
            &joined.members,
            delegated.pin.id
        ));
        let replacement = history::replay(&a).unwrap(); // Includes a 02, followed by a withdrawal.
        assert!(!history::planned_successor(&alice, &replacement));
        assert!(!matches(&replacement, "aliceAB", 68));
        assert_eq!((alice.pin.sequence, carol.pin.sequence), (2, 1));
    }

    // The MLS provider has authenticated the sender, parent context and generation.
    // Here we check the inner type, membership boundary and application deduplication.
    #[test]
    fn text_is_delivered_once_to_the_approved_audience() {
        use std::collections::BTreeSet;
        let fixture = super::fixtures();
        let payload = super::bytes(&fixture["oneKey"]["group"]["text"]);
        let (direct, add, commit) = example();
        let group = expand(&direct, add, commit).unwrap();
        let transcript = [27; HASH_LEN];
        let mut seen = BTreeSet::new();
        let mut deliver = |audience: &Audience, confirmed: HashBytes, sender, raw: &[u8]| {
            if *audience != group
                || confirmed != transcript
                || !group.members.contains(&sender)
                || !(35..=34 + 65_535).contains(&raw.len())
                || raw[..2] != [super::VERSION, 1]
            {
                return None;
            }
            let id: [u8; 32] = raw[2..34].try_into().ok()?;
            let text = std::str::from_utf8(&raw[34..]).ok()?;
            seen.insert((audience.id, sender, id))
                .then(|| text.to_owned())
        };
        assert_eq!(deliver(&direct, transcript, ALICE, &payload), None);
        assert_eq!(deliver(&group, [28; HASH_LEN], ALICE, &payload), None);
        assert_eq!(deliver(&group, transcript, [4; HASH_LEN], &payload), None);
        assert_eq!(deliver(&group, transcript, ALICE, &payload[..34]), None);
        for index in [0, 1, 34] {
            let mut bad = payload.clone();
            bad[index] = 255;
            assert_eq!(deliver(&group, transcript, ALICE, &bad), None);
        }
        assert_eq!(
            deliver(&group, transcript, ALICE, &payload).as_deref(),
            Some("Hello, group!")
        );
        assert_eq!(deliver(&group, transcript, ALICE, &payload), None);
        // A different authenticated sender owns a different message-ID space.
        assert!(deliver(&group, transcript, CAROL, &payload).is_some());
        let mut large = payload[..34].to_vec();
        large.resize(34 + 65_536, b'x');
        assert_eq!(deliver(&group, transcript, BOB, &large), None);
        large.pop();
        assert_eq!(
            deliver(&group, transcript, BOB, &large).unwrap().len(),
            65_535
        );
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
        // Either pair of roles works at the same epoch. Each is a separate scenario.
        assert!(reversed.is_some());
        // A fresh proposal is necessary after any epoch change.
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
