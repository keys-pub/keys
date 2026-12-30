//! C2 application checks using authenticated MLS inputs where indicated.
//! No test here accepts an unverified network KeyPackage as a real membership.
use super::history::{alice, replay, History, CHAT};
use super::*;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Endpoint {
    pub owner: HashBytes,
    pub grant: HashBytes,
}
impl Endpoint {
    pub fn encode(self) -> Vec<u8> {
        [self.owner, self.grant].concat()
    }
}
fn endpoint(h: &History, at: usize) -> Endpoint {
    Endpoint {
        owner: h.pin.id,
        grant: h.heads[at - 1],
    }
}
fn credential(contact: &History, e: Endpoint, leaf: &[u8], given: &[u8]) -> bool {
    let Some(raw) = contact.signer(&e.grant, CHAT) else {
        return false;
    };
    if contact.pin.id != e.owner || leaf.len() != 1312 {
        return false;
    }
    let key = Public::decode(&raw.try_into().unwrap());
    let Some(body) = authenticated(given, CREDENTIAL, C2, "mls-leaf", &key) else {
        return false;
    };
    body == [e.encode(), hash(leaf).to_vec()].concat()
}

pub(super) fn people(roster: &[Endpoint]) -> BTreeSet<HashBytes> {
    roster.iter().map(|e| e.owner).collect()
}

pub(super) fn valid_roster(roster: &[Endpoint]) -> bool {
    (1..=256).contains(&roster.len())
        && roster.is_sorted_by(|a, b| a < b)
        && roster.windows(9).all(|w| w[0].owner != w[8].owner)
}

pub(super) fn examples(v: &Value) -> [Endpoint; 4] {
    let raw = bytes(&v["contact"]);
    let a = alice(&raw, 3);
    let b = bytes(&v["bob"]);
    let c = bytes(&v["carol"]);
    [
        endpoint(&a, 2),
        endpoint(&a, 3),
        endpoint(&replay(&b).unwrap(), 2),
        endpoint(&replay(&c).unwrap(), 2),
    ]
}

fn leaf(n: u8) -> Vec<u8> {
    SigningKey::<ml_dsa::MlDsa44>::from_seed(&[n; 32].into())
        .verifying_key()
        .encode()
        .to_vec()
}

#[test]
fn seven_independent_44_leaves_certified_by_65_signers() {
    let v = fixtures();
    let [mac, phone, bob, carol] = examples(&v);
    let ab = bytes(&v["contact"]);
    let bb = bytes(&v["bob"]);
    let cb = bytes(&v["carol"]);
    let a = alice(&ab, 3);
    let b = replay(&bb).unwrap();
    let c = replay(&cb).unwrap();
    let mut keys = BTreeSet::new();
    assert_eq!(CREDENTIAL, 3503);
    for (i, (h, e)) in [
        (&a, mac),
        (&b, bob),
        (&a, phone),
        (&c, carol),
        (&a, phone),
        (&b, bob),
        (&c, carol),
    ]
    .into_iter()
    .enumerate()
    {
        let leaf = leaf(64 + i as u8);
        let cert = bytes(&v["credentials"][i]);
        assert!(credential(h, e, &leaf, &cert));
        assert!(keys.insert(leaf.clone()));
        for j in [0, 48, 49, 50, 98, 146, 194, 3502] {
            let mut bad = cert.clone();
            bad[j] ^= 1;
            assert!(!credential(h, e, &leaf, &bad));
        }
        assert!(!credential(
            h,
            e,
            &leaf,
            &bytes(&v["credentials"][(i + 1) % 7])
        ));
        assert!(!credential(h, e, &h.owner[..1312], &cert));
    }
}

#[test]
fn a_withdrawal_stops_only_its_device_in_all_chats() {
    let v = fixtures();
    let raw = bytes(&v["contact"]);
    let [mac, phone, _, _] = examples(&v);
    let before = alice(&raw, 6);
    let after = alice(&raw, 7);
    let mac_key = leaf(64);
    let cc = bytes(&v["credentials"][0]);
    assert!(credential(&before, mac, &mac_key, &cc));
    assert!(!credential(&after, mac, &mac_key, &cc));
    assert!(!credential(&after, phone, &mac_key, &cc));
    for i in [2, 4] {
        assert!(credential(
            &after,
            phone,
            &leaf(64 + i as u8),
            &bytes(&v["credentials"][i])
        ));
    }
    let retired = alice(&raw, 11);
    assert!(!credential(
        &retired,
        phone,
        &leaf(66),
        &bytes(&v["credentials"][2])
    ));
}

#[test]
fn owners_and_document_only_grants_cannot_certify_a_leaf() {
    let raw = bytes(&fixtures()["contact"]);
    let key = leaf(90);
    for (n, seed) in [(1, 1), (9, 21)] {
        let state = alice(&raw, n);
        let e = endpoint(&state, n);
        let cert = sign_test(
            seed,
            "mls-leaf",
            &[
                signer_id(&signing(seed)).0.as_slice(),
                &[C2, I2],
                &e.encode(),
                &hash(&key),
            ]
            .concat(),
        );
        assert!(!credential(&state, e, &key, &cert));
    }
}

#[test]
fn approval_is_bound_to_group_owner_exact_key_and_grant() {
    let v = fixtures();
    let raw = bytes(&v["contact"]);
    let [mac, phone, _, _] = examples(&v);
    let group = context(&v).group;
    let key = signing(4).encode();
    let approved = |g: HashBytes, h: &History, e: Endpoint| {
        g == group
            && mac == e
            && h.pin.id == e.owner
            && h.owner == signing(1).encode().as_slice()
            && h.signer(&e.grant, CHAT) == Some(key.as_slice())
    };
    assert!(approved(group, &alice(&raw, 2), mac));
    assert!(approved(group, &alice(&raw, 6), mac));
    assert!(!approved(group, &alice(&raw, 6), phone));
    assert!(!approved([7; 48], &alice(&raw, 6), mac));
    assert!(!approved(group, &alice(&raw, 7), mac));
}

#[derive(Clone, Debug)]
pub(super) struct Policy {
    pub(super) initial: u8,
    pub(super) random: [u8; 32],
    pub(super) admins: Vec<HashBytes>,
}
impl Policy {
    pub(super) fn encode(&self) -> Option<Vec<u8>> {
        if !(1..=8).contains(&self.admins.len())
            || !self.admins.is_sorted_by(|a, b| a < b)
            || self.initial > 1
            || (self.initial == 0 && self.admins.len() != 2)
        {
            return None;
        }
        Some(
            [
                &[C2, I2, self.initial][..],
                &self.random,
                &[self.admins.len() as u8],
                &self.admins.concat(),
            ]
            .concat(),
        )
    }
}
#[derive(Clone)]
pub(super) struct Offer {
    pub(super) intent: u8,
    pub(super) result_kind: u8,
    pub(super) nonce: [u8; 32],
    pub(super) policy: Policy,
    pub(super) epoch: u64,
    pub(super) transcript: HashBytes,
    pub(super) initiator: Endpoint,
    pub(super) committer: Endpoint,
    pub(super) target: Endpoint,
    pub(super) roster: Vec<Endpoint>,
    pub(super) replacements: Vec<Endpoint>,
}
impl Offer {
    pub(super) fn encode(&self) -> Option<Vec<u8>> {
        let policy = self.policy.encode()?;
        if !valid_roster(&self.roster)
            || (self.intent == 5
                && (!valid_roster(&self.replacements) || self.replacements.len() > 255))
            || (self.intent != 5 && !self.replacements.is_empty())
        {
            return None;
        }
        let mut bytes = [
            &[C2, self.intent][..],
            &self.nonce,
            &(policy.len() as u16).to_be_bytes(),
            &policy,
            &self.epoch.to_be_bytes(),
            &self.transcript,
            &[self.result_kind],
            &self.initiator.encode(),
            &self.committer.encode(),
            &self.target.encode(),
            &(self.roster.len() as u16).to_be_bytes(),
        ]
        .concat();
        for e in &self.roster {
            bytes.extend(e.encode())
        }
        if self.intent == 5 {
            bytes.extend((self.replacements.len() as u16).to_be_bytes());
            for e in &self.replacements {
                bytes.extend(e.encode())
            }
        }
        Some(bytes)
    }
    pub(super) fn binding(&self) -> Option<Vec<u8>> {
        let offer = self.encode()?;
        Some([&offer[..34], &hash(&input("invite", &offer))].concat())
    }
    // The caller reconstructs this offer from the authenticated senders,
    // parent and resulting tree. The binding came from the signed KeyPackage.
    pub(super) fn valid(&self, parents: &[Endpoint], kind: u8, binding: &[u8]) -> bool {
        let author = self.committer;
        let target = self.target;
        let before = people(parents);
        let after = people(&self.roster);
        let admin = self.policy.admins.contains(&author.owner);
        if !valid_roster(parents)
            || kind > 1
            || self.policy.initial > kind
            || self.result_kind != if self.intent == 4 { 1 } else { kind }
            || !parents.contains(&author)
            || !parents.contains(&self.initiator)
            || (parents.contains(&target) != (self.intent == 5))
            || !self.roster.contains(&target)
            || (self.intent != 4 && author != self.initiator)
            || self.binding().as_deref() != Some(binding)
        {
            return false;
        }
        if self.intent <= 1 {
            return self.epoch == 0
                && self.transcript == [0; 48]
                && parents == [author]
                && self.intent == self.policy.initial
                && kind == self.intent
                && admin
                && self.policy.admins.iter().all(|i| after.contains(i))
                && after.contains(&author.owner)
                && self.roster.contains(&author)
                && after.len() == self.roster.len()
                && after.len() >= 2
                && (kind == 1 || after.len() == 2);
        }
        if self.epoch == 0
            || self.epoch == u64::MAX
            || (kind == 1 && !self.policy.admins.iter().any(|i| before.contains(i)))
            || self.roster.len() != parents.len() + usize::from(self.intent != 5)
            || !parents.iter().all(|e| self.roster.contains(e))
        {
            return false;
        }
        let same = before.contains(&target.owner);
        let founders: BTreeSet<_> = self.policy.admins.iter().copied().collect();
        match (self.intent, kind) {
            (5, 0 | 1) => {
                self.roster == parents
                    && (kind == 1 || before == founders)
                    && self.replacements.contains(&target)
                    && self
                        .replacements
                        .iter()
                        .all(|e| *e != author && parents.contains(e))
            }
            (2, 1) => admin && !same,
            (3, 1) => same && (admin || author.owner == target.owner),
            (3, 0) => after == founders && before.is_subset(&founders),
            (4, 0) => before == founders && self.initiator.owner != author.owner && !same,
            _ => false,
        }
    }
}

fn sorted(mut e: Vec<Endpoint>) -> Vec<Endpoint> {
    e.sort();
    e
}

fn offers(v: &Value) -> Vec<(Offer, Vec<Endpoint>)> {
    let [am, ap, bl, ct] = examples(v);
    let mut admins = vec![am.owner, bl.owner];
    admins.sort();
    let direct = Policy {
        initial: 0,
        random: [22; 32],
        admins: admins.clone(),
    };
    let separate = Policy {
        initial: 1,
        random: [24; 32],
        admins,
    };
    let item = |intent, n, policy: Policy, epoch, author, by, target, roster, parents| {
        (
            Offer {
                intent,
                result_kind: if intent == 4 { 1 } else { policy.initial },
                nonce: [n; 32],
                policy,
                epoch,
                transcript: if epoch == 0 {
                    [0; 48]
                } else {
                    [80 + epoch as u8; 48]
                },
                initiator: author,
                committer: by,
                target,
                roster: sorted(roster),
                replacements: vec![],
            },
            sorted(parents),
        )
    };
    vec![
        item(0, 91, direct.clone(), 0, am, am, bl, vec![am, bl], vec![am]),
        item(
            3,
            92,
            direct.clone(),
            1,
            am,
            am,
            ap,
            vec![am, bl, ap],
            vec![am, bl],
        ),
        item(4, 93, direct, 3, ap, bl, ct, vec![ap, bl, ct], vec![ap, bl]),
        item(
            1,
            94,
            separate.clone(),
            0,
            ap,
            ap,
            bl,
            vec![ap, bl, ct],
            vec![ap],
        ),
        item(1, 95, separate, 0, ap, ap, ct, vec![ap, bl, ct], vec![ap]),
    ]
}

#[test]
fn swift_invitations_bind_every_endpoint_and_the_exact_parent() {
    let v = fixtures();
    for (i, (o, parents)) in offers(&v).into_iter().enumerate() {
        let expected = bytes(&v["invitations"][i]["binding"]);
        let payload = bytes(&v["invitations"][i]["offer"]);
        assert_eq!(o.encode().unwrap(), payload);
        assert_eq!(o.binding().unwrap(), expected);
        assert_eq!(expected.len(), 82);
        let kind = o.policy.initial;
        assert!(o.valid(&parents, kind, &expected));
        for mut changed in [
            Offer {
                result_kind: o.result_kind ^ 1,
                ..o.clone()
            },
            Offer {
                nonce: [1; 32],
                ..o.clone()
            },
            Offer {
                committer: o.target,
                ..o.clone()
            },
            Offer {
                target: o.initiator,
                ..o.clone()
            },
            Offer {
                epoch: o.epoch + 1,
                ..o.clone()
            },
            Offer {
                transcript: [4; 48],
                ..o.clone()
            },
            Offer {
                intent: 9,
                ..o.clone()
            },
        ] {
            assert!(!changed.valid(&parents, kind, &expected));
            changed.roster.reverse();
            assert!(changed.binding().is_none());
        }
        let mut changed = o.clone();
        changed.roster[0].grant[47] ^= 1;
        changed.roster.sort();
        assert!(!changed.valid(&parents, kind, &expected));
        changed = o.clone();
        changed.policy.random[0] ^= 1;
        assert!(!changed.valid(&parents, kind, &expected));
    }
}

#[test]
fn a_private_chat_can_gain_a_sibling_without_expansion() {
    let v = fixtures();
    let [mac, phone, bob, carol] = examples(&v);
    let (mut o, members) = offers(&v).remove(1);
    assert_eq!(people(&members), people(&o.roster));
    assert_eq!(o.roster.len(), 3);
    let original = hash(&input("mls-group", &o.policy.encode().unwrap()));
    assert_eq!(original.as_slice(), bytes(&v["groupID"]));
    assert!(o.valid(&members, 0, &o.binding().unwrap()));
    o.target = carol;
    o.roster = sorted(vec![mac, bob, carol]);
    assert!(!o.valid(&members, 0, &o.binding().unwrap()));
    o.initiator = bob;
    o.committer = bob;
    o.target = phone;
    o.roster = sorted(vec![bob, phone]);
    // Last previous device gone. A fresh grant for the same founder can return.
    assert!(o.valid(&[bob], 0, &o.binding().unwrap()));
    assert_eq!(
        original,
        hash(&input("mls-group", &o.policy.encode().unwrap()))
    );
}

#[test]
fn two_different_grants_of_one_owner_cannot_consent_to_expansion() {
    let v = fixtures();
    let [mac, phone, bob, carol] = examples(&v);
    let (mut o, _) = offers(&v).remove(2);
    let parents = sorted(vec![mac, phone, bob]);
    o.roster = sorted(vec![mac, phone, bob, carol]);
    o.committer = mac;
    assert_ne!(o.initiator, mac);
    assert!(!o.valid(&parents, 0, &o.binding().unwrap()));
    o.committer = bob;
    assert!(o.valid(&parents, 0, &o.binding().unwrap()));
    assert!(!o.valid(&parents, 1, &o.binding().unwrap()));
    o.roster.retain(|e| *e != phone);
    assert!(!o.valid(&parents, 0, &o.binding().unwrap()));
}

#[test]
fn an_expelled_person_cannot_rejoin_with_a_device_offer() {
    let v = fixtures();
    let [mac, phone, bob, carol] = examples(&v);
    let (mut o, _) = offers(&v).remove(3);
    let parents = sorted(vec![phone, bob]);
    o.target = carol;
    o.intent = 3;
    o.epoch = 7;
    o.transcript = [87; 48];
    assert!(!o.valid(&parents, 1, &o.binding().unwrap()));
    o.intent = 2;
    assert!(o.valid(&parents, 1, &o.binding().unwrap()));
    // A current non-admin may only add a sibling.
    let parents = o.roster.clone();
    let sibling = Endpoint {
        owner: carol.owner,
        grant: [9; 48],
    };
    o.initiator = carol;
    o.committer = carol;
    o.intent = 3;
    o.target = sibling;
    o.roster.push(sibling);
    o.roster.sort();
    assert!(o.valid(&parents, 1, &o.binding().unwrap()));
    o.roster.retain(|e| *e != sibling);
    o.roster.push(mac);
    o.roster.sort();
    o.target = mac;
    assert!(!o.valid(&parents, 1, &o.binding().unwrap()));
}

#[test]
fn a_sibling_cannot_reopen_a_group_without_a_live_admin() {
    let v = fixtures();
    let [_, phone, _, carol] = examples(&v);
    let (mut o, _) = offers(&v).remove(3);
    let sibling = Endpoint {
        owner: carol.owner,
        grant: [99; 48],
    };
    o.initiator = carol;
    o.committer = carol;
    o.intent = 3;
    o.epoch = 9;
    o.transcript = [90; 48];
    o.target = sibling;
    o.roster = sorted(vec![carol, sibling]);
    assert!(!o.valid(&[carol], 1, &o.binding().unwrap()));
    // The administrator can be offline. Membership, not presence, matters.
    o.roster = sorted(vec![phone, carol, sibling]);
    let parents = sorted(vec![phone, carol]);
    assert!(o.valid(&parents, 1, &o.binding().unwrap()));
    o.epoch = u64::MAX;
    assert!(!o.valid(&parents, 1, &o.binding().unwrap()));
}

#[test]
fn prearranged_package_permits_only_one_matching_welcome() {
    let v = fixtures();
    let (o, parents) = offers(&v).remove(0);
    let bound = o.binding().unwrap();
    let mut reserved = true;
    // Inputs summarize a provider-validated Welcome and exact one-use reservation.
    let accept =
        |reserved: &mut bool, signer: Endpoint, epoch: u64, roster: &[Endpoint], live: bool| {
            if !*reserved
                || !live
                || signer != o.committer
                || epoch != o.epoch + 1
                || roster != o.roster
                || !o.valid(&parents, 0, &bound)
            {
                return false;
            }
            *reserved = false;
            true
        };
    assert!(!accept(&mut reserved, o.target, 1, &o.roster, true));
    assert!(!accept(&mut reserved, o.committer, 2, &o.roster, true));
    assert!(!accept(&mut reserved, o.committer, 1, &parents, true));
    assert!(!accept(&mut reserved, o.committer, 1, &o.roster, false));
    assert!(accept(&mut reserved, o.committer, 1, &o.roster, true));
    assert!(!accept(&mut reserved, o.committer, 1, &o.roster, true));
}

#[test]
fn starting_a_separate_group_requires_every_approved_device() {
    let v = fixtures();
    let all = offers(&v);
    let [(b, p), (c, _)] = &all[3..] else {
        panic!()
    };
    let group = hash(&input("mls-group", &b.policy.encode().unwrap()));
    assert_ne!(group.as_slice(), bytes(&v["groupID"]));
    let ready = |invitations: &[&Offer]| {
        let targets: BTreeSet<_> = invitations.iter().map(|a| a.target).collect();
        invitations.len() == targets.len()
            && targets.len() + 1 == b.roster.len()
            && invitations.iter().all(|x| {
                x.roster == b.roster
                    && x.policy.encode() == b.policy.encode()
                    && x.valid(p, 1, &x.binding().unwrap())
            })
    };
    assert!(ready(&[b, c]) && ready(&[c, b]));
    assert!(!ready(&[b]) && !ready(&[b, b]));
    let mut stale = c.clone();
    stale.policy.random[0] ^= 1;
    assert!(!ready(&[b, &stale]));
    let mut reduced = b.clone();
    reduced.roster.retain(|e| *e != c.target);
    assert!(!ready(&[&reduced, c]));
}

#[test]
fn roster_bounds_and_admin_policy_are_canonical() {
    let v = fixtures();
    let (o, _) = offers(&v).remove(0);
    let first = o.roster[0];
    assert!(!valid_roster(&[]));
    assert!(!valid_roster(&[first, first]));
    let members: Vec<_> = (0..=256)
        .map(|n| Endpoint {
            owner: [(n / 8) as u8; 48],
            grant: [(n % 8) as u8; 48],
        })
        .collect();
    assert!(valid_roster(&members[..256]));
    assert!(!valid_roster(&members));
    let mut siblings = members[..8].to_vec();
    siblings.push(Endpoint {
        grant: [8; 48],
        ..members[0]
    });
    assert!(!valid_roster(&siblings));
    for admins in [
        vec![],
        vec![first.owner],
        vec![[0; 48]; 2],
        vec![[1; 48], [0; 48]],
        vec![[1; 48]; 9],
    ] {
        assert!(Policy {
            admins,
            ..o.policy.clone()
        }
        .encode()
        .is_none());
    }
}

#[test]
fn one_text_frame_works_across_the_join_boundary() {
    let v = fixtures();
    let frame = bytes(&v["text"]);
    assert_eq!(frame.len(), 47);
    assert_eq!(frame, [&[C2, 1][..], &[76; 32], b"Hello, group!"].concat());
}

#[test]
fn another_device_after_expansion_must_consent_to_group_kind() {
    let (mut offer, parents) = offers(&fixtures()).remove(1);
    let binding = offer.binding().unwrap();
    assert!(offer.valid(&parents, 0, &binding));
    // The original two owners remain after another person leaves a group.
    assert!(!offer.valid(&parents, 1, &binding));
    offer.result_kind = 1;
    assert!(!offer.valid(&parents, 1, &binding));
    let fresh = offer.binding().unwrap();
    assert!(offer.valid(&parents, 1, &fresh));
    assert!(!offer.valid(&parents, 0, &fresh));
}

// One encoding, even when the original two-owner group has expanded.
#[test]
fn replacement_binds_the_exact_set_even_when_the_audience_is_unchanged() {
    let v = fixtures();
    let [_, ap, bob, c] = examples(&v);
    let parents = sorted(vec![ap, bob, c]);
    let mut o = offers(&v).remove(2).0;
    o.committer = ap;
    o.initiator = ap;
    o.epoch = 7;
    o.transcript = [87; 48];
    o.intent = 5;
    for (index, (target, nonce, set)) in [
        (bob, 37, vec![bob]),
        (bob, 96, vec![bob, c]),
        (c, 97, vec![bob, c]),
    ]
    .into_iter()
    .enumerate()
    {
        o.target = target;
        o.nonce = [nonce; 32];
        o.replacements = sorted(set);
        let expected = &v["repairs"][index];
        assert_eq!(o.encode().unwrap(), bytes(&expected["offer"]));
        let signed = bytes(&expected["binding"]);
        assert_eq!(signed.len(), 82);
        assert!(o.valid(&parents, 1, &signed));
        assert!(!o.valid(&parents, 0, &signed));
        assert!(!o.valid(&parents, 1, &o.encode().unwrap()));
        for set in [
            vec![],
            vec![ap],
            vec![target, target],
            vec![target, ap],
            vec![target, bob, c],
            vec![
                target,
                Endpoint {
                    grant: [13; 48],
                    ..target
                },
            ],
        ] {
            let mut wrong = o.clone();
            wrong.replacements = sorted(set);
            if let Some(binding) = wrong.binding() {
                assert!(!wrong.valid(&parents, 1, &binding));
            }
        }
        if index != 0 {
            let mut wrong = o.clone();
            wrong.replacements = vec![target];
            assert_ne!(wrong.binding().unwrap(), signed);
            assert!(!wrong.valid(&parents, 1, &signed));
            wrong.replacements = o.replacements.iter().rev().copied().collect();
            assert!(wrong.binding().is_none());
        }
    }
    o.intent = 3;
    assert!(o.binding().is_none());
}
