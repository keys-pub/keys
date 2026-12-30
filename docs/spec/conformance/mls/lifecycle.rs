//! Private MLS transitions with fresh in-memory credentials. The independent
//! approval, identity, evidence and persistence rules have separate model tests.
use super::*;
#[path = "delivery.rs"]
mod delivery;
use openmls::ciphersuite::hash_ref::ProposalRef;
use openmls_traits::random::OpenMlsRand;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn roster(parties: &[Enrollee]) -> Vec<u8> {
    let mut all = (parties.len() as u16).to_be_bytes().to_vec();
    for party in parties {
        all.extend_from_slice(&party.e);
    }
    all
}

fn new_group(a: &Enrollee, policy: &[u8], kind: u8) -> MlsGroup {
    let p = &a.provider;
    let gid = hash(&cat(&[&d("mls-group"), policy]));
    MlsGroup::new_with_group_id(
        p,
        &a.leaf.signer(p.crypto()),
        &config(C2, kind),
        GroupId::from_slice(&gid),
        a.cred.clone(),
    )
    .unwrap()
}

pub(super) fn single(w: &MlsMessageOut, pkg: &KeyPackage, a: &Enrollee) -> Welcome {
    let raw = w.to_bytes().unwrap();
    let MlsMessageBodyIn::Welcome(all) =
        MlsMessageIn::tls_deserialize_exact(&raw).unwrap().extract()
    else {
        panic!()
    };
    let slots = all.secrets().to_vec().tls_serialize_detached().unwrap();
    let common = &raw[6 + slots.len()..];
    assert_eq!(raw[6..6 + slots.len()], slots);
    let kp_ref = pkg.hash_ref(a.provider.crypto()).unwrap();
    let slot = all
        .secrets()
        .iter()
        .find(|s| s.new_member() == kp_ref)
        .unwrap();
    let mine = vec![slot.clone()].tls_serialize_detached().unwrap();
    let bytes = cat(&[&raw[..6], &mine, common]);
    let MlsMessageBodyIn::Welcome(one) = MlsMessageIn::tls_deserialize_exact(&bytes)
        .unwrap()
        .extract()
    else {
        panic!()
    };
    assert_eq!(one.secrets().len(), 1);
    one
}

fn parties<const N: usize>() -> [Enrollee; N] {
    let mut all: [_; N] = std::array::from_fn(|_| generated(C2));
    all.sort_by(|a, b| a.e.cmp(&b.e));
    all
}

// Neither target can refresh. Admit them together using fresh reserved packages.
#[test]
#[ignore = "real clock expiry"]
fn two_delayed_joins_in_one_founding_batch() {
    joint_replacement(false);
}
#[test]
#[ignore = "real clock expiry"]
fn joint_replacement_keeps_the_successful_device() {
    joint_replacement(true);
}
// Both targets missed their founding Welcome. In the interrupted case,
// one finishes the joint replacement and one has to try again alone.
fn joint_replacement(interrupted: bool) {
    use openmls::treesync::errors::{LeafNodeValidationError, LifetimeError};
    let all = parties::<3>();
    let [a, b, c] = &all;
    let p = &a.provider;
    let policy = cat(&[
        &[2, 2, 1],
        &p.rand().random_vec(32).unwrap(),
        &[1],
        &a.e[..48],
    ]);
    let cfg = config(C2, 1);
    let mut ag = new_group(a, &policy, 1);
    let lt = Lifetime::new(6);
    let list: Vec<_> = [b, c]
        .iter()
        .map(|x| {
            let offer = cat(&[
                &[2, 1],
                &p.rand().random_vec(32).unwrap(),
                &(policy.len() as u16).to_be_bytes(),
                &policy,
                &[0; 56],
                &[1],
                &a.e,
                &a.e,
                &x.e,
                &roster(&all),
            ]);
            kp_at(
                &x.provider,
                C2,
                &x.leaf,
                x.cred.clone(),
                binding(&offer),
                lt,
            )
        })
        .collect();
    let (_, w) = stage(&mut ag, p, &a.leaf.signer(p.crypto()), Change::Admit(&list));
    let w = w.unwrap();
    ag.merge_pending_commit(p).unwrap();
    let welcomes = [single(&w, &list[0], a), single(&w, &list[1], a)];
    assert!(lt.validate().is_ok());
    let end = UNIX_EPOCH + Duration::from_secs(lt.not_after() + 1);
    if let Ok(d) = end.duration_since(SystemTime::now()) {
        std::thread::sleep(d);
    }
    for (x, wel) in [b, c].iter().zip(welcomes) {
        let result = StagedWelcome::new_from_welcome(&x.provider, cfg.join_config(), wel, None);
        assert!(matches!(
            result,
            Err(WelcomeError::PublicGroupError(
                CreationFromExternalError::LeafNodeValidation(LeafNodeValidationError::Lifetime(
                    LifetimeError::Expired { .. }
                ))
            ))
        ));
        assert!(MlsGroup::load(x.provider.storage(), ag.group_id())
            .unwrap()
            .is_none());
    }
    let expired = [lt, lt];
    let can_replace = |positions: &[usize]| {
        expired
            .iter()
            .enumerate()
            .all(|(i, l)| positions.contains(&i) || l.validate().is_ok())
    };
    assert!(!can_replace(&[0]) && !can_replace(&[1]) && can_replace(&[0, 1]));

    let targets = [b.e.as_slice(), c.e.as_slice()];
    let (bi, bk, bp) = replacement_package(&ag, b, &policy, &targets);
    let (ci, ck, cp) = replacement_package(&ag, c, &policy, &targets);
    let new = [bp, cp];
    let mut removals = [bi, ci];
    removals.sort_by_key(|i| i.u32());
    let (_, welcome) = stage(
        &mut ag,
        p,
        &a.leaf.signer(p.crypto()),
        Change::Repair(&removals, &new, &policy),
    );
    let welcome = welcome.unwrap();
    let pending = ag.pending_commit().unwrap();
    assert_eq!(pending.remove_proposals().count(), 2);
    assert_eq!(pending.add_proposals().count(), 2);
    assert!(pending.update_path_leaf_node().is_some());
    ag.merge_pending_commit(p).unwrap();
    if interrupted {
        let mut bg = StagedWelcome::new_from_welcome(
            &b.provider,
            cfg.join_config(),
            single(&welcome, &new[0], a),
            None,
        )
        .unwrap()
        .into_group(&b.provider)
        .unwrap();
        delivery::equal(&ag, &bg);
        let other = single(&welcome, &new[1], a);
        let pending =
            StagedWelcome::new_from_welcome(&c.provider, cfg.join_config(), other.clone(), None)
                .unwrap();
        drop(pending);
        assert!(matches!(
            StagedWelcome::new_from_welcome(&c.provider, cfg.join_config(), other, None),
            Err(WelcomeError::NoMatchingKeyPackage)
        ));
        assert!(MlsGroup::load(c.provider.storage(), ag.group_id())
            .unwrap()
            .is_none());
        // Resolve C's known outcome, authorize a new singleton offer and replace only C.
        let (next_key, commit, next_welcome) = replace_leaf(&mut ag, a, c, &policy);
        assert_ne!(next_key.public(), ck.public());
        step(&b.provider, &mut bg, &commit);
        let mut cg = join(&c.provider, &cfg, &next_welcome);
        delivery::equal(&ag, &bg);
        delivery::equal(&cg, &bg);
        assert_eq!(cg.epoch().as_u64(), 3);
        let text = content();
        let out = bg
            .create_message(&b.provider, &bk.signer(b.provider.crypto()), &text)
            .unwrap();
        deliver(&a.provider, &mut ag, &out, &text);
        deliver(&c.provider, &mut cg, &out, &text);
        println!("Joint replacement installed for B and C at 2. B joined. Interrupted C alone received a fresh replacement at 3. B kept the existing leaf and delivered to A and C.");
        return;
    }
    let mut result = Vec::new();
    for (x, pkg, signer) in [(b, &new[0], &bk), (c, &new[1], &ck)] {
        let g = StagedWelcome::new_from_welcome(
            &x.provider,
            cfg.join_config(),
            single(&welcome, pkg, a),
            None,
        )
        .unwrap()
        .into_group(&x.provider)
        .unwrap();
        assert_eq!(
            g.epoch_authenticator().as_slice(),
            ag.epoch_authenticator().as_slice()
        );
        assert_eq!(g.group_id(), ag.group_id());
        assert_eq!(g.members().count(), 3);
        let mut ids: Vec<_> = g
            .members()
            .map(|m| m.credential.serialized_content()[50..146].to_vec())
            .collect();
        ids.sort();
        assert_eq!(ids, vec![a.e.clone(), b.e.clone(), c.e.clone()]);
        let leaf = g.members().find(|m| m.index == g.own_leaf_index()).unwrap();
        assert_eq!(leaf.signature_key, signer.public());
        result.push(g);
    }
    let text = content();
    let payload = ag
        .create_message(p, &a.leaf.signer(p.crypto()), &text)
        .unwrap();
    deliver(&b.provider, &mut result[0], &payload, &text);
    deliver(&c.provider, &mut result[1], &payload, &text);
    println!(
        "two missed welcomes: one joint Repair, same 3 endpoints, two fresh leaves, two deliveries"
    );
}

fn form_direct(all: &[Enrollee]) -> (MlsGroup, MlsGroup, Vec<u8>) {
    let (a, b) = (&all[0], &all[1]);
    let p = &a.provider;
    let policy = cat(&[
        &[2, 2, 0],
        &p.rand().random_vec(32).unwrap(),
        &[2],
        &a.e[..48],
        &b.e[..48],
    ]);
    let mut ag = new_group(a, &policy, 0);
    let first = cat(&[
        &[2, 0],
        &p.rand().random_vec(32).unwrap(),
        &(policy.len() as u16).to_be_bytes(),
        &policy,
        &[0; 56],
        &[0],
        &a.e,
        &a.e,
        &b.e,
        &roster(&all[..2]),
    ]);
    let pkg = kp(&b.provider, C2, &b.leaf, b.cred.clone(), binding(&first));
    let (_, w) = stage(
        &mut ag,
        p,
        &a.leaf.signer(p.crypto()),
        Change::Admit(&[pkg]),
    );
    let w = w.unwrap();
    ag.merge_pending_commit(p).unwrap();
    let bg = join(&b.provider, &config(C2, 0), &w);
    assert_eq!(point(&ag), point(&bg));
    assert_eq!(
        ag.epoch_authenticator().as_slice(),
        bg.epoch_authenticator().as_slice()
    );
    (ag, bg, policy)
}

fn propose_expansion(
    all: &[Enrollee],
    ag: &mut MlsGroup,
    bg: &mut MlsGroup,
    policy: &[u8],
) -> (ProposalRef, KeyPackage) {
    let (a, b, c) = (&all[0], &all[1], &all[2]);
    let p = &a.provider;
    let q = &b.provider;
    let offer = cat(&[
        &[2, 4],
        &p.rand().random_vec(32).unwrap(),
        &(policy.len() as u16).to_be_bytes(),
        policy,
        &point(ag),
        &[1],
        &a.e,
        &b.e,
        &c.e,
        &roster(&all[..3]),
    ]);
    let pkg = kp(&c.provider, C2, &c.leaf, c.cred.clone(), binding(&offer));
    ag.set_aad(vec![2, 4]);
    let (out, r) = ag
        .propose_add_member(p, &a.leaf.signer(p.crypto()), &pkg)
        .unwrap();
    let got = bg.process_message(q, decode(&out)).unwrap();
    assert_eq!(got.aad(), &[2, 4]);
    let ProcessedMessageContent::ProposalMessage(msg) = got.into_content() else {
        panic!()
    };
    assert_eq!(msg.proposal_reference_ref(), &r);
    bg.store_pending_proposal(q.storage(), *msg).unwrap();
    assert_eq!(bg.pending_proposals().count(), 1);
    (r, pkg)
}

#[test]
fn decline_and_approve_choose_exactly_the_requested_proposals() {
    for expand in [false, true] {
        let all = parties::<3>();
        let [a, b, c] = &all;
        let (mut ag, mut bg, policy) = form_direct(&all);
        let (reference, pkg) = propose_expansion(&all, &mut ag, &mut bg, &policy);
        let q = &b.provider;
        let approved = if expand {
            Change::Expand(&reference, &pkg)
        } else {
            Change::Refresh
        };
        let (commit, w) = stage(&mut bg, q, &b.leaf.signer(q.crypto()), approved);
        bg.merge_pending_commit(q).unwrap();
        step(&a.provider, &mut ag, &commit);
        for g in [&ag, &bg] {
            assert_eq!(g.pending_proposals().count(), 0);
            assert_eq!(g.epoch().as_u64(), 2);
            assert_eq!(g.members().count(), if expand { 3 } else { 2 });
            assert_eq!(
                g.extensions().unknown(0xf101).unwrap().0,
                [2, u8::from(expand)]
            );
        }
        assert_eq!(
            ag.epoch_authenticator().as_slice(),
            bg.epoch_authenticator().as_slice()
        );
        let text = content();
        let msg = bg
            .create_message(q, &b.leaf.signer(q.crypto()), &text)
            .unwrap();
        deliver(&a.provider, &mut ag, &msg, &text);
        if expand {
            let mut cg = join(&c.provider, &config(C2, 1), &w.unwrap());
            assert_eq!(cg.group_id(), bg.group_id());
            assert_eq!(
                cg.epoch_authenticator().as_slice(),
                bg.epoch_authenticator().as_slice()
            );
            deliver(&c.provider, &mut cg, &msg, &text);
        } else {
            assert!(w.is_none());
            assert!(MlsGroup::load(c.provider.storage(), ag.group_id())
                .unwrap()
                .is_none());
        }
    }
}
// Check only documented storage lifecycle with the default in-memory test
// provider. Simulate ending the local operation after successful staging.
// No old group, consumed package or secret is restored.
#[test]
fn interrupted_staging_is_distinct_from_a_completed_join() {
    let all = parties::<2>();
    let [a, b] = &all;
    let p = &a.provider;
    let q = &b.provider;
    let policy = cat(&[
        &[2, 2, 0],
        &p.rand().random_vec(32).unwrap(),
        &[2],
        &a.e[..48],
        &b.e[..48],
    ]);
    let cfg = config(C2, 0);
    let mut ag = new_group(a, &policy, 0);
    let first = cat(&[
        &[2, 0],
        &p.rand().random_vec(32).unwrap(),
        &(policy.len() as u16).to_be_bytes(),
        &policy,
        &[0; 56],
        &[0],
        &a.e,
        &a.e,
        &b.e,
        &roster(&all),
    ]);
    let pkg = kp(q, C2, &b.leaf, b.cred.clone(), binding(&first));
    let (_, w) = stage(
        &mut ag,
        p,
        &a.leaf.signer(p.crypto()),
        Change::Admit(std::slice::from_ref(&pkg)),
    );
    let w = w.unwrap();
    ag.merge_pending_commit(p).unwrap();
    let stage = || StagedWelcome::new_from_welcome(q, cfg.join_config(), single(&w, &pkg, a), None);
    let staged = stage().unwrap();
    drop(staged);
    assert!(MlsGroup::load(q.storage(), ag.group_id())
        .unwrap()
        .is_none());
    assert!(matches!(stage(), Err(WelcomeError::NoMatchingKeyPackage)));
    println!("ordinary provider: staged=true, interrupted before install, local group exists=false, identical Welcome retry=NoMatchingKeyPackage");
}

fn path_only(g: &mut MlsGroup, sender: &Enrollee) -> MlsMessageOut {
    let p = &sender.provider;
    let (ct, none) = stage(g, p, &sender.leaf.signer(p.crypto()), Change::Refresh);
    assert!(none.is_none());
    g.merge_pending_commit(p).unwrap();
    ct
}
// Ordinary delivery test. One offline device keeps its installed state and
// processes the complete encrypted handshakes exactly once, in order.
#[test]
fn an_offline_member_needs_the_original_private_handshakes() {
    let all = parties::<2>();
    let [a, b] = &all;
    let (mut ag, mut bg, _) = form_direct(&all);
    let mut queue = Vec::new();
    for _ in 0..3 {
        queue.push(path_only(&mut ag, a));
    }
    let size: usize = queue.iter().map(|c| c.to_bytes().unwrap().len()).sum();
    assert_eq!(ag.epoch().as_u64(), 4);
    assert_eq!(bg.epoch().as_u64(), 1);
    for ct in &queue {
        step(&b.provider, &mut bg, ct);
    }
    assert_eq!(
        ag.epoch_authenticator().as_slice(),
        bg.epoch_authenticator().as_slice()
    );
    let msg = content();
    let out = bg
        .create_message(&b.provider, &b.leaf.signer(b.provider.crypto()), &msg)
        .unwrap();
    deliver(&a.provider, &mut ag, &out, &msg);
    println!("prefix catch-up: 3 retained original PrivateMessages ({size} bytes), epoch 1 to 4, same group, next message received");
}

// A group member misses an in-order Admit and the new device's Refresh.
// Both are sent and processed on time by those online. Only B is late.
#[test]
#[ignore = "real clock expiry"]
fn offline_incumbent_crosses_an_admission() {
    use openmls::treesync::errors::LifetimeError;
    for delayed in [false, true] {
        let all = parties::<3>();
        let [a, b, c] = &all;
        let p = &a.provider;
        let policy = cat(&[
            &[2, 2, 1],
            &p.rand().random_vec(32).unwrap(),
            &[1],
            &a.e[..48],
        ]);
        let mut ag = new_group(a, &policy, 1);
        let cfg = config(C2, 1);
        let offer = |intent: u8, base: &[u8], target: &Enrollee, n: usize| {
            cat(&[
                &[2, intent],
                &p.rand().random_vec(32).unwrap(),
                &(policy.len() as u16).to_be_bytes(),
                &policy,
                base,
                &[1],
                &a.e,
                &a.e,
                &target.e,
                &roster(&all[..n]),
            ])
        };
        let kp_b = kp(
            &b.provider,
            C2,
            &b.leaf,
            b.cred.clone(),
            binding(&offer(1, &[0; 56], b, 2)),
        );
        let (_, w1) = stage(
            &mut ag,
            p,
            &a.leaf.signer(p.crypto()),
            Change::Admit(&[kp_b]),
        );
        let w1 = w1.unwrap();
        ag.merge_pending_commit(p).unwrap();
        let mut bg = join(&b.provider, &cfg, &w1);
        assert_eq!(
            bg.epoch_authenticator().as_slice(),
            ag.epoch_authenticator().as_slice()
        );
        let lt = Lifetime::new(6);
        let kp_c = kp_at(
            &c.provider,
            C2,
            &c.leaf,
            c.cred.clone(),
            binding(&offer(2, &point(&ag), c, 3)),
            lt,
        );
        let (add, w2) = stage(
            &mut ag,
            p,
            &a.leaf.signer(p.crypto()),
            Change::Admit(&[kp_c]),
        );
        let w2 = w2.unwrap();
        ag.merge_pending_commit(p).unwrap();
        let mut cg = join(&c.provider, &cfg, &w2);
        let refresh = path_only(&mut cg, c);
        step(p, &mut ag, &refresh);
        assert_eq!(
            ag.epoch_authenticator().as_slice(),
            cg.epoch_authenticator().as_slice()
        );
        assert_eq!(ag.epoch().as_u64(), 3);
        assert_eq!(bg.epoch().as_u64(), 1);
        assert!(lt.validate().is_ok());

        if !delayed {
            step(&b.provider, &mut bg, &add);
            step(&b.provider, &mut bg, &refresh);
            assert_eq!(
                bg.epoch_authenticator().as_slice(),
                ag.epoch_authenticator().as_slice()
            );
            println!("incumbent online before expiry: Admit and Refresh both processed; all three agree at epoch 3");
            continue;
        }
        let end = UNIX_EPOCH + Duration::from_secs(lt.not_after() + 1);
        if let Ok(d) = end.duration_since(SystemTime::now()) {
            std::thread::sleep(d);
        }
        assert!(lt.validate().is_err());
        let got = bg.process_message(&b.provider, decode(&add));
        assert!(matches!(
            got,
            Err(ProcessMessageError::ValidationError(
                ValidationError::KeyPackageVerifyError(KeyPackageVerifyError::LifetimeError(
                    LifetimeError::Expired { .. }
                ))
            ))
        ));
        assert_eq!(bg.epoch().as_u64(), 1);
        println!("incumbent receives original Admit and Refresh after expiry: Admit blocked by KeyPackage lifetime validation, still at epoch 1");

        // Independently verified continuity and explicit acceptance of the
        // current audience including Carol are inputs to this fixture.
        let (bk, commit, welcome) = replace_leaf(&mut ag, a, b, &policy);
        step(&c.provider, &mut cg, &commit);

        let q = &b.provider;
        bg.delete(q.storage()).unwrap();
        drop(bg);
        assert!(MlsGroup::load(q.storage(), ag.group_id())
            .unwrap()
            .is_none());
        let mut fresh = join(q, &cfg, &welcome);
        let me = fresh
            .members()
            .find(|m| m.index == fresh.own_leaf_index())
            .unwrap();
        assert_eq!(me.signature_key, bk.public());
        assert_ne!(me.signature_key, b.leaf.public());
        assert_eq!(&me.credential.serialized_content()[50..146], b.e.as_slice());
        assert_eq!(ag.epoch().as_u64(), 4);
        for g in [&cg, &fresh] {
            assert_eq!(
                ag.epoch_authenticator().as_slice(),
                g.epoch_authenticator().as_slice()
            );
            assert_eq!(ag.group_id(), g.group_id());
            assert_eq!(g.members().count(), 3);
        }
        let txt = content();
        let sent = fresh
            .create_message(q, &bk.signer(q.crypto()), &txt)
            .unwrap();
        deliver(&a.provider, &mut ag, &sent, &txt);
        deliver(&c.provider, &mut cg, &sent, &txt);
        println!("reviewed prefix re-entry, unchanged group ID, epoch 4, new B leaf, 2 deliveries");
    }
}

// Positive control for real device loss. The independent writer and its
// journal survive. The replacement phone shares an owner and no device key.
#[test]
fn direct_lost_device_returns_by_admission() {
    let owner = Libcrux::default();
    let alg = SignatureScheme::MLDSA65;
    let (secret, pk) = owner.crypto().signature_key_gen(alg).unwrap();
    let id = hash(&cat(&[&d("identity"), &[2], &pk]));
    let mut head = id.clone();
    let mut seq = 0u64;
    let mut event = |op: &[u8]| {
        seq += 1;
        let u = cat(&[&id, &[2], &seq.to_be_bytes(), &head, op]);
        let input = cat(&[&d("history"), &u]);
        let sig = owner.crypto().sign(alg, &input, &secret).unwrap();
        owner
            .crypto()
            .verify_signature(alg, &input, &pk, &sig)
            .unwrap();
        head = hash(&cat(&[&d("head"), &u]));
        head.clone()
    };
    event(&[1]);
    let mut enroll = |op: Option<&[u8]>| {
        if let Some(g) = op {
            event(&cat(&[&[6], g]));
        }
        let provider = Libcrux::default();
        let x = provider.crypto();
        let (device_secret, device_public) = x.signature_key_gen(alg).unwrap();
        let grant = event(&cat(&[&[2, 2], &device_public]));
        let e = cat(&[&id, &grant]);
        let leaf = SignatureKeyPair::generate(x, C2.signature_algorithm()).unwrap();
        leaf.store(provider.storage()).unwrap();
        let k = hash(&cat(&[&d("signer"), &[2], &device_public]));
        let prefix = cat(&[&k, &[2, 2], &e, &hash(leaf.public())]);
        let input = cat(&[&d("mls-leaf"), &prefix]);
        let sig = x.sign(alg, &input, &device_secret).unwrap();
        x.verify_signature(alg, &input, &device_public, &sig)
            .unwrap();
        let cred = CredentialWithKey {
            credential: BasicCredential::new(cat(&[&prefix, &sig])).into(),
            signature_key: leaf.public().into(),
        };
        Enrollee {
            provider,
            leaf,
            cred,
            e,
            device_secret,
            device_public,
        }
    };
    let a = generated(C2);
    let b = enroll(None);
    let p = &a.provider;
    let mut admins = [&a.e[..48], &b.e[..48]];
    admins.sort();
    let policy = cat(&[
        &[2, 2, 0],
        &p.rand().random_vec(32).unwrap(),
        &[2],
        admins[0],
        admins[1],
    ]);
    let mut ag = new_group(&a, &policy, 0);
    let cfg = config(C2, 0);
    let admit = |ag: &mut MlsGroup, x: &Enrollee, first: bool| {
        let mut r = [a.e.as_slice(), x.e.as_slice()];
        r.sort();
        let base = if first { vec![0; 56] } else { point(ag) };
        let offer = cat(&[
            &[2, if first { 0 } else { 3 }],
            &p.rand().random_vec(32).unwrap(),
            &(policy.len() as u16).to_be_bytes(),
            &policy,
            &base,
            &[0],
            &a.e,
            &a.e,
            &x.e,
            &[0, 2],
            r[0],
            r[1],
        ]);
        let package = kp(&x.provider, C2, &x.leaf, x.cred.clone(), binding(&offer));
        let (_, w) = stage(ag, p, &a.leaf.signer(p.crypto()), Change::Admit(&[package]));
        let w = w.unwrap();
        assert!(ag
            .pending_commit()
            .unwrap()
            .update_path_leaf_node()
            .is_some());
        ag.merge_pending_commit(p).unwrap();
        let g = join(&x.provider, &cfg, &w);
        assert_eq!(
            ag.epoch_authenticator().as_slice(),
            g.epoch_authenticator().as_slice()
        );
        g
    };
    let bg = admit(&mut ag, &b, true);
    let bi = bg.own_leaf_index();
    let g0 = b.e[48..].to_vec();
    let gid = bg.group_id().clone();
    drop(bg);
    drop(b);
    let new_b = enroll(Some(&g0));
    assert_ne!(new_b.e[48..], g0);
    assert_eq!(new_b.e[..48], id);
    let (_, w) = stage(&mut ag, p, &a.leaf.signer(p.crypto()), Change::Prune(&[bi]));
    assert!(w.is_none());
    assert!(ag
        .pending_commit()
        .unwrap()
        .update_path_leaf_node()
        .is_some());
    ag.merge_pending_commit(p).unwrap();
    assert_eq!(ag.epoch().as_u64(), 2);
    assert_eq!(ag.members().count(), 1);
    // No application sends at this point. New independent review assumed.
    let mut g = admit(&mut ag, &new_b, false);
    assert_eq!(g.group_id(), &gid);
    assert_eq!(g.epoch().as_u64(), 3);
    let txt = content();
    let m = ag
        .create_message(p, &a.leaf.signer(p.crypto()), &txt)
        .unwrap();
    deliver(&new_b.provider, &mut g, &m, &txt);
    let q = &new_b.provider;
    let reply = g
        .create_message(q, &new_b.leaf.signer(q.crypto()), &txt)
        .unwrap();
    deliver(p, &mut ag, &reply, &txt);
    println!("direct loss: verified history 1..4, 2 leaves -> Prune to 1 -> Admit to 2, same owner and group ID, fresh grant, messages in both directions");
}
