//! Fresh, in-memory fixtures. These exercise a single pinned experimental MLS suite.
//! The policy models in the parent crate test the separate application decisions.
mod evidence;
use evidence::{Capture, Parent};
use openmls::prelude::tls_codec::{Deserialize, Serialize};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_libcrux_crypto::Provider as Libcrux;
use sha2::{Digest, Sha384};
const EXT: [ExtensionType; 3] = [
    ExtensionType::Unknown(0xf101),
    ExtensionType::Unknown(0xf102),
    ExtensionType::Unknown(0xf103),
];
type Cs = Ciphersuite;
const C2: Cs = Cs::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;

fn content() -> Vec<u8> {
    cat(&[
        &[2, 1],
        &Libcrux::default().rand().random_vec(32).unwrap(),
        b"Hello, group!",
    ])
}
fn caps(cs: Cs) -> Capabilities {
    Capabilities::new(
        None,
        Some(&[cs]),
        Some(&EXT),
        None,
        Some(&[CredentialType::Basic]),
    )
}
fn hash(data: &[u8]) -> Vec<u8> {
    Sha384::digest(data).to_vec()
}
fn d(name: &str) -> Vec<u8> {
    format!("keys.pub/2/{name}\0").as_bytes().to_vec()
}
fn cat(data: &[&[u8]]) -> Vec<u8> {
    data.concat()
}
fn config(cs: Cs, kind: u8) -> MlsGroupCreateConfig {
    let exts = Extensions::from_vec(vec![
        Extension::Unknown(0xf101, UnknownExtension(vec![2, kind])),
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(&EXT, &[], &[])),
    ])
    .unwrap();
    MlsGroupCreateConfig::builder()
        .ciphersuite(cs)
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .capabilities(caps(cs))
        .with_group_context_extensions(exts)
        .build()
}
fn kp(
    p: &impl OpenMlsProvider,
    cs: Cs,
    keys: &SignatureKeyPair,
    c: CredentialWithKey,
    binding: Vec<u8>,
) -> KeyPackage {
    kp_at(p, cs, keys, c, binding, Lifetime::new(604800 - 3600))
}
fn kp_at(
    p: &impl OpenMlsProvider,
    cs: Cs,
    keys: &SignatureKeyPair,
    c: CredentialWithKey,
    binding: Vec<u8>,
    lt: Lifetime,
) -> KeyPackage {
    let span = lt.not_after().checked_sub(lt.not_before()).unwrap();
    assert!((1..=604800).contains(&span));
    let ext = match binding.len() {
        82 => 0xf102,
        329 => 0xf103,
        _ => panic!("unexpected binding"),
    };
    let b = KeyPackage::builder()
        .key_package_lifetime(lt)
        .leaf_node_capabilities(caps(cs))
        .key_package_extensions(
            Extensions::single(Extension::Unknown(ext, UnknownExtension(binding))).unwrap(),
        )
        .build(cs, p, &keys.signer(p.crypto()), c)
        .unwrap();
    b.key_package().clone()
}
fn join(p: &impl OpenMlsProvider, cfg: &MlsGroupCreateConfig, w: &MlsMessageOut) -> MlsGroup {
    let m = MlsMessageIn::tls_deserialize_exact(w.to_bytes().unwrap()).unwrap();
    let MlsMessageBodyIn::Welcome(welcome) = m.extract() else {
        panic!()
    };
    StagedWelcome::new_from_welcome(p, cfg.join_config(), welcome, None)
        .unwrap()
        .into_group(p)
        .unwrap()
}
fn decode(m: &MlsMessageOut) -> ProtocolMessage {
    MlsMessageIn::tls_deserialize_exact(m.to_bytes().unwrap())
        .unwrap()
        .try_into_protocol_message()
        .unwrap()
}
fn deliver(p: &impl OpenMlsProvider, grp: &mut MlsGroup, m: &MlsMessageOut, expected: &[u8]) {
    let processed = grp.process_message(p, decode(m)).unwrap();
    assert_eq!(processed.aad(), &[] as &[u8]);
    let ProcessedMessageContent::ApplicationMessage(msg) = processed.into_content() else {
        panic!()
    };
    assert_eq!(msg.into_bytes(), expected);
}
fn step(p: &impl OpenMlsProvider, grp: &mut MlsGroup, m: &MlsMessageOut) {
    let processed = grp.process_message(p, decode(m)).unwrap();
    let code = processed.aad().to_vec();
    let ProcessedMessageContent::StagedCommitMessage(sc) = processed.into_content() else {
        panic!()
    };
    if code == [2, 6] {
        let list: Vec<_> = sc
            .queued_proposals()
            .map(|q| {
                assert_eq!(q.proposal_or_ref_type(), ProposalOrRefType::Proposal);
                q.proposal().proposal_type()
            })
            .collect();
        use ProposalType::{Add, Remove};
        assert!(matches!(list.as_slice(), [Add, Remove] | [Remove, Add]));
        assert!(sc.update_path_leaf_node().is_some());
        println!("receiver aad={code:?} path=true order={list:?}");
    }
    grp.merge_staged_commit(p, *sc).unwrap();
}
fn binding(offer: &[u8]) -> Vec<u8> {
    cat(&[&offer[..34], &hash(&cat(&[&d("invite"), offer]))])
}

struct Enrollee {
    provider: Libcrux,
    leaf: SignatureKeyPair,
    cred: CredentialWithKey,
    e: Vec<u8>,
    device_secret: Vec<u8>,
    device_public: Vec<u8>,
}
fn generated(cs: Cs) -> Enrollee {
    let provider = Libcrux::default();
    let c = provider.crypto();
    let alg = SignatureScheme::MLDSA65;
    let (root, r) = c.signature_key_gen(alg).unwrap();
    let (secret, key) = c.signature_key_gen(alg).unwrap();
    let id = hash(&cat(&[&d("identity"), &[2], &r]));
    let mut head = id.clone();
    let mut size = 2001;
    for (seq, op) in [(1u64, vec![1]), (2u64, cat(&[&[2, 2], &key]))] {
        let unsigned = cat(&[&id, &[2], &seq.to_be_bytes(), &head, &op]);
        let input = cat(&[&d("history"), &unsigned]);
        let sig = c.sign(alg, &input, &root).unwrap();
        c.verify_signature(alg, &input, &r, &sig).unwrap();
        head = hash(&cat(&[&d("head"), &unsigned]));
        size += 2 + unsigned.len() + sig.len();
    }
    assert_eq!(size, 10788);
    assert_eq!(cs, C2);
    assert_eq!(cs.signature_algorithm(), SignatureScheme::MLDSA44);
    let e = cat(&[&id, &head]);
    let leaf = SignatureKeyPair::generate(c, cs.signature_algorithm()).unwrap();
    leaf.store(provider.storage()).unwrap();
    let k = hash(&cat(&[&d("signer"), &[2], &key]));
    let prefix = cat(&[&k, &[2, 2], &e, &hash(leaf.public())]);
    let msg = cat(&[&d("mls-leaf"), &prefix]);
    let s = c.sign(alg, &msg, &secret).unwrap();
    c.verify_signature(alg, &msg, &key, &s).unwrap();
    let bytes = cat(&[&prefix, &s]);
    assert_eq!(bytes.len(), 3503);
    let cred = CredentialWithKey {
        credential: BasicCredential::new(bytes).into(),
        signature_key: leaf.public().into(),
    };
    Enrollee {
        provider,
        leaf,
        cred,
        e,
        device_secret: secret,
        device_public: key,
    }
}

// The caller supplies the eligibility decision and independently confirmed
// target. Exercise the same MLS transition for both kinds of stranded device.
fn replace_leaf(
    ag: &mut MlsGroup,
    a: &Enrollee,
    b: &Enrollee,
) -> (SignatureKeyPair, MlsMessageOut, MlsMessageOut) {
    let p = &a.provider;
    let q = &b.provider;
    let cs = ag.ciphersuite();
    let secret = &b.device_secret;
    let key = &b.device_public;
    let id = ag.group_id().as_slice();
    let point = cat(&[
        &ag.epoch().as_u64().to_be_bytes(),
        ag.public_group()
            .group_context()
            .confirmed_transcript_hash(),
    ]);
    let bi = ag
        .members()
        .find(|m| m.credential.serialized_content()[50..146] == b.e)
        .unwrap()
        .index;
    let r = SignatureKeyPair::generate(q.crypto(), cs.signature_algorithm()).unwrap();
    assert_ne!(r.public(), b.leaf.public());
    r.store(q.storage()).unwrap();
    let k = hash(&cat(&[&d("signer"), &[2], key]));
    let prefix = cat(&[&k, &[2, 2], &b.e, &hash(r.public())]);
    let msg = cat(&[&d("mls-leaf"), &prefix]);
    let s = q
        .crypto()
        .sign(SignatureScheme::MLDSA65, &msg, secret)
        .unwrap();
    q.crypto()
        .verify_signature(SignatureScheme::MLDSA65, &msg, key, &s)
        .unwrap();
    let cred = CredentialWithKey {
        credential: BasicCredential::new(cat(&[&prefix, &s])).into(),
        signature_key: r.public().into(),
    };
    let rep = cat(&[
        &[2],
        id,
        &point,
        &a.e,
        &b.e,
        &q.rand().random_vec(32).unwrap(),
    ]);
    let pkg = kp(q, cs, &r, cred, rep);
    ag.set_aad(vec![2, 6]);
    let swap = ag
        .swap_members(
            p,
            &a.leaf.signer(p.crypto()),
            &[bi],
            std::slice::from_ref(&pkg),
        )
        .unwrap();
    let staged = ag.pending_commit().unwrap();
    assert!(staged.update_path_leaf_node().is_some());
    assert_eq!(staged.queued_proposals().count(), 2);
    assert!(staged
        .queued_proposals()
        .all(|q| q.proposal_or_ref_type() == ProposalOrRefType::Proposal));
    assert_eq!(
        staged
            .remove_proposals()
            .next()
            .unwrap()
            .remove_proposal()
            .removed(),
        bi
    );
    assert_eq!(
        staged
            .add_proposals()
            .next()
            .unwrap()
            .add_proposal()
            .key_package(),
        &pkg
    );
    ag.merge_pending_commit(p).unwrap();
    (r, swap.commit, swap.welcome)
}

fn scale(cs: Cs, n: usize) {
    use openmls_traits::random::OpenMlsRand;
    let mut all: Vec<Enrollee> = (0..n).map(|_| generated(cs)).collect();
    all.sort_by(|x, y| x.e.cmp(&y.e));
    let a = &all[0];
    let p = &a.provider;
    let policy = cat(&[
        &[2, 2, 1],
        &p.rand().random_vec(32).unwrap(),
        &[1],
        &a.e[..48],
    ]);
    let id = hash(&cat(&[&d("mls-group"), &policy]));
    let cfg = config(cs, 1);
    let mut ag = MlsGroup::new_with_group_id(
        p,
        &a.leaf.signer(p.crypto()),
        &cfg,
        GroupId::from_slice(&id),
        a.cred.clone(),
    )
    .unwrap();
    let mut roster = (n as u16).to_be_bytes().to_vec();
    for x in &all {
        roster.extend_from_slice(&x.e);
    }
    let mut list = vec![];
    for x in &all[1..] {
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
            &roster,
        ]);
        list.push(kp(
            &x.provider,
            cs,
            &x.leaf,
            x.cred.clone(),
            binding(&offer),
        ));
    }
    ag.set_aad(vec![2, 3]);
    let (commit, w, _) = ag
        .add_members(p, &a.leaf.signer(p.crypto()), &list)
        .unwrap();
    let pc = ag.pending_commit().unwrap();
    assert!(pc.update_path_leaf_node().is_some());
    assert_eq!(pc.add_proposals().count(), n - 1);
    assert!(pc
        .add_proposals()
        .zip(&list)
        .all(|(a, b)| a.add_proposal().key_package() == b));
    ag.merge_pending_commit(p).unwrap();
    let text = &content();
    let msg = ag
        .create_message(p, &a.leaf.signer(p.crypto()), text)
        .unwrap();
    assert_eq!(ag.members().count(), n);
    let raw = w.to_bytes().unwrap();
    let MlsMessageBodyIn::Welcome(welcome) =
        MlsMessageIn::tls_deserialize_exact(&raw).unwrap().extract()
    else {
        panic!()
    };
    let secrets = welcome.secrets();
    assert_eq!(secrets.len(), n - 1);
    // RFC 9420 Sections 6 and 12.4.3.1. Emit one Welcome per intended
    // recipient, keeping the same encrypted GroupInfo. Verify the wire layout.
    let slots = secrets.to_vec().tls_serialize_detached().unwrap();
    let header = &raw[..6];
    assert_eq!(&raw[6..6 + slots.len()], slots);
    let common = &raw[6 + slots.len()..];
    let mut total = 0usize;
    let mut per = vec![];
    let mut seen = 0;
    for (i, x) in all.iter().enumerate().skip(1) {
        let kp_ref = list[i - 1].hash_ref(p.crypto()).unwrap();
        let slot = secrets.iter().find(|s| s.new_member() == kp_ref).unwrap();
        let mine = vec![slot.clone()].tls_serialize_detached().unwrap();
        let size = header.len() + mine.len() + common.len();
        total += size;
        per.push(size);
        {
            let single = cat(&[header, &mine, common]);
            assert_eq!(single.len(), size);
            let MlsMessageBodyIn::Welcome(one) = MlsMessageIn::tls_deserialize_exact(&single)
                .unwrap()
                .extract()
            else {
                panic!()
            };
            assert_eq!(one.secrets().len(), 1);
            let mut receiver =
                StagedWelcome::new_from_welcome(&x.provider, cfg.join_config(), one, None)
                    .unwrap()
                    .into_group(&x.provider)
                    .unwrap();
            assert_eq!(receiver.members().count(), n);
            assert_eq!(
                receiver.epoch_authenticator().as_slice(),
                ag.epoch_authenticator().as_slice()
            );
            deliver(&x.provider, &mut receiver, &msg, text);
            seen += 1;
        }
    }
    assert_eq!(seen, n - 1);
    assert_eq!(per.len(), n - 1);
    let shared = total - (n - 2) * common.len();
    assert!(shared + commit.tls_serialized_len() < 256 * 1024 * 1024);
    assert!(total > 256 * 1024 * 1024);
    println!("batch cs={} n={n} commit={} combined={} common={} min={} max={} out={} shared={} delivered={seen} payload={}",cs as u16,commit.tls_serialized_len(),raw.len(),common.len(),per.iter().min().unwrap(),per.iter().max().unwrap(),total,total-(n-2)*common.len(),msg.tls_serialized_len());
}
fn delayed(cs: Cs, when: &str) {
    use openmls_traits::random::OpenMlsRand;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    let mut participants = [generated(cs), generated(cs), generated(cs)];
    participants.sort_by(|x, y| x.e.cmp(&y.e));
    let [a, b, c] = &participants;
    let p = &a.provider;
    let policy = cat(&[
        &[2, 2, 1],
        &p.rand().random_vec(32).unwrap(),
        &[1],
        &a.e[..48],
    ]);
    let id = hash(&cat(&[&d("mls-group"), &policy]));
    let cfg = config(cs, 1);
    let mut ag = MlsGroup::new_with_group_id(
        p,
        &a.leaf.signer(p.crypto()),
        &cfg,
        GroupId::from_slice(&id),
        a.cred.clone(),
    )
    .unwrap();
    let agreed = |kind: u8, base: &[u8], target: &Enrollee, roster: &[u8]| {
        let offer = cat(&[
            &[2, kind],
            &p.rand().random_vec(32).unwrap(),
            &(policy.len() as u16).to_be_bytes(),
            &policy,
            base,
            &[1],
            &a.e,
            &a.e,
            &target.e,
            roster,
        ]);
        binding(&offer)
    };
    let start = agreed(1, &[0; 56], b, &cat(&[&[0, 2], &a.e, &b.e]));
    let lt = Lifetime::new(4);
    let bk = kp_at(&b.provider, cs, &b.leaf, b.cred.clone(), start, lt);
    ag.set_aad(vec![2, 3]);
    let (_, w, gi) = ag
        .add_members(p, &a.leaf.signer(p.crypto()), &[bk])
        .unwrap();
    ag.merge_pending_commit(p).unwrap();
    let mut bg = join(&b.provider, &cfg, &w);
    let mut point = cat(&[
        &1u64.to_be_bytes(),
        gi.unwrap().group_context().confirmed_transcript_hash(),
    ]);
    let refresh = |bg: &mut MlsGroup, ag: &mut MlsGroup| {
        bg.set_aad(vec![2, 5]);
        let (r, none, _) = bg
            .self_update(
                &b.provider,
                &b.leaf.signer(b.provider.crypto()),
                LeafNodeParameters::default(),
            )
            .unwrap()
            .into_messages();
        assert!(none.is_none());
        let staged = bg.pending_commit().unwrap();
        assert!(staged.update_path_leaf_node().is_some());
        assert!(staged.queued_proposals().next().is_none());
        let next = cat(&[
            &staged.group_context().epoch().as_u64().to_be_bytes(),
            staged.group_context().confirmed_transcript_hash(),
        ]);
        bg.merge_pending_commit(&b.provider).unwrap();
        step(p, ag, &r);
        assert_eq!(
            bg.epoch_authenticator().as_slice(),
            ag.epoch_authenticator().as_slice()
        );
        next
    };
    if when == "early" {
        point = refresh(&mut bg, &mut ag);
    }
    let end = UNIX_EPOCH + Duration::from_secs(lt.not_after() + 1);
    if when != "control" {
        if let Ok(dur) = end.duration_since(SystemTime::now()) {
            std::thread::sleep(dur);
        }
        assert!(lt.validate().is_err());
    } else {
        assert!(lt.validate().is_ok());
    }
    if when == "late" {
        point = refresh(&mut bg, &mut ag);
    }
    let text = &content();
    let msg = ag
        .create_message(p, &a.leaf.signer(p.crypto()), text)
        .unwrap();
    deliver(&b.provider, &mut bg, &msg, text);
    let roster = cat(&[&[0, 3], &a.e, &b.e, &c.e]);
    let fresh = agreed(2, &point, c, &roster);
    let ck = kp(&c.provider, cs, &c.leaf, c.cred.clone(), fresh);
    ag.set_aad(vec![2, 3]);
    let (commit, late, _) = ag
        .add_members(p, &a.leaf.signer(p.crypto()), &[ck])
        .unwrap();
    ag.merge_pending_commit(p).unwrap();
    step(&b.provider, &mut bg, &commit);
    assert_eq!(
        bg.epoch_authenticator().as_slice(),
        ag.epoch_authenticator().as_slice()
    );
    let MlsMessageBodyIn::Welcome(lw) =
        MlsMessageIn::tls_deserialize_exact(late.to_bytes().unwrap())
            .unwrap()
            .extract()
    else {
        panic!()
    };
    // The no-refresh control deliberately omits C2 preflight to reproduce
    // the provider outcome that makes the admission check necessary.
    let result = StagedWelcome::new_from_welcome(&c.provider, cfg.join_config(), lw, None);
    assert_eq!(result.is_err(), when == "no-refresh");
    match result {
        Ok(s) => {
            let cg = s.into_group(&c.provider).unwrap();
            assert_eq!(
                cg.epoch_authenticator().as_slice(),
                ag.epoch_authenticator().as_slice()
            );
            println!(
                "age cs={} case={when} established=ok add=ok new_welcome=ok",
                cs as u16
            );
        }
        Err(e) => {
            use openmls::treesync::errors::{LeafNodeValidationError, LifetimeError};
            assert!(matches!(
                &e,
                WelcomeError::PublicGroupError(CreationFromExternalError::LeafNodeValidation(
                    LeafNodeValidationError::Lifetime(LifetimeError::Expired { .. })
                ))
            ));
            println!(
                "age cs={} case={when} established=ok add=ok new_welcome={e:?}",
                cs as u16
            );
            // C's membership is installed in the tree but C has no working
            // group. Assume explicit confirmation of the current view and a
            // newly bound replacement after B refreshes. No application sends
            // while the handoff is unresolved.
            assert!(MlsGroup::load(c.provider.storage(), ag.group_id())
                .unwrap()
                .is_none());
            refresh(&mut bg, &mut ag);
            let (new_key, repair, welcome) = replace_leaf(&mut ag, a, c);
            step(&b.provider, &mut bg, &repair);
            let mut cg = join(&c.provider, &cfg, &welcome);
            for g in [&ag, &bg, &cg] {
                assert_eq!(g.members().count(), 3);
                assert_eq!(
                    g.epoch_authenticator().as_slice(),
                    ag.epoch_authenticator().as_slice()
                );
            }
            let msg = cg
                .create_message(&c.provider, &new_key.signer(c.provider.crypto()), text)
                .unwrap();
            deliver(p, &mut ag, &msg, text);
            deliver(&b.provider, &mut bg, &msg, text);
        }
    }
}
fn branch(cs: Cs) {
    use openmls_traits::random::OpenMlsRand;
    let mut parties: [_; 4] = std::array::from_fn(|_| generated(cs));
    parties.sort_by(|x, y| x.e.cmp(&y.e));
    let [a, b, c, dave] = &parties;
    let p = &a.provider;
    let q = &b.provider;
    let policy = cat(&[
        &[2, 2, 1],
        &p.rand().random_vec(32).unwrap(),
        &[2],
        &a.e[..48],
        &b.e[..48],
    ]);
    let id = hash(&cat(&[&d("mls-group"), &policy]));
    let gid = GroupId::from_slice(&id);
    let cfg = config(cs, 1);
    let mut ag = MlsGroup::new_with_group_id(
        p,
        &a.leaf.signer(p.crypto()),
        &cfg,
        gid.clone(),
        a.cred.clone(),
    )
    .unwrap();
    let roster = cat(&[&[0, 4], &a.e, &b.e, &c.e, &dave.e]);
    let list: Vec<_> = [b, c, dave]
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
                &roster,
            ]);
            kp(&x.provider, cs, &x.leaf, x.cred.clone(), binding(&offer))
        })
        .collect();
    ag.set_aad(vec![2, 3]);
    let (_, w, _) = ag
        .add_members(p, &a.leaf.signer(p.crypto()), &list)
        .unwrap();
    ag.merge_pending_commit(p).unwrap();
    let mut bg = join(q, &cfg, &w);
    let mut cg = join(&c.provider, &cfg, &w);
    let mut dg = join(&dave.provider, &cfg, &w);
    for g in [&bg, &cg, &dg] {
        assert_eq!(
            g.epoch_authenticator().as_slice(),
            ag.epoch_authenticator().as_slice()
        );
    }
    let bi = bg.own_leaf_index();
    let ci = cg.own_leaf_index();
    let di = dg.own_leaf_index();
    // Two administrators, each with permission at the same common point.
    // A expels C. B expels D. No app traffic before reconciliation.
    ag.set_aad(vec![2, 1]);
    bg.set_aad(vec![2, 1]);
    let anchor = Parent::from(&ag);
    let from_a = Capture::new(a.leaf.signer(p.crypto()), &anchor, ag.own_leaf_index());
    let from_b = Capture::new(b.leaf.signer(q.crypto()), &anchor, bi);
    let (ac, _, _) = ag.remove_members(p, &from_a, &[ci]).unwrap();
    let (bd, _, _) = bg.remove_members(q, &from_b, &[di]).unwrap();
    ag.merge_pending_commit(p).unwrap();
    bg.merge_pending_commit(q).unwrap();
    step(&c.provider, &mut cg, &bd);
    step(&dave.provider, &mut dg, &ac);
    assert_eq!(ag.epoch(), bg.epoch());
    assert_ne!(
        ag.epoch_authenticator().as_slice(),
        bg.epoch_authenticator().as_slice()
    );
    assert_eq!(
        cg.epoch_authenticator().as_slice(),
        bg.epoch_authenticator().as_slice()
    );
    assert_eq!(
        dg.epoch_authenticator().as_slice(),
        ag.epoch_authenticator().as_slice()
    );
    // The two signed actions are checked against the public parent and
    // local installations on each side. Carry B's decision onto A's path.
    let admins = [a.e.as_slice(), b.e.as_slice()];
    let (first, removed_a) = from_a.finish(&ag, &dg, admins);
    let (second, removed_b) = from_b.finish(&bg, &cg, admins);
    assert!(first < second);
    assert_eq!((removed_a, removed_b), (ci, di));
    ag.set_aad(vec![2, 1]);
    let (ad, _, _) = ag
        .remove_members(p, &a.leaf.signer(p.crypto()), &[removed_b])
        .unwrap();
    ag.merge_pending_commit(p).unwrap();
    step(&dave.provider, &mut dg, &ad);
    assert!(!dg.is_active());
    assert_eq!(ag.members().count(), 2);
    // Continuing B reserves an entirely fresh leaf on the same device grant.
    let (r, _, welcome) = replace_leaf(&mut ag, a, b);
    bg.delete(q.storage()).unwrap();
    drop(bg);
    assert!(MlsGroup::load(q.storage(), &gid).unwrap().is_none());
    let mut bnew = join(q, &cfg, &welcome);
    assert_eq!(
        ag.epoch_authenticator().as_slice(),
        bnew.epoch_authenticator().as_slice()
    );
    for g in [&ag, &bnew] {
        assert_eq!(g.group_id(), &gid);
        assert_eq!(g.epoch().as_u64(), 4);
        let mut actual: Vec<_> = g
            .members()
            .map(|m| m.credential.serialized_content()[50..146].to_vec())
            .collect();
        actual.sort();
        assert_eq!(actual, [a.e.clone(), b.e.clone()]);
    }
    let text = &content();
    let m = bnew.create_message(q, &r.signer(q.crypto()), text).unwrap();
    deliver(p, &mut ag, &m, text);
    let reply = ag
        .create_message(p, &a.leaf.signer(p.crypto()), text)
        .unwrap();
    deliver(q, &mut bnew, &reply, text);
    println!("split cs={} signed_removals=2 start=4 divergent_epoch=2 final_epoch=4 roster=A,B same_group=true fresh_leaf=true exchanged=both",cs as u16);
}

#[test]
fn two_removals_then_repair() {
    branch(C2);
}

#[test]
#[ignore = "real clock expiry cases"]
fn expired_leaves() {
    for case in ["control", "no-refresh", "early", "late"] {
        delayed(C2, case);
    }
}

#[test]
fn full_batch() {
    scale(C2, 256);
}
