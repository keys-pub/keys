//! Fresh, in-memory fixtures. These exercise a single pinned experimental MLS suite.
//! The policy models in the parent crate test the separate application decisions.
mod commit;
mod evidence;
mod lifecycle;
#[path = "../registry.rs"]
mod registry;
use commit::{stage, Change};
use evidence::{Capture, Parent};
use openmls::prelude::tls_codec::{Deserialize, Serialize};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_libcrux_crypto::Provider as Libcrux;
use sha2::{Digest, Sha384};
const EXT: [ExtensionType; 2] = [
    ExtensionType::Unknown(0xf101),
    ExtensionType::Unknown(0xf102),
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
        // The provider counts the just-consumed generation in its window.
        // Per-epoch aggregate caps and deadlines need application storage.
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(129, 128))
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
    assert_eq!(binding.len(), 82);
    let ext = 0xf102;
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
    assert_eq!(cs, C2);
    assert_eq!(cs.signature_algorithm(), SignatureScheme::MLDSA44);
    issuer()(None)
}

// Exercise real signatures on the owner history, padded snapshots and private
// device certificates. Full public replay and peer decisions live in the parent crate.
fn issuer() -> impl FnMut(Option<&[u8]>) -> Enrollee {
    let owner = Libcrux::default();
    let alg = SignatureScheme::MLDSA65;
    let (secret, pk) = owner.crypto().signature_key_gen(alg).unwrap();
    let id = hash(&cat(&[&d("identity"), &[3], &pk]));
    let check = move |domain: &str, unsigned: &[u8]| {
        let input = cat(&[&d(domain), unsigned]);
        let sig = owner.crypto().sign(alg, &input, &secret).unwrap();
        owner
            .crypto()
            .verify_signature(alg, &input, &pk, &sig)
            .unwrap();
        unsigned.len() + sig.len()
    };
    let mut previous = id.clone();
    let mut sequence = 0u64;
    let history_id = id.clone();
    let mut update = move |devices: &[(registry::Value, registry::Value)],
                           removed: Option<(registry::Value, registry::Value)>,
                           check: &dyn Fn(&str, &[u8]) -> usize| {
        sequence += 1;
        let context = cat(&[&history_id, &[3], &sequence.to_be_bytes(), &previous]);
        let snapshot = registry::build(&context, devices).unwrap();
        let op = if sequence == 1 { 1 } else { 11 };
        let event = cat(&[&context, &[op], &snapshot]);
        assert_eq!(check("history", &event), 3831);
        previous = hash(&cat(&[&d("head"), &event]));
        for (g, v) in devices {
            assert!(registry::contains(&context, &snapshot, g, v));
        }
        if let Some((g, v)) = removed {
            assert!(!registry::contains(&context, &snapshot, &g, &v));
        }
    };
    update(&[], None, &check);
    let mut active: Vec<(registry::Value, registry::Value)> = Vec::new();
    move |withdraw: Option<&[u8]>| {
        let removed = withdraw.map(|g| {
            let index = active.iter().position(|(grant, _)| grant == g).unwrap();
            active.remove(index)
        });
        let provider = Libcrux::default();
        let x = provider.crypto();
        let (device_secret, device_public) = x.signature_key_gen(alg).unwrap();
        let v: registry::Value = provider.rand().random_vec(48).unwrap().try_into().unwrap();
        let cert = cat(&[&id, &[3, 1, 2], &device_public, &v]);
        assert_eq!(check("permission", &cert), 5360);
        let grant = hash(&cat(&[&d("grant"), &cert]));
        active.push((grant.as_slice().try_into().unwrap(), v));
        update(&active, removed, &check);
        let e = cat(&[&id, &grant]);
        let leaf = SignatureKeyPair::generate(x, C2.signature_algorithm()).unwrap();
        leaf.store(provider.storage()).unwrap();
        let k = hash(&cat(&[&d("signer"), &[3], &device_public]));
        let prefix = cat(&[&k, &[2, 3], &e, &hash(leaf.public())]);
        let input = cat(&[&d("mls-leaf"), &prefix]);
        let sig = x.sign(alg, &input, &device_secret).unwrap();
        x.verify_signature(alg, &input, &device_public, &sig)
            .unwrap();
        assert_eq!(prefix.len() + sig.len(), 3503);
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
    }
}

// The policy tests cover consent. These constructors use the same offer
// shape for every recovery reason under an already checked parent.
fn point(g: &MlsGroup) -> Vec<u8> {
    cat(&[
        &g.epoch().as_u64().to_be_bytes(),
        g.public_group().group_context().confirmed_transcript_hash(),
    ])
}
fn encode_set(es: &[&[u8]]) -> Vec<u8> {
    assert!(
        (1..=256).contains(&es.len())
            && es.iter().all(|e| e.len() == 96)
            && es.is_sorted_by(|a, b| a < b)
    );
    cat(&[&(es.len() as u16).to_be_bytes(), &es.concat()])
}
fn replacement_offer(
    g: &MlsGroup,
    policy: &[u8],
    target: &[u8],
    nonce: &[u8],
    targets: &[&[u8]],
) -> Vec<u8> {
    assert_eq!(nonce.len(), 32);
    assert_eq!(
        g.group_id().as_slice(),
        hash(&cat(&[&d("mls-group"), policy]))
    );
    let members: Vec<_> = g.members().collect();
    let mut all: Vec<_> = members
        .iter()
        .map(|m| &m.credential.serialized_content()[50..146])
        .collect();
    all.sort();
    let me = members
        .iter()
        .find(|m| m.index == g.own_leaf_index())
        .unwrap();
    let sponsor = &me.credential.serialized_content()[50..146];
    assert!(
        targets.contains(&target)
            && !targets.contains(&sponsor)
            && targets.iter().all(|t| all.contains(t))
    );
    cat(&[
        &[2, 5],
        nonce,
        &(policy.len() as u16).to_be_bytes(),
        policy,
        &point(g),
        &g.extensions().unknown(0xf101).unwrap().0[1..],
        sponsor,
        sponsor,
        target,
        &encode_set(&all),
        &encode_set(targets),
    ])
}
// A second conversation requires a distinct leaf even with the same grant.
fn another_leaf(who: &Enrollee) -> (SignatureKeyPair, CredentialWithKey) {
    let p = &who.provider;
    let keys = SignatureKeyPair::generate(p.crypto(), C2.signature_algorithm()).unwrap();
    assert_ne!(keys.public(), who.leaf.public());
    keys.store(p.storage()).unwrap();
    let k = hash(&cat(&[&d("signer"), &[3], &who.device_public]));
    let prefix = cat(&[&k, &[2, 3], &who.e, &hash(keys.public())]);
    let msg = cat(&[&d("mls-leaf"), &prefix]);
    let alg = SignatureScheme::MLDSA65;
    let sig = p.crypto().sign(alg, &msg, &who.device_secret).unwrap();
    p.crypto()
        .verify_signature(alg, &msg, &who.device_public, &sig)
        .unwrap();
    let cred = CredentialWithKey {
        credential: BasicCredential::new(cat(&[&prefix, &sig])).into(),
        signature_key: keys.public().into(),
    };
    (keys, cred)
}

fn replacement_package(
    ag: &MlsGroup,
    b: &Enrollee,
    policy: &[u8],
    targets: &[&[u8]],
) -> (LeafNodeIndex, SignatureKeyPair, KeyPackage) {
    use openmls_traits::random::OpenMlsRand;
    let q = &b.provider;
    let cs = ag.ciphersuite();
    let bi = ag
        .members()
        .find(|m| m.credential.serialized_content()[50..146] == b.e)
        .unwrap()
        .index;
    let (r, cred) = another_leaf(b);
    let nonce = q.rand().random_vec(32).unwrap();
    let rep = binding(&replacement_offer(ag, policy, &b.e, &nonce, targets));
    if targets.len() > 1 {
        assert_ne!(
            rep,
            binding(&replacement_offer(ag, policy, &b.e, &nonce, &[&b.e]))
        );
    }
    let pkg = kp(q, cs, &r, cred, rep);
    (bi, r, pkg)
}
fn replace_leaf(
    ag: &mut MlsGroup,
    a: &Enrollee,
    b: &Enrollee,
    policy: &[u8],
) -> (SignatureKeyPair, MlsMessageOut, MlsMessageOut) {
    let p = &a.provider;
    let (bi, r, pkg) = replacement_package(ag, b, policy, &[&b.e]);
    let (ct, w) = stage(
        ag,
        p,
        &a.leaf.signer(p.crypto()),
        Change::Repair(&[bi], &[pkg], policy),
    );
    ag.merge_pending_commit(p).unwrap();
    (r, ct, w.unwrap())
}

fn scale(cs: Cs, n: usize) {
    use openmls_traits::random::OpenMlsRand;
    let mut all: Vec<Enrollee> = (0..n).map(|_| generated(cs)).collect();
    all.sort_by(|x, y| x.e.cmp(&y.e));
    let a = &all[0];
    let p = &a.provider;
    let policy = cat(&[
        &[2, 3, 1],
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
    let (commit, w) = stage(&mut ag, p, &a.leaf.signer(p.crypto()), Change::Admit(&list));
    let w = w.unwrap();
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
        &[2, 3, 1],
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
    let (_, w) = stage(&mut ag, p, &a.leaf.signer(p.crypto()), Change::Admit(&[bk]));
    let w = w.unwrap();
    ag.merge_pending_commit(p).unwrap();
    let mut bg = join(&b.provider, &cfg, &w);
    let mut point = cat(&[
        &1u64.to_be_bytes(),
        ag.public_group()
            .group_context()
            .confirmed_transcript_hash(),
    ]);
    let refresh = |bg: &mut MlsGroup, ag: &mut MlsGroup| {
        let (r, none) = stage(
            bg,
            &b.provider,
            &b.leaf.signer(b.provider.crypto()),
            Change::Refresh,
        );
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
    let (commit, late) = stage(&mut ag, p, &a.leaf.signer(p.crypto()), Change::Admit(&[ck]));
    let late = late.unwrap();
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
            let (new_key, repair, welcome) = replace_leaf(&mut ag, a, c, &policy);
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
        &[2, 3, 1],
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
    let (_, w) = stage(&mut ag, p, &a.leaf.signer(p.crypto()), Change::Admit(&list));
    let w = w.unwrap();
    ag.merge_pending_commit(p).unwrap();
    let receive = |x: &Enrollee, k: &KeyPackage| {
        StagedWelcome::new_from_welcome(
            &x.provider,
            cfg.join_config(),
            lifecycle::single(&w, k, a),
            None,
        )
        .unwrap()
        .into_group(&x.provider)
        .unwrap()
    };
    let mut bg = receive(b, &list[0]);
    let mut cg = receive(c, &list[1]);
    let mut dg = receive(dave, &list[2]);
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
    let anchor = Parent::from(&ag);
    let from_a = Capture::new(a.leaf.signer(p.crypto()), &anchor, ag.own_leaf_index());
    let from_b = Capture::new(b.leaf.signer(q.crypto()), &anchor, bi);
    let (ac, _) = stage(&mut ag, p, &from_a, Change::Evict(&[ci]));
    let (bd, _) = stage(&mut bg, q, &from_b, Change::Evict(&[di]));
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
    let (first, removed_a) = from_a.finish(&ag, &dg, admins, None);
    let (second, removed_b) = from_b.finish(&bg, &cg, admins, Some(point(&ag).try_into().unwrap()));
    assert!(first < second);
    assert_eq!(removed_a, [ci]);
    assert_eq!(removed_b, [di]);
    let (ad, _) = stage(
        &mut ag,
        p,
        &a.leaf.signer(p.crypto()),
        Change::Evict(&removed_b),
    );
    ag.merge_pending_commit(p).unwrap();
    step(&dave.provider, &mut dg, &ad);
    assert!(!dg.is_active());
    assert_eq!(ag.members().count(), 2);
    // Continuing B reserves an entirely fresh leaf on the same device grant.
    let (r, _, welcome) = replace_leaf(&mut ag, a, b, &policy);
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
