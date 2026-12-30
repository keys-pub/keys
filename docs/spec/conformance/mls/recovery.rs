//! In-memory lifecycle checks with disposable participants. Only normal provider
//! operations. All proofs of local disposition and human decisions are inputs.
use super::*;
use openmls_traits::storage::StorageProvider as _;

#[test]
#[ignore = "uses a short real lifetime"]
fn old_closed_then_unused_package_expires_before_staging() {
    let all = parties::<2>();
    let [a, b] = &all;
    let (mut ag, mut bg, policy) = form_direct(&all);
    let (p, q) = (&a.provider, &b.provider);
    let _unavailable = path_only(&mut ag, a);
    assert_eq!(bg.epoch().as_u64(), 1);
    let index = bg.own_leaf_index();
    let nonce = q.rand().random_vec(32).unwrap();
    let (leaf, cred) = another_leaf(b);
    let lifetime = Lifetime::new(6);
    let offer = replacement_offer(&ag, &policy, &b.e, &nonce, &[&b.e]);
    let pkg = kp_at(q, C2, &leaf, cred, binding(&offer), lifetime);
    let package_ref = pkg.hash_ref(q.crypto()).unwrap();
    let (_, w) = stage(
        &mut ag,
        p,
        &a.leaf.signer(p.crypto()),
        Change::Repair(&[index], &[pkg], &policy),
    );
    ag.merge_pending_commit(p).unwrap();
    assert_eq!(ag.epoch().as_u64(), 3);
    let welcome = w.unwrap();
    let MlsMessageBodyIn::Welcome(w) =
        MlsMessageIn::tls_deserialize_exact(welcome.to_bytes().unwrap())
            .unwrap()
            .extract()
    else {
        panic!()
    };
    assert_eq!(w.secrets()[0].new_member(), package_ref);
    let end = UNIX_EPOCH + Duration::from_secs(lifetime.not_after());
    assert!(SystemTime::now() < end);
    // A and B checked this exact result and B closed the prior instance.
    // Simulate a shutdown before the first provider call consuming the Welcome.
    bg.delete(q.storage()).unwrap();
    drop(bg);
    if let Ok(span) = (end + Duration::from_secs(1)).duration_since(SystemTime::now()) {
        std::thread::sleep(span);
    }
    assert!(SystemTime::now() >= end);
    assert!(MlsGroup::load(q.storage(), ag.group_id())
        .unwrap()
        .is_none());
    let present = || -> bool {
        let result: Option<KeyPackageBundle> = q.storage().key_package(&package_ref).unwrap();
        result.is_some()
    };
    assert!(present());
    println!("Bob's old state closed. No installed group. Expired package still present and never staged. Alice at 3.");
    // Never try to consume an expired package.
    // Assume a durable cancellation record, confirmed non-installation, a
    // comparison of the exact installed result and a new review of both peers.
    q.storage().delete_key_package(&package_ref).unwrap();
    assert!(!present());
    let old_public = leaf.public().to_vec();
    SignatureKeyPair::delete(q.storage(), &old_public, C2.signature_algorithm()).unwrap();
    drop(leaf);
    assert!(SignatureKeyPair::read(q.storage(), &old_public, C2.signature_algorithm()).is_none());
    let (key, _, fresh) = replace_leaf(&mut ag, a, b, &policy);
    assert_ne!(key.public(), old_public);
    let MlsMessageBodyIn::Welcome(new) =
        MlsMessageIn::tls_deserialize_exact(fresh.to_bytes().unwrap())
            .unwrap()
            .extract()
    else {
        panic!()
    };
    assert_ne!(new.secrets()[0].new_member(), package_ref);
    let mut joined = join(q, &config(C2, 0), &fresh);
    delivery::equal(&ag, &joined);
    assert_eq!(ag.epoch().as_u64(), 4);
    let data = content();
    let msg = joined
        .create_message(q, &key.signer(q.crypto()), &data)
        .unwrap();
    deliver(p, &mut ag, &msg, &data);
    println!("Fresh approval, package and leaf. Original group at 4. Bob delivered to Alice.");
}

#[test]
fn a_local_unsent_refresh_can_yield_to_an_installed_refresh() {
    let all = parties::<2>();
    let [a, b] = &all;
    let (mut ag, mut bg, _) = form_direct(&all);
    let (p, q) = (&a.provider, &b.provider);
    assert!(a.e < b.e);
    let (_never_handed_off, _) = stage(&mut ag, p, &a.leaf.signer(p.crypto()), Change::Refresh);
    let (other, _) = stage(&mut bg, q, &b.leaf.signer(q.crypto()), Change::Refresh);
    bg.merge_pending_commit(q).unwrap();
    assert_eq!(bg.epoch().as_u64(), 2);
    assert!(ag.pending_commit().is_some());
    // Only a private, provably unsent local maintenance operation is dropped.
    // No one signs twice for the same parent. No installation is undone.
    step(p, &mut ag, &other);
    assert!(ag.pending_commit().is_none());
    delivery::equal(&ag, &bg);
    let data = content();
    let m = ag
        .create_message(p, &a.leaf.signer(p.crypto()), &data)
        .unwrap();
    deliver(q, &mut bg, &m, &data);
    println!("Unsent local Refresh ranked first. Accepted the other installed Refresh with no fork, no package, both at 2. Alice delivered to Bob.");
}

fn direct_add(
    group: &mut MlsGroup,
    a: &Enrollee,
    x: &Enrollee,
    policy: &[u8],
    lifetime: Option<Lifetime>,
) -> (MlsMessageOut, MlsMessageOut, KeyPackageRef) {
    let p = &a.provider;
    let m: Vec<_> = group.members().collect();
    let mut r: Vec<_> = m
        .iter()
        .map(|m| &m.credential.serialized_content()[50..146])
        .collect();
    r.push(x.e.as_slice());
    r.sort();
    let founding = group.epoch().as_u64() == 0;
    let base = if founding { vec![0; 56] } else { point(group) };
    let offer = cat(&[
        &[2, if founding { 0 } else { 3 }],
        &p.rand().random_vec(32).unwrap(),
        &(policy.len() as u16).to_be_bytes(),
        policy,
        &base,
        &[0],
        &a.e,
        &a.e,
        &x.e,
        &encode_set(&r),
    ]);
    let pkg = match lifetime {
        Some(life) => kp_at(
            &x.provider,
            C2,
            &x.leaf,
            x.cred.clone(),
            binding(&offer),
            life,
        ),
        None => kp(&x.provider, C2, &x.leaf, x.cred.clone(), binding(&offer)),
    };
    let package_ref = pkg.hash_ref(x.provider.crypto()).unwrap();
    let (ct, wel) = stage(group, p, &a.leaf.signer(p.crypto()), Change::Admit(&[pkg]));
    group.merge_pending_commit(p).unwrap();
    (ct, wel.unwrap(), package_ref)
}

#[test]
#[ignore = "requires real time to pass"]
fn paused_direct_can_repair_same_founder_then_readmit_the_other() {
    let mut alice = issuer();
    let mut bob = issuer();
    let a = alice(None);
    let phone = alice(None);
    let b = bob(None);
    assert_eq!(a.e[..48], phone.e[..48]);
    assert_ne!(a.e[48..], phone.e[48..]);
    let p = &a.provider;
    let mut admins = [&a.e[..48], &b.e[..48]];
    admins.sort();
    let policy = cat(&[
        &[2, 3, 0],
        &p.rand().random_vec(32).unwrap(),
        &[2],
        admins[0],
        admins[1],
    ]);
    let mut ag = new_group(&a, &policy, 0);
    let cfg = config(C2, 0);
    let gid = ag.group_id().clone();
    let (_, wb, _) = direct_add(&mut ag, &a, &b, &policy, None);
    let mut bg = join(&b.provider, &cfg, &wb);
    delivery::equal(&ag, &bg);
    let bi = bg.own_leaf_index();
    let lifetime = Lifetime::new(6);
    let (ct, wp, old) = direct_add(&mut ag, &a, &phone, &policy, Some(lifetime));
    step(&b.provider, &mut bg, &ct);
    delivery::equal(&ag, &bg);
    // Phone's approved Add was installed. Its first Welcome never arrived.
    drop(wp);
    let end = UNIX_EPOCH + Duration::from_secs(lifetime.not_after());
    assert!(SystemTime::now() < end);
    drop(bg);
    let fresh_b = bob(Some(&b.e[48..]));
    assert_eq!(b.e[..48], fresh_b.e[..48]);
    assert_ne!(b.e[48..], fresh_b.e[48..]);
    drop(b);
    let (_, none) = stage(&mut ag, p, &a.leaf.signer(p.crypto()), Change::Prune(&[bi]));
    assert!(none.is_none());
    ag.merge_pending_commit(p).unwrap();
    assert_eq!(ag.epoch().as_u64(), 3);
    assert_eq!(ag.members().count(), 2);
    assert!(ag
        .members()
        .all(|m| m.credential.serialized_content()[50..98] == a.e[..48]));
    if let Ok(span) = (end + Duration::from_secs(1)).duration_since(SystemTime::now()) {
        std::thread::sleep(span);
    }
    assert!(SystemTime::now() >= end);
    // No content. The old lifetime blocks admitting the other founder.
    // Assume verified first-admission evidence and explicit paired review of
    // both continuing devices. Retire the unused package without opening it.
    let q = &phone.provider;
    assert!(MlsGroup::load(q.storage(), &gid).unwrap().is_none());
    let bundle: Option<KeyPackageBundle> = q.storage().key_package(&old).unwrap();
    assert!(bundle.is_some());
    drop(bundle);
    q.storage().delete_key_package(&old).unwrap();
    SignatureKeyPair::delete(q.storage(), phone.leaf.public(), C2.signature_algorithm()).unwrap();
    let (phone_key, _, fresh) = replace_leaf(&mut ag, &a, &phone, &policy);
    assert_ne!(phone_key.public(), phone.leaf.public());
    let mut pg = join(q, &cfg, &fresh);
    delivery::equal(&ag, &pg);
    assert_eq!(ag.epoch().as_u64(), 4);
    assert_eq!(ag.members().count(), 2);
    assert!(ag
        .members()
        .all(|m| m.credential.serialized_content()[50..98] == a.e[..48]));
    // Still no content. Apply independent review of Bob's fresh grant first.
    let (ct, wb2, _) = direct_add(&mut ag, &a, &fresh_b, &policy, None);
    step(q, &mut pg, &ct);
    let mut returned = join(&fresh_b.provider, &cfg, &wb2);
    delivery::equal(&ag, &pg);
    delivery::equal(&ag, &returned);
    assert_eq!(ag.group_id(), &gid);
    assert_eq!(ag.epoch().as_u64(), 5);
    assert_eq!(ag.members().count(), 3);
    let msg = content();
    let packet = pg
        .create_message(q, &phone_key.signer(q.crypto()), &msg)
        .unwrap();
    deliver(p, &mut ag, &packet, &msg);
    deliver(&fresh_b.provider, &mut returned, &packet, &msg);
    println!("Direct, same ID. A + B at 1, add phone at 2, Prune lost B at 3, repair expired phone at 4, admit replacement B at 5. Three clients agree. Content only at 5.");
}
