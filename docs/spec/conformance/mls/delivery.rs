//! Real handshakes with temporary grants. Independent approvals, persistence
//! and transport authorization are fixture inputs.
use super::*;

fn slot(out: &MlsMessageOut) -> Welcome {
    let m = MlsMessageIn::tls_deserialize_exact(out.to_bytes().unwrap()).unwrap();
    let MlsMessageBodyIn::Welcome(w) = m.extract() else {
        panic!()
    };
    assert_eq!(w.secrets().len(), 1);
    w
}
pub(super) fn equal(a: &MlsGroup, b: &MlsGroup) {
    assert_eq!(a.group_id(), b.group_id());
    assert_eq!(point(a), point(b));
    assert_eq!(
        a.epoch_authenticator().as_slice(),
        b.epoch_authenticator().as_slice()
    );
}
fn pause(w: &MlsMessageOut, target: &Enrollee, group: &MlsGroup, kind: u8) {
    let q = &target.provider;
    let cfg = config(C2, kind);
    let begin = || StagedWelcome::new_from_welcome(q, cfg.join_config(), slot(w), None);
    let pending = begin().unwrap();
    drop(pending);
    assert!(MlsGroup::load(q.storage(), group.group_id())
        .unwrap()
        .is_none());
    assert!(matches!(begin(), Err(WelcomeError::NoMatchingKeyPackage)));
}
#[test]
fn interrupted_replacement_after_known_prefix() {
    let all = parties::<2>();
    let [a, b] = &all;
    let (mut ag, mut bg, policy) = form_direct(&all);
    // Only A advances and its cache is unavailable. Historical continuity,
    // offline comparison and both parties' approvals are fixture inputs.
    let _missing = path_only(&mut ag, a);
    let (bk, _, welcome) = replace_leaf(&mut ag, a, b, &policy);
    assert_eq!(ag.epoch().as_u64(), 3);
    assert_eq!(bg.epoch().as_u64(), 1);
    let q = &b.provider;
    bg.delete(q.storage()).unwrap();
    drop(bg);
    pause(&welcome, b, &ag, 0);
    assert_eq!(ag.members().count(), 2);
    println!("B had joined at 1. Sponsor installed replacement at 3. After interrupted staging B has no local group, retry has no matching package.");
    // Proposed recovery path. First resolve the exact installed result and
    // secure renewed independent approval. Use fresh keys. No secrets restored.
    let (next_key, _, next_welcome) = replace_leaf(&mut ag, a, b, &policy);
    assert_ne!(bk.public(), next_key.public());
    assert_ne!(
        slot(&welcome).secrets()[0].new_member(),
        slot(&next_welcome).secrets()[0].new_member()
    );
    let mut rejoined = join(q, &config(C2, 0), &next_welcome);
    equal(&ag, &rejoined);
    assert_eq!(ag.epoch().as_u64(), 4);
    let data = content();
    let msg = rejoined
        .create_message(q, &next_key.signer(q.crypto()), &data)
        .unwrap();
    deliver(&a.provider, &mut ag, &msg, &data);
    println!("Fresh second replacement: same direct group, new package and leaf, both at 4. Delivered B to A.");
}

#[test]
fn both_direct_members_stage_a_refresh_before_either_installs() {
    let all = parties::<2>();
    let [a, b] = &all;
    let (mut ag, mut bg, _) = form_direct(&all);
    let p = &a.provider;
    let q = &b.provider;
    let (left, _) = stage(&mut ag, p, &a.leaf.signer(p.crypto()), Change::Refresh);
    let (right, _) = stage(&mut bg, q, &b.leaf.signer(q.crypto()), Change::Refresh);
    assert!(a.e < b.e);
    let checked = ag.process_message(p, decode(&right)).unwrap();
    assert!(matches!(
        checked.into_content(),
        ProcessedMessageContent::StagedCommitMessage(_)
    ));
    let checked = bg.process_message(q, decode(&left)).unwrap();
    let ProcessedMessageContent::StagedCommitMessage(selected) = checked.into_content() else {
        panic!()
    };
    ag.merge_pending_commit(p).unwrap();
    bg.merge_staged_commit(q, *selected).unwrap();
    assert!(ag.pending_commit().is_none() && bg.pending_commit().is_none());
    equal(&ag, &bg);
    let data = content();
    let msg = bg
        .create_message(q, &b.leaf.signer(q.crypto()), &data)
        .unwrap();
    deliver(p, &mut ag, &msg, &data);
    println!("Both proposed. Both checked the peer's proposal-free Commit. Merged A once at 2, B delivered to A, no package or rejoin.");
}

#[test]
fn a_gap_of_128_survives_reload_but_129_requires_catch_up() {
    let all = parties::<2>();
    let [a, b] = &all;
    let (mut ag, mut bg, _) = form_direct(&all);
    let (p, q) = (&a.provider, &b.provider);
    for g in [&ag, &bg] {
        let limits = g.configuration().sender_ratchet_configuration();
        assert_eq!(limits.maximum_forward_distance(), 128);
        assert_eq!(limits.out_of_order_tolerance(), 129);
    }
    // The receiver's next expected generation is 0. Keep the first message
    // to check retention at the inclusive edge after accepting generation 128.
    let queue: Vec<_> = (0..=129)
        .map(|_| {
            let bytes = content();
            let msg = ag
                .create_message(p, &a.leaf.signer(p.crypto()), &bytes)
                .unwrap();
            (msg, bytes)
        })
        .collect();
    drop(bg);
    bg = MlsGroup::load(q.storage(), ag.group_id()).unwrap().unwrap();
    assert_eq!(
        bg.configuration()
            .sender_ratchet_configuration()
            .maximum_forward_distance(),
        128
    );
    assert!(bg.process_message(q, decode(&queue[129].0)).is_err());
    for i in [128, 0, 129, 127] {
        deliver(q, &mut bg, &queue[i].0, &queue[i].1);
    }
    assert!(bg.process_message(q, decode(&queue[0].0)).is_err());
}

#[test]
fn newer_member_can_sponsor_from_a_shared_point() {
    let members = parties::<3>();
    let [a, b, c] = &members;
    let (mut ag, mut bg, policy) = form_direct(&members);
    let first = point(&ag);
    let (reference, pkg) = propose_expansion(&members, &mut ag, &mut bg, &policy);
    let (admit, welcome) = stage(
        &mut bg,
        &b.provider,
        &b.leaf.signer(b.provider.crypto()),
        Change::Expand(&reference, &pkg),
    );
    bg.merge_pending_commit(&b.provider).unwrap();
    step(&a.provider, &mut ag, &admit);
    // No earlier private handshakes or membership journal given to C.
    let mut cg = join(&c.provider, &config(C2, 1), &welcome.unwrap());
    equal(&bg, &cg);
    assert_eq!(cg.epoch().as_u64(), 2);
    assert_ne!(point(&cg), first);
    let shared = point(&cg);
    let missed = path_only(&mut ag, a);
    step(&c.provider, &mut cg, &missed);
    equal(&ag, &cg);
    assert_eq!(shared, point(&bg));
    // Assume authenticated continuity from the checked common point at 2,
    // unavailability of replay, direct approvals and current credentials.
    // The shared interval starts at C's admission.
    let (new_key, commit, w) = replace_leaf(&mut cg, c, b, &policy);
    step(&a.provider, &mut ag, &commit);
    bg.delete(b.provider.storage()).unwrap();
    drop(bg);
    let mut next = join(&b.provider, &config(C2, 1), &w);
    equal(&ag, &next);
    equal(&cg, &next);
    assert_eq!(next.epoch().as_u64(), 4);
    assert_eq!(next.members().count(), 3);
    let text = content();
    let out = next
        .create_message(&b.provider, &new_key.signer(b.provider.crypto()), &text)
        .unwrap();
    deliver(&a.provider, &mut ag, &out, &text);
    deliver(&c.provider, &mut cg, &out, &text);
    println!("A and B direct at 1. C joined the expansion at 2. C sponsored B from that shared point after B missed 3. All active at 4, B delivered twice. No epoch-1 chat state was given to C.");
}

// One installed expulsion has a single signed action and two owner outcomes.
#[test]
fn one_installed_eviction_can_cover_two_owners() {
    two_removes(false);
}

#[test]
fn one_prune_can_remove_two_independently_withdrawn_devices() {
    // The private authority tests cover verification of each withdrawal.
    two_removes(true);
}

fn two_removes(prune: bool) {
    let members = parties::<4>();
    let [a, b, c, d] = &members;
    let p = &a.provider;
    let policy = cat(&[
        &[2, 3, 1],
        &p.rand().random_vec(32).unwrap(),
        &[2],
        &a.e[..48],
        &b.e[..48],
    ]);
    let cfg = config(C2, 1);
    let mut ag = new_group(a, &policy, 1);
    let list: Vec<_> = [b, c, d]
        .iter()
        .map(|e| {
            let offer = cat(&[
                &[2, 1],
                &p.rand().random_vec(32).unwrap(),
                &(policy.len() as u16).to_be_bytes(),
                &policy,
                &[0; 56],
                &[1],
                &a.e,
                &a.e,
                &e.e,
                &roster(&members),
            ]);
            kp(&e.provider, C2, &e.leaf, e.cred.clone(), binding(&offer))
        })
        .collect();
    let (_, wel) = stage(&mut ag, p, &a.leaf.signer(p.crypto()), Change::Admit(&list));
    ag.merge_pending_commit(p).unwrap();
    let welcome = wel.unwrap();
    let receive = |e: &Enrollee, i: usize| {
        StagedWelcome::new_from_welcome(
            &e.provider,
            cfg.join_config(),
            single(&welcome, &list[i], a),
            None,
        )
        .unwrap()
        .into_group(&e.provider)
        .unwrap()
    };
    let mut bg = receive(b, 0);
    let mut cg = receive(c, 1);
    let mut dg = receive(d, 2);
    for group in [&bg, &cg, &dg] {
        equal(&ag, group);
    }
    let mut before = [cg.own_leaf_index(), dg.own_leaf_index()];
    before.sort_by_key(|i| i.u32());
    let anchor = Parent::from(&ag);
    // Only Evict yields a transferable MLS expulsion proof. A Prune
    // is justified by the separate registry removal or private withdrawal.
    let evidence =
        (!prune).then(|| Capture::new(a.leaf.signer(p.crypto()), &anchor, ag.own_leaf_index()));
    let (out, no_welcome) = if let Some(signer) = &evidence {
        stage(&mut ag, p, signer, Change::Evict(&before))
    } else {
        stage(
            &mut ag,
            p,
            &a.leaf.signer(p.crypto()),
            Change::Prune(&before),
        )
    };
    assert!(no_welcome.is_none());
    let pending = ag.pending_commit().unwrap();
    assert_eq!(pending.remove_proposals().count(), 2);
    ag.merge_pending_commit(p).unwrap();
    step(&b.provider, &mut bg, &out);
    equal(&ag, &bg);
    assert_eq!(ag.epoch().as_u64(), 2);
    if let Some(signer) = evidence {
        let (_, targets) =
            signer.finish(&ag, &bg, [&a.e, &b.e], Some(point(&ag).try_into().unwrap()));
        assert_eq!(targets, before);
    }
    for (e, g) in [(c, &mut cg), (d, &mut dg)] {
        let r = g.process_message(&e.provider, decode(&out)).unwrap();
        let ProcessedMessageContent::StagedCommitMessage(sc) = r.into_content() else {
            panic!()
        };
        assert!(sc.self_removed());
        assert_eq!(sc.remove_proposals().count(), 2);
    }
    assert_eq!(bg.members().count(), 2);
    let text = content();
    let payload = ag
        .create_message(p, &a.leaf.signer(p.crypto()), &text)
        .unwrap();
    deliver(&b.provider, &mut bg, &payload, &text);
    println!("Two removals. Both affected members observed their own exclusion. The survivors agree at 2 and exchanged a message.");
}

// Supplied application decisions: an authenticated current direct route,
// approved endpoints, an exact expected offer and one active reservation.
// No consent, general MLS parser or persistent store is implemented here.
#[test]
fn one_acceptance_route_for_an_invitation_and_a_replacement() {
    let all = parties::<2>();
    let [a, b] = &all;
    let (mut carrier_a, mut carrier_b, _) = form_direct(&all);
    let (p, q) = (&a.provider, &b.provider);
    let policy = cat(&[
        &[2, 3, 0],
        &p.rand().random_vec(32).unwrap(),
        &[2],
        &a.e[..48],
        &b.e[..48],
    ]);
    let id = hash(&cat(&[&d("mls-group"), &policy]));
    let (alice, cred_a) = another_leaf(a);
    let (bob, cred_b) = another_leaf(b);
    let cfg = config(C2, 0);
    let mut ag = MlsGroup::new_with_group_id(
        p,
        &alice.signer(p.crypto()),
        &cfg,
        GroupId::from_slice(&id),
        cred_a,
    )
    .unwrap();
    assert_ne!(ag.group_id(), carrier_a.group_id());

    let mut accept = |offer: &[u8], pkg: KeyPackage| {
        let raw = pkg.tls_serialize_detached().unwrap();
        assert!((1..=65536).contains(&raw.len()));
        let frame = cat(&[
            &[2, 6],
            &q.rand().random_vec(32).unwrap(),
            &offer[2..34],
            &raw,
        ]);
        assert!(frame.len() <= 131072);
        let ct = carrier_b
            .create_message(q, &b.leaf.signer(q.crypto()), &frame)
            .unwrap();
        let msg = carrier_a.process_message(p, decode(&ct)).unwrap();
        assert_eq!(msg.aad(), &[] as &[u8]);
        assert_eq!(msg.sender(), &Sender::Member(carrier_b.own_leaf_index()));
        assert_eq!(msg.credential(), &b.cred.credential);
        let ProcessedMessageContent::ApplicationMessage(body) = msg.into_content() else {
            panic!()
        };
        let clear = body.into_bytes();
        assert_eq!(clear, frame);
        let (nonce, raw_package) = evidence::wire::acceptance(&clear).unwrap();
        assert_eq!(nonce, offer[2..34]);
        let received = KeyPackageIn::tls_deserialize_exact(raw_package)
            .unwrap()
            .validate(p.crypto(), ProtocolVersion::Mls10)
            .unwrap();
        assert_eq!(received, pkg);
        assert_eq!(
            received.extensions().unknown(0xf102).unwrap().0,
            binding(offer)
        );
        assert_eq!(
            &received.leaf_node().credential().serialized_content()[50..146],
            b.e
        );
        println!("Intent {:02}, raw package {} bytes, type 06 acceptance {} bytes. Same signed binding after separate MLS delivery.",offer[1],raw.len(),frame.len());
        received
    };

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
    let fresh = accept(&first, kp(q, C2, &bob, cred_b, binding(&first)));
    let (_, welcome) = stage(
        &mut ag,
        p,
        &alice.signer(p.crypto()),
        Change::Admit(&[fresh]),
    );
    ag.merge_pending_commit(p).unwrap();
    let mut bg = join(q, &cfg, &welcome.unwrap());
    equal(&ag, &bg);

    // A verified gap, explicit approvals and evidence reconciliation are inputs.
    let _ = stage(&mut ag, p, &alice.signer(p.crypto()), Change::Refresh);
    ag.merge_pending_commit(p).unwrap();
    let exchange = q.rand().random_vec(32).unwrap();
    let offer = replacement_offer(&ag, &policy, &b.e, &exchange, &[&b.e]);
    let (new_bob, new_cred) = another_leaf(b);
    assert_ne!(new_bob.public(), bob.public());
    let again = accept(&offer, kp(q, C2, &new_bob, new_cred, binding(&offer)));
    let (_, welcome) = stage(
        &mut ag,
        p,
        &alice.signer(p.crypto()),
        Change::Repair(&[bg.own_leaf_index()], &[again], &policy),
    );
    ag.merge_pending_commit(p).unwrap();
    bg.delete(q.storage()).unwrap();
    drop(bg);
    let mut new_bg = join(q, &cfg, &welcome.unwrap());
    equal(&ag, &new_bg);
    assert_eq!(ag.epoch().as_u64(), 3);
    equal(&carrier_a, &carrier_b);
    assert_eq!(carrier_a.epoch().as_u64(), 1);
    let data = content();
    let ct = new_bg
        .create_message(q, &new_bob.signer(q.crypto()), &data)
        .unwrap();
    deliver(p, &mut ag, &ct, &data);
    println!("Both operations installed. Carrier stayed at 1. Affected direct group reached 3 and delivered after replacement.");
}
