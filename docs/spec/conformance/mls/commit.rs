//! C2 fixture adapter. Inputs are approved by the application under a
//! single-writer lock. No candidate is installed or sent by this function.
use super::*;
use openmls::ciphersuite::hash_ref::ProposalRef;
use openmls_traits::signatures::Signer;
use std::collections::BTreeSet;

pub(super) enum Change<'a> {
    Evict(&'a [LeafNodeIndex]),
    Prune(&'a [LeafNodeIndex]),
    Admit(&'a [KeyPackage]),
    Expand(&'a ProposalRef, &'a KeyPackage),
    Refresh,
    Repair(&'a [LeafNodeIndex], &'a [KeyPackage], &'a [u8]),
}

fn target(k: &KeyPackage) -> &[u8] {
    &k.leaf_node().credential().serialized_content()[50..146]
}
fn approved(k: &KeyPackage) -> &[u8] {
    let ext = &k.extensions().unknown(0xf102).unwrap().0;
    assert_eq!(ext.len(), 82);
    assert_eq!(ext[0], 2);
    ext
}

pub(super) fn stage(
    group: &mut MlsGroup,
    provider: &Libcrux,
    signer: &impl Signer,
    change: Change<'_>,
) -> (MlsMessageOut, Option<MlsMessageOut>) {
    use Change::*;
    assert!(group.pending_commit().is_none());
    let (code, removed, added, reference): (
        u8,
        &[LeafNodeIndex],
        &[KeyPackage],
        Option<&ProposalRef>,
    ) = match change {
        Evict(r) => (1, r, &[], None),
        Prune(r) => (2, r, &[], None),
        Admit(a) => (3, &[], a, None),
        Expand(r, k) => (4, &[], std::slice::from_ref(k), Some(r)),
        Refresh => (5, &[], &[], None),
        Repair(r, a, _) => (6, r, a, None),
    };
    let mut extensions = group.extensions().clone();
    let own = group.own_leaf_index();
    let members: Vec<_> = group.members().collect();
    let endpoint = |idx| {
        &members
            .iter()
            .find(|m| m.index == idx)
            .unwrap()
            .credential
            .serialized_content()[50..146]
    };
    assert_eq!(removed.is_empty(), !matches!(code, 1 | 2 | 6));
    assert_eq!(added.is_empty(), !matches!(code, 3 | 4 | 6));
    assert!(removed.is_sorted_by(|a, b| a.u32() < b.u32()) && !removed.contains(&own));
    let old: BTreeSet<_> = removed.iter().map(|i| endpoint(*i)).collect();
    let new: BTreeSet<_> = added.iter().map(target).collect();
    assert_eq!(old.len(), removed.len());
    assert_eq!(new.len(), added.len());
    assert!(added.is_sorted_by(|a, b| target(a) < target(b)));
    let mut nonces = BTreeSet::new();
    for pkg in added {
        let binding = approved(pkg);
        assert!(nonces.insert(&binding[2..34]));
        assert!(matches!((code, binding[1]), (3, 0..=3) | (4, 4) | (6, 5)));
    }
    if code == 6 {
        assert_eq!(old, new);
        let Repair(_, _, policy) = change else {
            unreachable!()
        };
        let targets = old.iter().copied().collect::<Vec<_>>();
        for k in added {
            let ext = approved(k);
            assert_eq!(
                ext,
                binding(&replacement_offer(
                    group,
                    policy,
                    target(k),
                    &ext[2..34],
                    &targets
                ))
            );
        }
    } else {
        assert!(members.iter().all(|m| !new.contains(endpoint(m.index))));
    }
    if code == 1 {
        for e in &old {
            assert_ne!(e[..48], endpoint(own)[..48]);
            assert!(members
                .iter()
                .all(|m| endpoint(m.index)[..48] != e[..48] || old.contains(endpoint(m.index))));
        }
    }
    if let Some(r) = reference {
        assert!(group
            .pending_proposals()
            .all(|q| q.proposal_or_ref_type() == ProposalOrRefType::Reference));
        let queued = group
            .pending_proposals()
            .find(|q| q.proposal_reference_ref() == r)
            .unwrap();
        let Sender::Member(proposer) = queued.sender() else {
            panic!()
        };
        assert_ne!(endpoint(*proposer)[..48], endpoint(own)[..48]);
        assert!(matches!(queued.proposal(),Proposal::Add(a) if a.key_package()==&added[0]));
        assert_eq!(extensions.unknown(0xf101).unwrap().0, [2, 0]);
        extensions
            .add_or_replace(Extension::Unknown(0xf101, UnknownExtension(vec![2, 1])))
            .unwrap();
    }
    group.set_aad(vec![2, code]);
    // Only Expand reads the queue. Explicitly select its one exact reference.
    let builder = group
        .commit_builder()
        .force_self_update(true)
        .consume_proposal_store(reference.is_some())
        .propose_removals(removed.iter().copied());
    let builder = if reference.is_some() {
        builder
            .propose_group_context_extensions(extensions.clone())
            .unwrap()
    } else {
        builder.propose_adds(added.iter().cloned())
    };
    let (msg, wel, _) = builder
        .load_psks(provider.storage())
        .unwrap()
        .build(provider.rand(), provider.crypto(), signer, |q| {
            match q.proposal_or_ref_type() {
                ProposalOrRefType::Reference => Some(q.proposal_reference_ref()) == reference,
                ProposalOrRefType::Proposal => true,
            }
        })
        .unwrap()
        .stage_commit(provider)
        .unwrap()
        .into_messages();
    // No retry-by-resigning. A mismatch aborts the fixture before merge.
    let staged = group.pending_commit().unwrap();
    let path = staged.update_path_leaf_node().unwrap();
    let actor = members.iter().find(|m| m.index == own).unwrap();
    assert_eq!(path.credential(), &actor.credential);
    assert_eq!(
        path.signature_key().as_slice(),
        actor.signature_key.as_slice()
    );
    assert_eq!(staged.group_context().group_id(), group.group_id());
    assert_eq!(
        staged.group_context().epoch().as_u64(),
        group.epoch().as_u64() + 1
    );
    assert_eq!(staged.group_context().extensions(), &extensions);
    let q: Vec<_> = staged.queued_proposals().collect();
    assert_eq!(
        q.len(),
        removed.len() + added.len() + usize::from(reference.is_some())
    );
    if let Some(r) = reference {
        assert_eq!(q[0].proposal_or_ref_type(), ProposalOrRefType::Reference);
        assert_eq!(q[0].proposal_reference_ref(), r);
        assert_eq!(q[1].proposal_or_ref_type(), ProposalOrRefType::Proposal);
        assert!(
            matches!(q[1].proposal(),Proposal::GroupContextExtensions(e) if e.extensions()==&extensions)
        );
    } else {
        assert!(q
            .iter()
            .all(|p| p.proposal_or_ref_type() == ProposalOrRefType::Proposal));
    }
    assert_eq!(staged.add_proposals().count(), added.len());
    assert!(staged
        .add_proposals()
        .zip(added)
        .all(|(p, k)| p.add_proposal().key_package() == k));
    assert!(staged
        .remove_proposals()
        .map(|p| p.remove_proposal().removed())
        .eq(removed.iter().copied()));
    assert_eq!(wel.is_some(), !added.is_empty());
    if let Some(w) = &wel {
        let MlsMessageBodyIn::Welcome(slots) =
            MlsMessageIn::tls_deserialize_exact(w.to_bytes().unwrap())
                .unwrap()
                .extract()
        else {
            panic!()
        };
        assert_eq!(slots.secrets().len(), added.len());
        for kp in added {
            let r = kp.hash_ref(provider.crypto()).unwrap();
            assert_eq!(
                slots
                    .secrets()
                    .iter()
                    .filter(|s| s.new_member() == r)
                    .count(),
                1
            );
        }
    }
    (msg, wel)
}
