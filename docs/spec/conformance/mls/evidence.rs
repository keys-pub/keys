//! RFC 9420 §§6.1 and 8.2. Scope the test adapter to an outgoing Evict
//! with one or more inline Removes. The private message still goes through normal MLS
//! processing on a second device. No application callback or secret export.
use super::*;
#[path = "../sync.rs"]
pub(super) mod wire;
use openmls_traits::signatures::{Signer, SignerError};
use std::cell::RefCell;

fn vector(bytes: &[u8]) -> Vec<u8> {
    VLBytes::from(bytes).tls_serialize_detached().unwrap()
}

fn tag(g: &MlsGroup) -> Vec<u8> {
    g.confirmation_tag().tls_serialize_detached().unwrap()
}

fn confirmed(g: &MlsGroup) -> &[u8] {
    g.public_group().group_context().confirmed_transcript_hash()
}

// Retained public parent at epoch 1. Each of these four test owners has one
// endpoint. Only A and B are administrators. Group setup checks those bindings.
pub(super) struct Parent {
    context: Vec<u8>,
    interim: Vec<u8>,
    gid: Vec<u8>,
    point: wire::Point,
    members: Vec<Member>,
}

impl Parent {
    pub(super) fn from(g: &MlsGroup) -> Self {
        assert_eq!(g.epoch().as_u64(), 1);
        assert_eq!(g.ciphersuite(), C2);
        Self {
            context: g
                .public_group()
                .group_context()
                .tls_serialize_detached()
                .unwrap(),
            interim: hash(&cat(&[confirmed(g), &tag(g)])),
            gid: g.group_id().as_slice().to_vec(),
            point: point(g).try_into().unwrap(),
            members: g.members().collect(),
        }
    }

    fn member(&self, index: u32) -> &Member {
        self.members
            .iter()
            .find(|m| m.index.u32() == index)
            .unwrap()
    }

    fn header(&self, author: u32) -> Vec<u8> {
        cat(&[
            &[0, 2],
            &vector(&self.gid),
            &1u64.to_be_bytes(),
            &[1],
            &author.to_be_bytes(),
            &vector(&[2, 1]),
            &[3],
        ])
    }
}

// The only call site is remove_members. Forward all signing to the real
// provider. Retain only this private Commit's authenticated public fields.
pub(super) struct Capture<'a, S> {
    signer: S,
    parent: &'a Parent,
    author: u32,
    pending: RefCell<Option<(Vec<u8>, Vec<u8>)>>,
}

const LABEL: &[u8] = b"MLS 1.0 FramedContentTBS";
impl<'a, S> Capture<'a, S> {
    pub(super) fn new(signer: S, parent: &'a Parent, author: LeafNodeIndex) -> Self {
        Self {
            signer,
            parent,
            author: author.u32(),
            pending: RefCell::new(None),
        }
    }
}

impl<S: Signer> Signer for Capture<'_, S> {
    fn signature_scheme(&self) -> SignatureScheme {
        self.signer.signature_scheme()
    }

    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        let signature = self.signer.sign(payload)?;
        if let Some(bytes) = payload.strip_prefix(vector(LABEL).as_slice()) {
            let tbs = VLBytes::tls_deserialize_exact(bytes).unwrap();
            assert_eq!(vector(tbs.as_slice()), bytes);
            let body = tbs
                .as_slice()
                .strip_prefix(&[0, 1])
                .unwrap()
                .strip_suffix(self.parent.context.as_slice())
                .unwrap();
            assert!(body.starts_with(&self.parent.header(self.author)));
            assert!(self
                .pending
                .replace(Some((body.to_vec(), signature.clone())))
                .is_none());
        }
        Ok(signature)
    }
}

impl<S> Capture<'_, S> {
    // Call after merge. The confirming device checks this same record against
    // its own independently installed result before relying on it.
    pub(super) fn finish(
        self,
        g: &MlsGroup,
        peer: &MlsGroup,
        admins: [&[u8]; 2],
        sync_tip: Option<wire::Point>,
    ) -> (Vec<u8>, Vec<LeafNodeIndex>) {
        let (body, signature) = self.pending.into_inner().unwrap();
        assert_eq!(signature.len(), 2420);
        let authenticated_input = cat(&[&body, &vector(&signature)]);
        let confirmation = tag(g);
        let record = cat(&[&authenticated_input, &confirmation]);
        let next = hash(&cat(&[&self.parent.interim, &authenticated_input]));
        for installed in [g, peer] {
            assert_eq!(installed.epoch().as_u64(), 2);
            assert_eq!(installed.group_id().as_slice(), self.parent.gid);
            assert_eq!(confirmed(installed), next);
            assert_eq!(tag(installed), confirmation);
            assert_eq!(record, cat(&[&authenticated_input, &tag(installed)]));
        }

        // Check the signed action using only the authenticated parent keys.
        // The tag is checked above, never supplied as part of the signature.
        let signer = self.parent.member(self.author);
        let endpoint = signer.credential.serialized_content()[50..146].to_vec();
        assert!(admins.contains(&endpoint.as_slice()));
        // The other path has the same established parent. Exchange this
        // authenticated sibling separately from its advertised tip.
        if let Some(tip) = sync_tip {
            let recovered = carry_side(
                self.parent,
                tip,
                &endpoint,
                &authenticated_input,
                &confirmation,
            );
            assert_eq!(recovered, record);
        }
        let message = cat(&[
            &vector(LABEL),
            &vector(&cat(&[&[0, 1], &body, &self.parent.context])),
        ]);
        let verifier = Libcrux::default();
        verifier
            .crypto()
            .verify_signature(
                SignatureScheme::MLDSA44,
                &message,
                &signer.signature_key,
                &signature,
            )
            .unwrap();
        let mut rest = body
            .strip_prefix(self.parent.header(self.author).as_slice())
            .unwrap();
        let proposals = VLBytes::tls_deserialize(&mut rest).unwrap();
        // Each inline Remove has ProposalOrRef type 1, proposal type 3
        // and the original u32 leaf index. Preserve authenticated order.
        assert_eq!(rest.first(), Some(&1)); // fresh path checked by both devices
        let mut indices = Vec::new();
        let mut owners = std::collections::BTreeSet::new();
        for entry in proposals.as_slice().chunks(7) {
            let idx =
                u32::from_be_bytes(entry.strip_prefix(&[1, 0, 3]).unwrap().try_into().unwrap());
            let removed = self.parent.member(idx);
            let owner = &removed.credential.serialized_content()[50..98];
            assert_ne!(&endpoint[..48], owner);
            owners.insert(owner);
            indices.push(removed.index);
        }
        assert!(!indices.is_empty() && indices.is_sorted_by(|a, b| a.u32() < b.u32()));
        for m in &self.parent.members {
            assert_eq!(
                indices.contains(&m.index),
                owners.contains(&m.credential.serialized_content()[50..98])
            );
        }
        let mut expected: Vec<_> = self
            .parent
            .members
            .iter()
            .filter(|m| !indices.contains(&m.index))
            .map(|m| m.credential.serialized_content())
            .collect();
        expected.sort();
        for installed in [g, peer] {
            let mut got: Vec<_> = installed
                .members()
                .map(|m| m.credential.serialized_content().to_vec())
                .collect();
            got.sort();
            assert_eq!(got, expected);
        }
        (endpoint, indices)
    }
}

// Exercise an equal-tip Heads -> Fetch -> Path exchange using actual
// AuthenticatedContent. Supply the exact record to the parent checks above.
// Both peers know the same anchor. The carrier and consent are test inputs.
fn carry_side(
    parent: &Parent,
    tip: wire::Point,
    author: &[u8],
    action: &[u8],
    tag: &[u8],
) -> Vec<u8> {
    let gid = parent.gid.as_slice().try_into().unwrap();
    let actor = author.try_into().unwrap();
    let reference = wire::reference(gid, &parent.point, actor, action).unwrap();
    let raw = VLBytes::tls_deserialize_exact(tag).unwrap();
    assert_eq!(raw.as_slice().len(), 48);
    let hints = wire::Inventory::from([(reference, raw.as_slice().try_into().unwrap())]);
    let heads = wire::advertise(&tip, &[parent.point, tip], &hints).unwrap();
    assert_eq!(heads.len(), 156);
    let (points, inventory) = wire::heads(&heads).unwrap();
    let query = wire::fetch(tip, &points, &inventory, &wire::Inventory::new()).unwrap();
    let (steps, mut missing) = wire::requested(&query, &points, &inventory).unwrap();
    assert_eq!(steps, 0);
    let encoded = cat(&[action, tag]);
    let path = cat(&[
        &[0, 0, 0, 1],
        &parent.point,
        &[0, 0],
        &(encoded.len() as u32).to_be_bytes(),
        &encoded,
    ]);
    let received = wire::path_data(&path, steps).unwrap();
    assert!(received.installed.is_empty());
    let [(anchor, record)] = received.sides.as_slice() else {
        panic!()
    };
    assert_eq!(anchor, &parent.point);
    assert!(record.proposal.is_none());
    let (signed, confirmation) = record.commit.split_at(action.len());
    let r = wire::reference(gid, anchor, actor, signed).unwrap();
    assert!(missing.remove(&r) && missing.is_empty());
    assert_eq!(vector(&inventory[&r]), confirmation);
    // Only after locally persisting the verified evidence, a second
    // comparison can finish without a second transfer.
    let again = wire::fetch(tip, &points, &inventory, &inventory).unwrap();
    assert_eq!(
        wire::requested(&again, &points, &inventory),
        Some((0, Default::default()))
    );
    record.commit.to_vec()
}
