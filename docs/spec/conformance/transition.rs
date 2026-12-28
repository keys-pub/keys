//! Decisions after local user authentication and independent history checks.
//! This model has no policy messages, clock input or renewal mechanism.
use super::*;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Policy {
    revision: u64,
    blocked: bool,
}

impl Policy {
    // Only an authenticated local user action reaches this method.
    fn set_blocked(&mut self, blocked: bool) {
        if self.blocked == blocked {
            return;
        }
        let Some(next) = self.revision.checked_add(1) else {
            self.blocked = true;
            return;
        };
        self.revision = next;
        self.blocked = blocked;
    }

    fn permits(self, prepared: Self) -> bool {
        !self.blocked && self == prepared
    }
}

#[derive(Clone, Copy, Default)]
struct Profiles {
    source: Policy,
    target: Policy,
}

#[test]
fn blocking_one_profile_on_one_device_invalidates_its_pending_work() {
    let mut mac = Profiles::default();
    let other_mac = Profiles::default();
    let prepared = mac;
    assert!(mac.source.permits(prepared.source));
    HASH_UNAVAILABLE.set(true);
    mac.source.set_blocked(true);
    assert!(!mac.source.permits(prepared.source));
    assert!(!mac.source.permits(mac.source));
    assert!(mac.target.permits(prepared.target));
    assert!(other_mac.source.permits(other_mac.source));
    mac.source.set_blocked(false);
    assert!(!mac.source.permits(prepared.source));
    assert!(mac.source.permits(mac.source));
    HASH_UNAVAILABLE.set(false);
}

#[test]
fn exhausted_revisions_cannot_restore_an_approval() {
    let mut policy = Policy {
        revision: u64::MAX,
        blocked: false,
    };
    let old = policy;
    policy.set_blocked(true);
    policy.set_blocked(false);
    assert!(!policy.permits(old));
    assert!(!policy.permits(policy));
}

// Local records of the policy at each inherited move since the last
// independent comparison. No older reader or server is consulted.
fn continuity_intact(inherited: &[(u8, Policy)], local: &BTreeMap<u8, Policy>) -> bool {
    inherited.iter().all(|(profile, accepted)| {
        local
            .get(profile)
            .is_some_and(|current| current.permits(*accepted))
    })
}

#[test]
fn independent_verification_limits_the_scope_of_an_earlier_incident() {
    // The destination is separately allowed. Only its ancestry is in question.
    let first = (1, Policy::default());
    let second = (2, Policy::default());
    let mut local = BTreeMap::from([first, second]);
    let inherited = &[first, second];
    assert!(continuity_intact(inherited, &local));
    HASH_UNAVAILABLE.set(true);
    local.get_mut(&1).unwrap().set_blocked(true);
    assert!(!continuity_intact(inherited, &local));
    assert!(continuity_intact(&[second], &local)); // verified at 2
    local.get_mut(&1).unwrap().set_blocked(false);
    assert!(!continuity_intact(inherited, &local));
    local.remove(&2);
    assert!(!continuity_intact(&[second], &local));
    assert!(continuity_intact(&[], &local)); // verified at destination
    HASH_UNAVAILABLE.set(false);
}

// The installed reader supplies a verified, live candidate. The test profile
// uses the same field widths as v1 only for these examples.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Checkpoint {
    profile: u8,
    id: HashBytes,
    sequence: u64,
    head: HashBytes,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Contact {
    New,
    Local(Checkpoint),
    Public,
}

#[derive(Clone, Copy)]
struct Comparison {
    contact: Contact,
    // Obtained from the owner's trusted display independently of the bundle.
    displayed: Checkpoint,
    prepared: Profiles,
}

fn accept_offline(
    saved: Contact,
    candidate: Checkpoint,
    confirmed: Option<Comparison>,
    current: Profiles,
) -> bool {
    let Some(review) = confirmed else {
        return false;
    };
    if !matches!(candidate.profile, VERSION | TEST_PROFILE)
        || !current.target.permits(review.prepared.target)
        || candidate != review.displayed
        || saved != review.contact
    {
        return false;
    }
    match saved {
        Contact::New => true,
        // Bind the old entry, even when blocked. No trust is derived from it.
        Contact::Local(old) => {
            current.source == review.prepared.source && candidate.profile > old.profile
        }
        Contact::Public => false,
    }
}

// Only the two histories in the Swift local-contact fixture are recognized.
fn replay_local_example(bundle: &[u8]) -> Option<Checkpoint> {
    let keys = roots(56);
    let id = IdentityId(root_hash(&keys));
    let mut remaining = bundle.strip_prefix(descriptor(&keys).as_slice())?;
    let mut pin = Checkpoint {
        profile: VERSION,
        id: id.0,
        sequence: 0,
        head: id.0,
    };
    for (op, seed) in [(5, 59), (6, 61)] {
        let (size, rest) = remaining.split_at_checked(2)?;
        let len = u16::from_be_bytes(size.try_into().ok()?) as usize;
        let (frame, tail) = rest.split_at_checked(len)?;
        let seq = pin.sequence + 1;
        if !receive(frame, &id, &keys, |body| {
            body[..8] == seq.to_be_bytes()
                && body[8..HISTORY_OP] == pin.head
                && body[HISTORY_OP] == op
                && body[HISTORY_OP + 1..] == working(seed)
        })? {
            return None;
        }
        pin.sequence = seq;
        pin.head = hash(&input("head", &frame[..frame.len() - 2 * SIG]));
        if tail.is_empty() {
            return Some(pin);
        }
        remaining = tail;
    }
    None
}

#[test]
fn same_identity_can_have_an_older_valid_local_bundle() {
    let bundle = bytes(&fixtures()["localContact"]);
    assert_eq!(bundle.len(), 18890);
    let earlier = replay_local_example(&bundle[..11413]).unwrap();
    let latest = replay_local_example(&bundle).unwrap();
    assert_eq!(earlier.id, latest.id);
    assert_eq!((earlier.sequence, latest.sequence), (1, 2));
    assert_ne!(earlier.head, latest.head);
    let prepared = Profiles::default();
    let comparison = Some(Comparison {
        contact: Contact::New,
        displayed: latest,
        prepared,
    });
    assert!(accept_offline(Contact::New, latest, comparison, prepared));
    assert!(!accept_offline(Contact::New, earlier, comparison, prepared));
    for i in [0, 3936, 3938, 11412, 11413, bundle.len() - 1] {
        let mut bad = bundle.clone();
        bad[i] ^= 1;
        assert!(replay_local_example(&bad).is_none());
    }
    for n in [0, 3936, 3937, 11412, 11414, bundle.len() - 1] {
        assert!(replay_local_example(&bundle[..n]).is_none());
    }
    let mut extra = bundle;
    extra.push(0);
    assert!(replay_local_example(&extra).is_none());
}

#[test]
fn independent_offline_replacement_needs_no_old_provider() {
    let old = replay_local_example(&bytes(&fixtures()["localContact"])).unwrap();
    let saved = Contact::Local(old);
    // Opaque outputs from a test successor, not a new wire format.
    let new = Checkpoint {
        profile: TEST_PROFILE,
        id: [1; 48],
        sequence: 2,
        head: [2; 48],
    };
    HASH_UNAVAILABLE.set(true);
    let mut current = Profiles::default();
    current.source.set_blocked(true);
    let review = Comparison {
        contact: saved,
        displayed: new,
        prepared: current,
    };
    let approved = Some(review);
    assert!(accept_offline(saved, new, approved, current));
    assert!(!accept_offline(saved, new, None, current));
    // A stale dialog cannot replace a different contact or repeat a move.
    let changed = Contact::Local(Checkpoint { sequence: 3, ..old });
    assert!(!accept_offline(changed, new, approved, current));
    for contact in [Contact::Public, Contact::Local(new)] {
        let same = Some(Comparison { contact, ..review });
        assert!(!accept_offline(contact, new, same, current));
    }
    for displayed in [
        Checkpoint {
            profile: VERSION,
            ..new
        },
        Checkpoint { id: [3; 48], ..new },
        Checkpoint { sequence: 1, ..new },
        Checkpoint {
            head: [4; 48],
            ..new
        },
    ] {
        let other = Some(Comparison {
            displayed,
            ..review
        });
        assert!(!accept_offline(saved, new, other, current));
    }
    current.target.set_blocked(true);
    assert!(!accept_offline(saved, new, approved, current));
    current.target.set_blocked(false);
    assert!(!accept_offline(saved, new, approved, current));
    current = review.prepared;
    current.source.set_blocked(false);
    assert!(!accept_offline(saved, new, approved, current));
    HASH_UNAVAILABLE.set(false);
}

// Test-only model of a known contact with a witnessed source checkpoint.
// FE represents an installed successor in tests only. Production has none.
const TEST_PROFILE: u8 = 0xfe;

struct Source {
    initial: Roots,
    current: Roots,
    seq: u64,
    head: HashBytes,
}

struct Offer<'a> {
    version: u8,
    destination: &'a [u8],
    prefix: &'a [u8],
}

fn read_move<'a>(source: &Source, frame: &'a [u8]) -> Option<Offer<'a>> {
    let id = IdentityId(root_hash(&source.initial));
    let next = source.seq.checked_add(1)?;
    if source.seq == 0 {
        return None;
    }
    receive(frame, &id, &source.current, |body| {
        body[..8] == next.to_be_bytes()
            && body[8..HISTORY_OP] == source.head
            && body[HISTORY_OP] == 8
    })?
    .then_some(())?;
    let prefix = &frame[..frame.len() - 2 * SIG];
    let (version, destination) = prefix[HISTORY_HEADER + HISTORY_OP + 1..].split_first()?;
    (*version > VERSION && !destination.is_empty()).then_some(Offer {
        version: *version,
        destination,
        prefix,
    })
}

// Only the test double uses ML-DSA-44 and slots 0 and 1 for destination consent.
// An actual successor must authenticate this binding in its own creation event.
fn target_accepts(source: &Source, offer: &Offer, proof: &[u8]) -> bool {
    if offer.version != TEST_PROFILE {
        return false;
    }
    let destination = roots(53);
    if offer.destination != descriptor(&destination) {
        return false;
    }
    let acceptance = [&[VERSION][..], &descriptor(&source.initial), offer.prefix].concat();
    verify_pair(&destination, 3, "accept-move", &acceptance, proof)
}

#[derive(Clone, Copy)]
struct Evidence {
    // Supplied by independent verification of both public histories at commit.
    prepared: Profiles,
    witnessed_move: Option<HashBytes>,
    target_current: bool,
    confirmed: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Decision {
    Refuse,
    RetireOnly,
    Link,
}

fn decide(
    current: Profiles,
    source: &Source,
    frame: &[u8],
    proof: &[u8],
    evidence: Evidence,
) -> Decision {
    if !current.source.permits(evidence.prepared.source) {
        return Decision::Refuse;
    }
    let Some(offer) = read_move(source, frame) else {
        return Decision::Refuse;
    };
    if evidence.witnessed_move != Some(hash(&input("head", offer.prefix))) {
        return Decision::Refuse;
    }
    if !current.target.permits(evidence.prepared.target)
        || !evidence.target_current
        || !evidence.confirmed
        || !target_accepts(source, &offer, proof)
    {
        return Decision::RetireOnly;
    }
    Decision::Link
}

fn bob(v: &Value) -> Source {
    Source {
        initial: roots(14),
        current: roots(14),
        seq: 1,
        head: bob_at_creation(v).1,
    }
}

fn confirmed(frame: &[u8]) -> Evidence {
    Evidence {
        prepared: Profiles::default(),
        witnessed_move: Some(hash(&input("head", &frame[..frame.len() - 2 * SIG]))),
        target_current: true,
        confirmed: true,
    }
}

#[test]
fn move_requires_both_histories_and_explicit_confirmation() {
    let v = fixtures();
    let source = bob(&v);
    let frame = bytes(&v["move"]);
    assert_eq!(frame.len(), 8884);
    let proof = bytes(&v["testApprovals"]);
    let ready = confirmed(&frame);
    let apply = |policies, ev| decide(policies, &source, &frame, &proof, ev);
    let mut current = ready.prepared;
    assert_eq!(apply(current, ready), Decision::Link);
    HASH_UNAVAILABLE.set(true);
    current.source.set_blocked(true);
    assert_eq!(apply(current, ready), Decision::Refuse);
    current.source.set_blocked(false);
    assert_eq!(apply(current, ready), Decision::Refuse);
    HASH_UNAVAILABLE.set(false);

    current = ready.prepared;
    current.target.set_blocked(true);
    assert_eq!(apply(current, ready), Decision::RetireOnly);
    current.target.set_blocked(false);
    assert_eq!(apply(current, ready), Decision::RetireOnly);

    for checkpoint in [None, Some(source.head)] {
        assert_eq!(
            apply(
                Profiles::default(),
                Evidence {
                    witnessed_move: checkpoint,
                    ..ready
                }
            ),
            Decision::Refuse
        );
    }
    for missing in [
        Evidence {
            target_current: false,
            ..ready
        },
        Evidence {
            confirmed: false,
            ..ready
        },
    ] {
        assert_eq!(apply(Profiles::default(), missing), Decision::RetireOnly);
    }
    for invalid in [&proof[..SIG], &proof[1..], &frame[frame.len() - 2 * SIG..]] {
        assert_eq!(
            decide(Profiles::default(), &source, &frame, invalid, ready),
            Decision::RetireOnly
        );
    }
}

#[test]
fn move_after_recovery_binds_the_initial_pin_and_uses_current_authority() {
    // Fork the test scenario at Alice's verified recovery checkpoint.
    let v = fixtures();
    let source = Source {
        initial: roots(1),
        current: roots(6),
        seq: 5,
        head: bytes(&v["heads"][4]).try_into().unwrap(),
    };
    let prefix = [
        root_hash(&source.initial).as_slice(),
        &[VERSION, 3],
        &(source.seq + 1).to_be_bytes(),
        &source.head,
        &[8, TEST_PROFILE],
        &descriptor(&roots(53)),
    ]
    .concat();
    let consent = |keys| {
        let a = [&[VERSION][..], &descriptor(keys), &prefix].concat();
        sign_pair(53, "accept-move", &a, [0, 1])[a.len()..].to_vec()
    };
    let original_pin = consent(&source.initial);
    let movement = sign_pair(6, "history", &prefix, [0, 1]);
    let revoked = sign_pair(1, "history", &prefix, [0, 1]);
    let apply = |frame, proof| decide(Profiles::default(), &source, frame, proof, confirmed(frame));
    assert_eq!(apply(&movement, &original_pin), Decision::Link);
    assert_eq!(apply(&revoked, &original_pin), Decision::Refuse);
    assert_eq!(
        apply(&movement, &consent(&source.current)),
        Decision::RetireOnly
    );
}

#[test]
fn recipient_approves_the_exact_source_prefix() {
    let v = fixtures();
    let source = bob(&v);
    let frame = bytes(&v["move"]);
    let proof = bytes(&v["testApprovals"]);
    let p = &frame[..frame.len() - 2 * SIG];
    let target = HISTORY_HEADER + HISTORY_OP + 1;
    // Each changed proposal has valid source signatures and a matching source vote.
    // A different mask changes the prefix even when the destination stays the same.
    for index in [SIGNED_HEADER, target, p.len() - 1] {
        let mut changed = p.to_vec();
        let signers = if index == SIGNED_HEADER {
            changed[index] = 5;
            [0, 2]
        } else {
            changed[index] ^= 1;
            [0, 1]
        };
        let moved = sign_pair(14, "history", &changed, signers);
        assert_eq!(
            decide(
                Profiles::default(),
                &source,
                &moved,
                &proof,
                confirmed(&moved)
            ),
            Decision::RetireOnly
        );
    }
    for variant in [vec![], vec![2], vec![0, 1], vec![1, 1], vec![2; 11438]] {
        let raw = [&p[..target], &variant].concat();
        assert!(read_move(&source, &sign_pair(14, "history", &raw, [0, 1])).is_none());
    }
    let max = [&p[..target], &[2; 11437]].concat();
    assert!(read_move(&source, &sign_pair(14, "history", &max, [0, 1])).is_some());
    let mut changed_source = source;
    changed_source.head[HASH_LEN - 1] ^= 1;
    assert!(read_move(&changed_source, &frame).is_none());
    changed_source.head = bob_at_creation(&v).1;
    changed_source.current = roots(6);
    assert!(read_move(&changed_source, &frame).is_none());
}
