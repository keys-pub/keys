//! Decisions after local user authentication and independent history checks.
//! This model has no policy messages, clock input or renewal mechanism.
use super::*;
use history::{replay, Checkpoint, CREATED_END, ENDS};

#[path = "admission.rs"]
pub(crate) mod admission;

// A stand-in for an independently verified, installed successor.
const TEST_PROFILE: u8 = 0xfe;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Policy {
    revision: u64,
    blocked: bool,
}

impl Policy {
    // Only an authenticated local user action reaches this method.
    pub(crate) fn set_blocked(&mut self, blocked: bool) {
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

#[derive(Clone, Copy)]
struct Comparison {
    replacing: Option<Checkpoint>,
    // From the owner's trusted display, independent of the imported bytes.
    displayed: Checkpoint,
    prepared: Profiles,
}

// The destination reader has already verified a live, non-conflicting history.
// Existing identity updates use history replay, never this replacement path.
fn accept(
    saved: Option<Checkpoint>,
    candidate: Checkpoint,
    confirmed: Option<Comparison>,
    current: Profiles,
) -> bool {
    let Some(review) = confirmed else {
        return false;
    };
    if !matches!(candidate.profile, I3 | TEST_PROFILE)
        || !current.target.permits(review.prepared.target)
        || saved != review.replacing
        || candidate != review.displayed
    {
        return false;
    }
    match saved {
        None => true,
        Some(old) => {
            current.source == review.prepared.source
                && (matches!((old.profile, candidate.profile), (I3, TEST_PROFILE))
                    && candidate.id != old.id
                    || (candidate.profile == old.profile
                        && current.source == current.target
                        && candidate.id != old.id))
        }
    }
}

#[test]
fn identical_id_does_not_prove_the_history_is_current() {
    let bundle = bytes(&fixtures()["contact"]);
    let first = replay(&bundle[..CREATED_END]).unwrap().pin;
    let latest = replay(&bundle[..ENDS[2]]).unwrap().pin;
    let prepared = Profiles::default();
    let review = Some(Comparison {
        replacing: None,
        displayed: latest,
        prepared,
    });
    assert_eq!(first.id, latest.id);
    assert!(accept(None, latest, review, prepared));
    assert!(!accept(None, first, review, prepared));
}

#[test]
fn a_lost_owner_key_requires_an_independently_compared_identity() {
    let v = fixtures();
    let bundle = bytes(&v["contact"]);
    let old = replay(&bundle[..ENDS[2]]).unwrap().pin;
    let new = replay(&bytes(&v["bob"])).unwrap().pin;
    let prepared = Profiles::default();
    let replacing = Some(old);
    let review = Comparison {
        replacing,
        displayed: new,
        prepared,
    };
    assert!(!accept(replacing, new, None, prepared));
    assert!(!accept(
        replacing,
        old,
        Some(Comparison {
            displayed: old,
            ..review
        }),
        prepared
    ));
    assert!(accept(replacing, new, Some(review), prepared));
    assert!(!accept(Some(new), new, Some(review), prepared));
}

#[test]
fn independent_replacement_needs_no_old_provider() {
    let bundle = bytes(&fixtures()["contact"]);
    let old = replay(&bundle[..ENDS[1]]).unwrap().pin;
    let changed = Some(replay(&bundle[..ENDS[2]]).unwrap().pin);
    let saved = Some(old);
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
        replacing: saved,
        displayed: new,
        prepared: current,
    };
    let approved = Some(review);
    assert!(accept(saved, new, approved, current));
    assert!(!accept(saved, new, None, current));
    assert!(!accept(changed, new, approved, current));
    for displayed in [
        Checkpoint { profile: I3, ..new },
        Checkpoint { id: [3; 48], ..new },
        Checkpoint { sequence: 1, ..new },
        Checkpoint {
            head: [4; 48],
            ..new
        },
    ] {
        assert!(!accept(
            saved,
            new,
            Some(Comparison {
                displayed,
                ..review
            }),
            current
        ));
    }
    current.target.set_blocked(true);
    assert!(!accept(saved, new, approved, current));
    current.target.set_blocked(false);
    assert!(!accept(saved, new, approved, current));
    current = review.prepared;
    current.source.set_blocked(false);
    assert!(!accept(saved, new, approved, current));
    HASH_UNAVAILABLE.set(false);
}

#[test]
fn an_older_format_cannot_replace_an_upgraded_contact() {
    let original = replay(&bytes(&fixtures()["contact"])[..ENDS[2]])
        .unwrap()
        .pin;
    let newer = Checkpoint {
        profile: TEST_PROFILE,
        id: [99; 48],
        ..original
    };
    let prepared = Profiles::default();
    let review = Comparison {
        replacing: Some(newer),
        displayed: original,
        prepared,
    };
    assert!(!accept(Some(newer), original, Some(review), prepared));
}

// Dependency sets for current operations. A selector is a (family, version)
// pair. A future chat and Archive reader are stand-ins for reviewed successors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Unit {
    Identity(u8),
    Document(u8),
    Archive(u8),
    Chat(u8),
    Delivery(u8),
    Channel,
    Sha384,
    Hmac384,
    Dsa65,
    Dsa44,
    Hpke,
    Chunk,
}
use Unit::*;

fn dependencies(kind: Unit) -> Option<Vec<Unit>> {
    let mut result = vec![Identity(I3), Dsa65, Sha384, Hmac384];
    match kind {
        Delivery(D2) => return Some(vec![kind, Channel, Dsa65, Sha384]),
        Identity(I3) => {}
        Document(S3) => result.push(kind),
        Archive(A2) => result.extend([kind, Hpke, Chunk]),
        Chat(C2) => result.extend([kind, Dsa44, Hpke, Chunk]),
        Chat(TEST_PROFILE) | Archive(TEST_PROFILE) => result.push(kind),
        _ => return None,
    }
    Some(result)
}

pub(crate) type Settings = std::collections::BTreeMap<Unit, Policy>;
pub(crate) fn prepare(local: &Settings, operations: &[Unit]) -> Option<Settings> {
    let mut ticket = Settings::new();
    if operations.is_empty() {
        return None;
    }
    for op in operations {
        for unit in dependencies(*op)? {
            let p = local.get(&unit).copied().unwrap_or_default();
            if p.blocked {
                return None;
            }
            ticket.insert(unit, p);
        }
    }
    Some(ticket)
}
pub(crate) fn permits(local: &Settings, prepared: &Settings) -> bool {
    !prepared.is_empty()
        && prepared
            .iter()
            .all(|(unit, then)| local.get(unit).copied().unwrap_or_default().permits(*then))
}

#[test]
fn a_chat_only_change_keeps_unaffected_pins_and_files() {
    let v = fixtures();
    let raw = bytes(&v["contact"]);
    let pin = history::alice(&raw, 3).pin;
    let mut local = Settings::new();
    let chat = prepare(&local, &[Chat(C2)]).unwrap();
    let file = prepare(&local, &[Document(S3), Archive(A2)]).unwrap();
    local.entry(Chat(C2)).or_default().set_blocked(true);
    assert!(!permits(&local, &chat));
    assert!(permits(&local, &file));
    assert!(prepare(&local, &[Chat(C2)]).is_none());
    assert!(prepare(&local, &[Chat(TEST_PROFILE)]).is_some());
    assert_eq!(history::alice(&raw, 3).pin, pin);
    local.entry(Chat(C2)).or_default().set_blocked(false);
    assert!(!permits(&local, &chat)); // stale even after an explicit false-alarm decision
}

#[test]
fn blocked_archive_does_not_disable_replaying_its_withdrawal() {
    let raw = bytes(&fixtures()["contact"]);
    let mut local = Settings::new();
    local.entry(Archive(A2)).or_default().set_blocked(true);
    assert!(prepare(&local, &[Archive(A2)]).is_none());
    for safe in [Chat(C2), Identity(I3), Archive(TEST_PROFILE), Document(S3)] {
        assert!(prepare(&local, &[safe]).is_some())
    }
    // Processing a private closure needs only I3. It never invokes A2.
    let v = fixtures();
    let mut a = permissions::sample(&v, &raw, 1, &["recovery"]);
    let j = permissions::reference(&v, "recovery");
    assert!(a.a2(&j).is_some());
    a.import(&permissions::record(&v, "withdrawRecovery"))
        .unwrap();
    assert!(a.a2(&j).is_none());
}

#[test]
fn shared_dependency_blocks_cross_registry_boundaries() {
    let uses = [Identity(I3), Document(S3), Archive(A2), Chat(C2)];
    for (unit, denied) in [
        (Sha384, [true, true, true, true]),
        (Dsa65, [true, true, true, true]),
        (Hmac384, [true, true, true, true]),
        (Dsa44, [false, false, false, true]),
        (Chunk, [false, false, true, true]),
        (Hpke, [false, false, true, true]),
        (Document(S3), [false, true, false, false]),
    ] {
        let mut local = Settings::new();
        let prepared = uses.map(|u| prepare(&local, &[u]).unwrap());
        let signed = prepare(&local, &[Archive(A2), Document(S3)]).unwrap();
        local.entry(unit).or_default().set_blocked(true);
        for (i, u) in uses.iter().enumerate() {
            assert_eq!(prepare(&local, &[*u]).is_none(), denied[i]);
            assert_eq!(permits(&local, &prepared[i]), !denied[i]);
        }
        assert_eq!(permits(&local, &signed), !(denied[1] || denied[2]));
    }
}

#[test]
fn absent_reader_or_unreviewed_version_never_selects_a_fallback() {
    for op in [
        Chat(1),
        Archive(0),
        Identity(2),
        Document(TEST_PROFILE),
        Chat(0xff),
    ] {
        assert!(prepare(&Settings::new(), &[op]).is_none());
    }
    // No numeric 'higher is trusted' upgrade from an unknown source.
    let c = Checkpoint {
        profile: TEST_PROFILE,
        id: [1; 48],
        head: [2; 48],
        sequence: 1,
    };
    let old = Some(Checkpoint {
        profile: 2,
        id: [4; 48],
        ..c
    });
    let local = Profiles::default();
    let review = Comparison {
        replacing: old,
        displayed: c,
        prepared: local,
    };
    assert!(!accept(old, c, Some(review), local));
}

#[test]
fn a_stale_restore_cannot_clear_a_protected_block() {
    let stale = Settings::new();
    let ticket = prepare(&stale, &[Chat(C2)]).unwrap();
    let mut protected = stale.clone();
    protected.entry(Sha384).or_default().set_blocked(true);
    // Verification requires the protected journal and all captured revisions.
    let restore = |journal: Option<&Settings>| journal.is_some_and(|j| permits(j, &ticket));
    assert!(!restore(Some(&protected)));
    assert!(!restore(None));
}

#[test]
fn a_delivery_block_kills_existing_uploads_without_disabling_offline_files() {
    for dependency in [Delivery(D2), Channel, Sha384, Dsa65] {
        let mut local = Settings::new();
        let receipt = prepare(&local, &[Delivery(D2)]).unwrap();
        let upload = prepare(&local, &[Delivery(D2), Document(S3)]).unwrap();
        local.entry(dependency).or_default().set_blocked(true);
        assert!(!permits(&local, &receipt));
        assert!(!permits(&local, &upload));
        if matches!(dependency, Channel | Delivery(D2)) {
            assert!(prepare(&local, &[Document(S3), Archive(A2)]).is_some());
        }
        local.entry(dependency).or_default().set_blocked(false);
        assert!(!permits(&local, &upload));
    }
    // An opaque relay has no need to process I3 or C2.
    let mut local = Settings::new();
    local.entry(Identity(I3)).or_default().set_blocked(true);
    assert!(prepare(&local, &[Delivery(D2)]).is_some());
    assert!(prepare(&local, &[Delivery(D2), Chat(C2)]).is_none());
    assert!(prepare(&local, &[Delivery(1)]).is_none());
    assert!(prepare(&local, &[Document(2)]).is_none());
}
