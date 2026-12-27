//! Executable profile retirement rules. The clock, durable storage and
//! independently verified witness checkpoints are inputs to this model.
use super::*;
use std::collections::BTreeMap;

const STATUS_PREFIX: usize = 3 + 4 * 8;
const WEEK: u64 = 7 * DAY;
const NEVER: u64 = u64::MAX;
const STATUS: &str = "profile-status";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Notice {
    mask: u8,
    serial: u64,
    issued: u64,
    migrate: u64,
    stop: u64,
}

fn number(data: &[u8]) -> u64 {
    u64::from_be_bytes(data.try_into().expect("bounded eight-byte field"))
}

// Only the three fixed slots installed by the release are considered.
// No identity, signer ID, SHA-384 digest, or hash-based key lookup is involved.
fn notice(frame: &[u8], pinned: &Roots) -> Option<Notice> {
    if frame.len() != STATUS_PREFIX + 2 * SIG {
        return None;
    }
    let (q, signatures) = frame.split_at(STATUS_PREFIX);
    if !verify_pair(pinned, q[0], STATUS, q, signatures) || q[1..3] != [1, VERSION] {
        return None;
    }
    let n = Notice {
        mask: q[0],
        serial: number(&q[3..11]),
        issued: number(&q[11..19]),
        migrate: number(&q[19..27]),
        stop: number(&q[27..35]),
    };
    n.issued.checked_add(WEEK)?;
    (n.serial != 0 && n.migrate <= n.stop).then_some(n)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Current,
    MoveOnly,
    Paused,
    Stopped,
}

#[derive(Default)]
struct Policy {
    seen: BTreeMap<u64, Notice>,
    time_floor: u64,
    conflict: bool,
    earliest_stop: Option<u64>,
    earliest_move: Option<u64>,
}

fn consistent(early: &Notice, late: &Notice) -> bool {
    early.issued <= late.issued && early.migrate >= late.migrate && early.stop >= late.stop
}

impl Policy {
    fn latest(&self) -> Option<Notice> {
        self.seen.last_key_value().map(|(_, n)| *n)
    }

    // Persist these fields atomically outside the restorable vault.
    fn observe(&mut self, next: Notice) {
        // Even an expired or conflicting record can require a permanent stop.
        for (deadline, value) in [
            (&mut self.earliest_stop, next.stop),
            (&mut self.earliest_move, next.migrate),
        ] {
            if value != NEVER {
                *deadline = Some(deadline.unwrap_or(NEVER).min(value));
            }
        }
        if let Some(existing) = self.seen.get(&next.serial) {
            self.conflict |= *existing != next;
            return;
        }
        // A mirror may fill a gap or reveal a conflict after a later renewal.
        if let Some((_, earlier)) = self.seen.range(..next.serial).next_back() {
            self.conflict |= !consistent(earlier, &next);
        }
        if let Some((_, later)) = self.seen.range(next.serial..).next() {
            self.conflict |= !consistent(&next, later);
        }
        self.seen.insert(next.serial, next);
    }

    fn mode(&mut self, trusted_time: Option<u64>) -> Mode {
        if let Some(now) = trusted_time {
            self.time_floor = self.time_floor.max(now);
        }
        if self.earliest_stop.is_some_and(|end| self.time_floor >= end) {
            return Mode::Stopped;
        }
        let (Some(now), Some(n)) = (trusted_time, self.latest()) else {
            return Mode::Paused;
        };
        if self.conflict || now < self.time_floor || now < n.issued || now >= n.issued + WEEK {
            Mode::Paused
        } else if self.earliest_move.is_some_and(|start| now >= start) {
            Mode::MoveOnly
        } else {
            Mode::Current
        }
    }
}

fn signed_notice(n: Notice) -> Vec<u8> {
    let mut q = vec![n.mask, 1, VERSION];
    for v in [n.serial, n.issued, n.migrate, n.stop] {
        q.extend_from_slice(&v.to_be_bytes());
    }
    sign_pair(50, STATUS, &q, [0, 1])
}

fn scheduled() -> Notice {
    Notice {
        mask: 3,
        serial: 7,
        issued: CREATED,
        migrate: CREATED + DAY,
        stop: CREATED + 2 * DAY,
    }
}

#[test]
fn independent_status_has_two_release_approvals() {
    let v = fixtures();
    let pinned = roots(50);
    let frame = bytes(&v["scheduled"]);
    assert_eq!(frame.len(), 4875);
    assert_eq!(notice(&frame, &pinned), Some(scheduled()));
    assert!(notice(&frame, &roots(1)).is_none());
    for i in [0, 1, 2, 10, 18, 26, 34, STATUS_PREFIX, frame.len() - 1] {
        let mut bad = frame.clone();
        bad[i] ^= 1;
        assert!(notice(&bad, &pinned).is_none());
    }
    for len in [0, 1, STATUS_PREFIX, frame.len() - 1] {
        assert!(notice(&frame[..len], &pinned).is_none());
    }
    let q = &frame[..STATUS_PREFIX];
    let mut trailing = frame.clone();
    trailing.push(0);
    assert!(notice(&trailing, &pinned).is_none());
    for (mask, slots) in [(3, [0, 1]), (5, [0, 2]), (6, [1, 2])] {
        let mut prefix = q.to_vec();
        prefix[0] = mask;
        let pair = sign_pair(50, STATUS, &prefix, slots);
        assert_eq!(
            notice(&pair, &pinned),
            Some(Notice {
                mask,
                ..scheduled()
            })
        );
    }
    assert!(notice(&sign_pair(50, STATUS, q, [0, 0]), &pinned).is_none());
    assert!(notice(&sign_pair(50, "history", q, [0, 1]), &pinned).is_none());
    for i in [1, 2] {
        let mut unknown = q.to_vec();
        unknown[i] = 2;
        assert!(notice(&sign_pair(50, STATUS, &unknown, [0, 1]), &pinned).is_none());
    }
    for invalid in [
        Notice {
            serial: 0,
            ..scheduled()
        },
        Notice {
            issued: NEVER,
            ..scheduled()
        },
        Notice {
            stop: CREATED,
            ..scheduled()
        },
    ] {
        assert!(notice(&signed_notice(invalid), &pinned).is_none());
    }
}

#[test]
fn replay_and_clock_rollback_cannot_renew_a_notice() {
    let mut policy = Policy::default();
    assert_eq!(policy.mode(Some(CREATED)), Mode::Paused);
    let normal = Notice {
        serial: 6,
        migrate: NEVER,
        stop: NEVER,
        ..scheduled()
    };
    policy.observe(normal);
    assert_eq!(policy.mode(None), Mode::Paused);
    assert_eq!(policy.mode(Some(CREATED - 1)), Mode::Paused);
    assert_eq!(policy.mode(Some(CREATED + WEEK - 1)), Mode::Current);
    assert_eq!(policy.mode(Some(CREATED)), Mode::Paused);
    policy.observe(normal);
    assert_eq!(policy.mode(Some(CREATED + WEEK)), Mode::Paused);
    let renewal = Notice {
        serial: 8,
        issued: CREATED + WEEK,
        ..normal
    };
    policy.observe(renewal);
    policy.observe(normal);
    assert_eq!(policy.latest(), Some(renewal));
    assert_eq!(policy.mode(Some(CREATED + WEEK)), Mode::Current);
}

#[test]
fn deadlines_only_tighten_and_conflicting_notices_pause() {
    let mut policy = Policy::default();
    let n = scheduled();
    policy.observe(n);
    assert_eq!(policy.mode(Some(n.migrate - 1)), Mode::Current);
    assert_eq!(policy.mode(Some(n.migrate)), Mode::MoveOnly);
    assert_eq!(policy.mode(Some(n.stop)), Mode::Stopped);
    policy.observe(Notice {
        serial: 8,
        stop: NEVER,
        ..n
    });
    assert_eq!(policy.mode(Some(n.issued)), Mode::Stopped);
    for bad in [
        Notice {
            migrate: n.migrate - 1,
            ..n
        },
        Notice {
            serial: 8,
            migrate: n.migrate + 1,
            ..n
        },
        Notice {
            serial: 8,
            stop: NEVER,
            ..n
        },
        Notice {
            serial: 8,
            issued: n.issued - 1,
            ..n
        },
    ] {
        for pair in [[n, bad], [bad, n]] {
            let mut guard = Policy::default();
            for record in pair {
                guard.observe(record);
            }
            assert_eq!(guard.mode(Some(n.issued)), Mode::Paused);
        }
    }
}

#[test]
fn emergency_is_immediate_without_time_or_directory() {
    let v = fixtures();
    let release = roots(50);
    HASH_UNAVAILABLE.set(true);
    let halt = notice(&bytes(&v["emergency"]), &release).unwrap();
    assert_eq!(
        halt,
        Notice {
            mask: 3,
            serial: 8,
            issued: CREATED + 3600,
            migrate: 0,
            stop: 0
        }
    );
    let mut policy = Policy::default();
    policy.observe(scheduled());
    assert_eq!(policy.mode(Some(CREATED)), Mode::Current);
    policy.observe(halt);
    assert_eq!(policy.mode(None), Mode::Stopped);
    policy.observe(scheduled());
    assert_eq!(policy.mode(Some(CREATED)), Mode::Stopped);
    HASH_UNAVAILABLE.set(false);
}

#[test]
fn conflicting_schedules_keep_the_earliest_stop_in_both_orders() {
    let old = scheduled();
    let weaker = Notice {
        serial: 8,
        stop: NEVER,
        ..old
    };
    for order in [[old, weaker], [weaker, old]] {
        let mut policy = Policy::default();
        for n in order {
            policy.observe(n);
        }
        assert_eq!(policy.mode(Some(old.stop - 1)), Mode::Paused);
        assert_eq!(policy.mode(Some(old.stop)), Mode::Stopped);
        assert_eq!(policy.mode(None), Mode::Stopped);
        assert_eq!(policy.mode(Some(old.issued)), Mode::Stopped);
    }
}

#[test]
fn delayed_conflicts_are_detected_after_a_newer_renewal() {
    let first = scheduled();
    let latest = Notice {
        serial: 10,
        issued: CREATED + 3,
        stop: first.stop - 60,
        ..first
    };
    let gap = Notice {
        serial: 9,
        issued: CREATED + 2,
        ..first
    };
    for conflict in [
        Notice { mask: 5, ..first }, // different Q at the same older serial
        Notice {
            serial: 8,
            issued: CREATED + 3,
            ..first
        }, // later than 9
        Notice {
            serial: 8,
            stop: first.stop - 30,
            ..first
        }, // 9 relaxes it
        Notice {
            serial: 8,
            migrate: first.migrate + 1,
            ..first
        }, // relaxes 7
    ] {
        let mut policy = Policy::default();
        for record in [latest, first, gap, first] {
            policy.observe(record);
        }
        assert_eq!(policy.latest(), Some(latest));
        assert_eq!(policy.seen.len(), 3);
        assert_eq!(policy.mode(Some(latest.issued)), Mode::Current);
        policy.observe(conflict);
        assert_eq!(policy.mode(Some(latest.issued)), Mode::Paused);
        assert_eq!(policy.mode(Some(latest.stop)), Mode::Stopped);
    }
}

#[test]
fn pending_send_is_rechecked_at_release() {
    let scheduled = scheduled();
    let mut policy = Policy::default();
    policy.observe(scheduled);
    let prepared_serial = policy.latest().unwrap().serial;
    let can_send = |p: &mut Policy, now| {
        p.mode(Some(now)) == Mode::Current
            && p.latest().is_some_and(|n| n.serial == prepared_serial)
    };
    assert!(can_send(&mut policy, CREATED));
    assert!(!can_send(&mut policy, scheduled.migrate));
    let mut concurrent = Policy::default();
    concurrent.observe(scheduled);
    concurrent.observe(Notice {
        serial: 8,
        ..scheduled
    });
    assert!(!can_send(&mut concurrent, CREATED));
    let stop = notice(&bytes(&fixtures()["emergency"]), &roots(50)).unwrap();
    policy.observe(stop);
    policy.observe(scheduled); // a stale backup cannot replace the durable floor
    assert!(!can_send(&mut policy, scheduled.issued));
    assert_eq!(policy.mode(None), Mode::Stopped);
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
        number(&body[..8]) == next && body[8..HISTORY_OP] == source.head && body[HISTORY_OP] == 8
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

fn decide(mode: Mode, source: &Source, frame: &[u8], proof: &[u8], evidence: Evidence) -> Decision {
    if !matches!(mode, Mode::Current | Mode::MoveOnly) {
        return Decision::Refuse;
    }
    let Some(offer) = read_move(source, frame) else {
        return Decision::Refuse;
    };
    if evidence.witnessed_move != Some(hash(&input("head", offer.prefix))) {
        return Decision::Refuse;
    }
    if !evidence.target_current || !evidence.confirmed || !target_accepts(source, &offer, proof) {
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
    let apply = |phase, ev| decide(phase, &source, &frame, &proof, ev);
    assert_eq!(apply(Mode::Current, ready), Decision::Link);
    assert_eq!(apply(Mode::MoveOnly, ready), Decision::Link);
    HASH_UNAVAILABLE.set(true);
    for phase in [Mode::Stopped, Mode::Paused] {
        assert_eq!(apply(phase, ready), Decision::Refuse);
    }
    HASH_UNAVAILABLE.set(false);
    for checkpoint in [None, Some(source.head)] {
        assert_eq!(
            apply(
                Mode::Current,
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
        assert_eq!(apply(Mode::Current, missing), Decision::RetireOnly);
    }
    for invalid in [&proof[..SIG], &proof[1..], &frame[frame.len() - 2 * SIG..]] {
        assert_eq!(
            decide(Mode::Current, &source, &frame, invalid, ready),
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
    let apply = |frame, proof| decide(Mode::MoveOnly, &source, frame, proof, confirmed(frame));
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
            decide(Mode::Current, &source, &moved, &proof, confirmed(&moved)),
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
