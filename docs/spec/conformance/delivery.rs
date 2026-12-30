//! D2 admission model. A session is already authenticated, replay protected
//! and tied to one privately provisioned route. No network stack or disk here.
//! The owner of the gate serializes each transition across all workers.
use super::*;
use transition::{
    permits, prepare, Settings,
    Unit::{Archive, Chat, Delivery, Document},
};

const REQUEST: usize = 130 + SIG;
const MAX_BLOB: u64 = MAX_FILE + 16 * (MAX_FILE / CHUNK as u64);
const MAX_ARCHIVE: u64 = 15 + 32 * SLOT as u64 + MAX_BLOB + DOCUMENT_HEADER as u64 + 16;
const MAX_CONTROL: u64 = 16 << 20;

#[derive(Clone, Copy)]
enum Purpose {
    Attached(HashBytes), // exact privately approved author grant (including G0)
    ArchiveFile,
    Blob(Manifest), // receiver already holds the MLS-authenticated descriptor
    Deposit,        // opaque spool, can only validate the upload
    Control(u64),   // the route selects one bounded type and its own cap
}

impl Purpose {
    fn bounds(self) -> (u8, u64, u64) {
        match self {
            Self::Attached(_) => (1, DOCUMENT_HEADER as u64, DOCUMENT_HEADER as u64 + MAX_FILE),
            Self::ArchiveFile => (2, 15 + SLOT as u64 + 16, MAX_ARCHIVE),
            Self::Blob(_) | Self::Deposit => (3, 16, MAX_BLOB),
            Self::Control(max) => (4, 1, max.min(MAX_CONTROL)),
        }
    }
    fn allows(self, object: Manifest) -> bool {
        let (_, min, max) = self.bounds();
        if let Self::Blob(expected) = self {
            if expected != object {
                return false;
            }
        }
        (min..=max).contains(&object.len)
    }
}

// Local, unforgeable session handle and revision of the exact permission,
// audience and route. These are never taken from an incoming frame.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Binding {
    session: u64,
    revision: u64,
}

struct Ticket {
    binding: Binding,
    challenge: Vec<u8>,
    until: u64,
    limit: u64,
    purpose: Purpose,
    policy: Settings,
}

struct Reservation {
    ticket: Ticket,
    object: Manifest,
    header: Vec<u8>,
    document: Option<Manifest>,
}

#[derive(Default)]
enum Phase {
    #[default]
    Idle,
    Offered(Ticket),
    Receiving(Reservation),
}

// One shared budget bucket. Real admissions intersect all applicable buckets
// and charge the entire set atomically. Attempts and work do not get refunded.
struct Budget {
    slots: u32,
    space: u64,
    offers: u32,
    checks: u32,
    traffic: u64,
}

struct Gate {
    route: [u8; 32],
    uploader: Public,
    phase: Phase,
}

impl Ticket {
    fn active(&self, current: Binding, local: &Settings, now: u64) -> bool {
        self.binding == current && now < self.until && permits(local, &self.policy)
    }
}

fn ready(prefix: &[u8]) -> Vec<u8> {
    [
        &[D2, 1][..],
        &prefix[34..66],
        &hash(&input("ready", prefix)),
    ]
    .concat()
}

impl Gate {
    // Only after peer, route, source, connection and rate checks. The receiver
    // supplies a fresh random ticket for each attempt. Fixtures use test IDs.
    fn offer(
        &mut self,
        budget: &mut Budget,
        binding: Binding,
        local: &Settings,
        purpose: Purpose,
        nonce: [u8; 32],
        now: u64,
    ) -> Option<Vec<u8>> {
        if !matches!(self.phase, Phase::Idle)
            || budget.offers == 0
            || budget.slots == 0
            || budget.checks == 0
        {
            return None;
        }
        let (kind, min, max) = purpose.bounds();
        let limit = max.min(budget.space).min(budget.traffic);
        if limit < min {
            return None;
        }
        let ops = match purpose {
            Purpose::Attached(_) => vec![Delivery(D2), Document(S3)],
            Purpose::Blob(_) => vec![Delivery(D2), Chat(C2)],
            Purpose::ArchiveFile => vec![Delivery(D2), Archive(A2)],
            Purpose::Control(_) | Purpose::Deposit => vec![Delivery(D2)],
        };
        let policy = prepare(local, &ops)?;
        let until = now.checked_add(120)?; // example local lifetime
        let challenge = [
            &[D2, kind][..],
            &self.route,
            &nonce,
            &until.to_be_bytes(),
            &limit.to_be_bytes(),
        ]
        .concat();
        budget.offers -= 1;
        budget.slots -= 1;
        self.phase = Phase::Offered(Ticket {
            binding,
            challenge: challenge.clone(),
            until,
            limit,
            purpose,
            policy,
        });
        Some(challenge)
    }

    // Authenticated stream dispatch precedes this call. A different connection
    // cannot consume a ticket. Only the first attempt can trigger verification.
    fn admit(
        &mut self,
        budget: &mut Budget,
        binding: Binding,
        local: &Settings,
        now: u64,
        frame: &[u8],
        state: Option<&permissions::Authority>,
    ) -> Option<Vec<u8>> {
        if !matches!(&self.phase, Phase::Offered(t) if t.binding.session == binding.session) {
            return None;
        }
        let Phase::Offered(ticket) = std::mem::take(&mut self.phase) else {
            unreachable!()
        };
        budget.slots += 1;
        let direct = matches!(ticket.purpose, Purpose::Attached(_));
        let expected = REQUEST + usize::from(direct) * DOCUMENT_HEADER;
        if frame.len() != expected
            || !ticket.active(binding, local, now)
            || frame[..74] != ticket.challenge[..74]
        {
            return None;
        }
        let (request, header) = frame.split_at(REQUEST);
        let (prefix, sig) = request.split_at(130);
        let object = Manifest {
            len: u64::from_be_bytes(prefix[74..82].try_into().ok()?),
            digest: prefix[82..].try_into().ok()?,
        };
        // Rejection-only comparisons against local bounds before any signature.
        if !ticket.purpose.allows(object)
            || object.len > ticket.limit
            || object.len > budget.space
            || object.len > budget.traffic
            || budget.checks < 1 + u32::from(direct)
        {
            return None;
        }
        budget.checks -= 1;
        if !verify(&self.uploader, "delivery", prefix, sig) {
            return None;
        }
        let document = if let Purpose::Attached(grant) = ticket.purpose {
            budget.checks -= 1;
            let manifest = permitted_header(state?, header, 0, [0; 48])?;
            let start = TYPED_HEADER + PUBLIC_KEY + ID_LEN;
            if header[start..start + HASH_LEN] != grant
                || manifest.len.checked_add(DOCUMENT_HEADER as u64)? != object.len
            {
                return None;
            }
            Some(manifest)
        } else {
            None
        };
        // One serialized capacity check and reservation. No body-sized buffer.
        budget.traffic -= object.len;
        budget.space -= object.len;
        budget.slots -= 1;
        self.phase = Phase::Receiving(Reservation {
            ticket,
            object,
            header: header.to_vec(),
            document,
        });
        Some(ready(prefix))
    }

    // Cancels early data, timeouts, lost sessions, restart and policy changes.
    fn cancel(&mut self, budget: &mut Budget) {
        match std::mem::take(&mut self.phase) {
            Phase::Idle => return,
            Phase::Offered(_) => {}
            Phase::Receiving(r) => budget.space += r.object.len,
        }
        budget.slots += 1;
    }

    // Models a bounded stream and a fresh decision at its end. Production
    // staging must enforce time and progress while reading, including EOF.
    fn finish(
        &mut self,
        budget: &mut Budget,
        binding: Binding,
        local: &Settings,
        times: (u64, u64),
        body: &[u8],
        release: impl FnOnce() -> bool,
    ) -> bool {
        if !matches!(&self.phase, Phase::Receiving(r) if r.ticket.binding.session == binding.session)
        {
            if matches!(&self.phase, Phase::Offered(t) if t.binding.session == binding.session) {
                self.cancel(budget);
            }
            return false;
        }
        let Phase::Receiving(r) = std::mem::take(&mut self.phase) else {
            unreachable!()
        };
        budget.slots += 1;
        let (start, end) = times;
        let complete = r.ticket.active(binding, local, start)
            && r.object.matches_after(&r.header, body)
            && r.document.is_none_or(|m| m.matches(body))
            && start <= end
            && r.ticket.active(binding, local, end)
            && release();
        if !complete {
            budget.space += r.object.len;
        }
        // A successful deposit remains charged until deletion.
        complete
    }
}

const ACTIVE: Binding = Binding {
    session: 6,
    revision: 4,
};
const END: u64 = CREATED + 120;
const WINDOW: (u64, u64) = (CREATED, END - 1);
fn gate() -> Gate {
    Gate {
        route: [92; 32],
        uploader: signing(91),
        phase: Phase::Idle,
    }
}
fn budget() -> Budget {
    Budget {
        slots: 2,
        space: 4096,
        offers: 4,
        checks: 4,
        traffic: 16384,
    }
}
fn issue(g: &mut Gate, b: &mut Budget, purpose: Purpose) -> Vec<u8> {
    g.offer(b, ACTIVE, &Settings::new(), purpose, [93; 32], CREATED)
        .unwrap()
}
fn request(challenge: &[u8], len: u64, digest: HashBytes) -> Vec<u8> {
    let p = [&challenge[..74], &len.to_be_bytes(), &digest].concat();
    sign_test(91, "delivery", &p)
}

#[test]
fn swift_upload_and_exact_ready_gate_one_opaque_deposit() {
    let v = fixtures();
    let d = &v["delivery"];
    let req = bytes(&d["request"]);
    let blob = bytes(&v["blob"]);
    let (mut g, mut b, local) = (gate(), budget(), Settings::new());
    assert_eq!(g.uploader.encode().as_slice(), bytes(&d["publicKey"]));
    let c = issue(&mut g, &mut b, Purpose::Deposit);
    assert_eq!(c, bytes(&d["challenge"]));
    assert_eq!((c.len(), req.len(), blob.len()), (82, 3439, 29));
    let response = g
        .admit(&mut b, ACTIVE, &local, CREATED, &req, None)
        .unwrap();
    assert_eq!(response, bytes(&d["ready"]));
    assert_eq!(response.len(), 82);
    assert_eq!(response, ready(&req[..130]));
    let mut changed = req[..130].to_vec();
    changed[82] ^= 1;
    assert_ne!(response, ready(&changed));
    assert_eq!((b.space, b.checks, b.slots), (4067, 3, 1));
    assert!(g
        .admit(&mut b, ACTIVE, &local, CREATED, &req, None)
        .is_none());
    assert!(g.finish(&mut b, ACTIVE, &local, WINDOW, &blob, || true));
    assert!(!g.finish(&mut b, ACTIVE, &local, WINDOW, &blob, || true));
    assert_eq!((b.space, b.checks, b.slots), (4067, 3, 2));
}

#[test]
fn reject_bounds_ticket_and_scope_before_spending_signature_work() {
    let req = bytes(&fixtures()["delivery"]["request"]);
    let local = Settings::new();
    let mut invalid = vec![req[..REQUEST - 1].to_vec(), [&req[..], &[0]].concat()];
    for i in [0, 1, 2, 33, 34, 65, 66, 73, 74] {
        let mut bad = req.clone();
        bad[i] ^= 1;
        invalid.push(bad);
    }
    for n in [0, 15, 4097, u64::MAX] {
        let mut bad = req.clone();
        bad[74..82].copy_from_slice(&n.to_be_bytes());
        invalid.push(bad);
    }
    for bad in invalid {
        let (mut g, mut b) = (gate(), budget());
        issue(&mut g, &mut b, Purpose::Deposit);
        assert!(g
            .admit(&mut b, ACTIVE, &local, CREATED, &bad, None)
            .is_none());
        assert!(g
            .admit(&mut b, ACTIVE, &local, CREATED, &req, None)
            .is_none());
        assert_eq!((b.checks, b.space, b.slots), (4, 4096, 2));
    }
}

#[test]
fn signed_bytes_domain_and_pinned_route_key_are_mandatory() {
    let req = bytes(&fixtures()["delivery"]["request"]);
    let local = Settings::new();
    let mut invalid = vec![
        sign_test(4, "delivery", &req[..130]),
        sign_test(91, "content", &req[..130]),
    ];
    for i in [81, 82, 129, 130, 3438] {
        let mut bad = req.clone();
        bad[i] ^= 1;
        invalid.push(bad);
    }
    for bad in invalid {
        let (mut g, mut b) = (gate(), budget());
        issue(&mut g, &mut b, Purpose::Deposit);
        assert!(g
            .admit(&mut b, ACTIVE, &local, CREATED, &bad, None)
            .is_none());
        assert!(g
            .admit(&mut b, ACTIVE, &local, CREATED, &req, None)
            .is_none());
        assert_eq!((b.checks, b.space, b.slots), (3, 4096, 2));
    }
}

#[test]
fn early_data_expiry_and_a_different_session_never_get_credit() {
    let v = fixtures();
    let req = bytes(&v["delivery"]["request"]);
    let blob = bytes(&v["blob"]);
    let other = Binding {
        session: 7,
        ..ACTIVE
    };
    let (mut g, mut b, local) = (gate(), budget(), Settings::new());
    issue(&mut g, &mut b, Purpose::Deposit);
    assert!(g
        .admit(&mut b, other, &local, CREATED, &req, None)
        .is_none());
    assert!(!g.finish(&mut b, ACTIVE, &local, WINDOW, &blob, || panic!()));
    assert!(g
        .admit(&mut b, ACTIVE, &local, CREATED, &req, None)
        .is_none());
    for new_session in [false, true] {
        let (mut g, mut b) = (gate(), budget());
        issue(&mut g, &mut b, Purpose::Deposit);
        assert!(g.admit(&mut b, ACTIVE, &local, END, &req, None).is_none());
        g.offer(&mut b, other, &local, Purpose::Deposit, [95; 32], CREATED)
            .unwrap();
        let peer = if new_session { other } else { ACTIVE };
        assert!(g.admit(&mut b, peer, &local, CREATED, &req, None).is_none());
        assert_eq!(b.checks, 4);
    }
}

#[test]
fn races_over_the_last_space_and_failed_bodies_keep_their_cost() {
    let v = fixtures();
    let req = bytes(&v["delivery"]["request"]);
    let blob = bytes(&v["blob"]);
    let local = Settings::new();
    let mut altered = blob.clone();
    altered[9] ^= 1;
    for bad in [altered, blob[..28].to_vec(), [&blob[..], &[0]].concat()] {
        let (mut g, mut other, mut b) = (gate(), gate(), budget());
        b.space = 50;
        issue(&mut g, &mut b, Purpose::Deposit);
        let peer = Binding {
            session: 7,
            ..ACTIVE
        };
        let c = other
            .offer(&mut b, peer, &local, Purpose::Deposit, [94; 32], CREATED)
            .unwrap();
        assert!(gate()
            .offer(&mut b, peer, &local, Purpose::Deposit, [96; 32], CREATED)
            .is_none());
        g.admit(&mut b, ACTIVE, &local, CREATED, &req, None)
            .unwrap();
        let second = request(&c, 29, hash(&blob));
        assert!(other
            .admit(&mut b, peer, &local, CREATED, &second, None)
            .is_none());
        assert_eq!(b.space, 21);
        assert!(!g.finish(&mut b, ACTIVE, &local, WINDOW, &bad, || panic!()));
        assert_eq!(
            (b.space, b.slots, b.traffic, b.checks, b.offers),
            (50, 2, 16355, 3, 2)
        );
    }
}

#[test]
fn admission_does_not_survive_a_reset_policy_change_or_deadline() {
    let v = fixtures();
    let req = bytes(&v["delivery"]["request"]);
    let blob = bytes(&v["blob"]);
    for case in 0..6 {
        let (mut g, mut b, mut local) = (gate(), budget(), Settings::new());
        issue(&mut g, &mut b, Purpose::Deposit);
        g.admit(&mut b, ACTIVE, &local, CREATED, &req, None)
            .unwrap();
        let (mut current, mut window) = (ACTIVE, WINDOW);
        match case {
            0 => window.1 = END,
            1 => window.1 = CREATED - 1,
            2 => current.revision += 1,
            3 => {
                g.cancel(&mut b);
                g = gate();
            }
            4 => {
                let policy = local.entry(Delivery(D2)).or_default();
                policy.set_blocked(true);
                policy.set_blocked(false);
            }
            _ => {} // final local approval refused
        }
        assert!(!g.finish(&mut b, current, &local, window, &blob, || case != 5));
        assert!(!g.finish(&mut b, ACTIVE, &local, WINDOW, &blob, || true));
        g.cancel(&mut b);
        assert_eq!((b.slots, b.space, b.traffic), (2, 4096, 16355));
    }
}

#[test]
fn maximums_include_all_headers_slots_and_chunk_tags() {
    for (kind, min, max) in [
        (Purpose::Attached([1; 48]), 5512, 68_719_482_248),
        (Purpose::ArchiveFile, 1199, 68_720_568_231),
        (Purpose::Deposit, 16, 68_720_525_312),
        (Purpose::Control(u64::MAX), 1, 16_777_216),
        (Purpose::Control(65_536), 1, 65_536),
    ] {
        for len in [0, min - 1, min, max, max + 1, u64::MAX] {
            assert_eq!(
                kind.allows(Manifest {
                    len,
                    digest: [8; 48]
                }),
                (min..=max).contains(&len)
            );
        }
    }
    let (mut g, mut b) = (gate(), budget());
    for i in 0..4 {
        g.offer(
            &mut b,
            ACTIVE,
            &Settings::new(),
            Purpose::Control(64),
            [i; 32],
            CREATED,
        )
        .unwrap();
        g.cancel(&mut b);
    }
    assert!(g
        .offer(
            &mut b,
            ACTIVE,
            &Settings::new(),
            Purpose::Control(64),
            [5; 32],
            CREATED
        )
        .is_none());
    let mut b = budget();
    b.checks = 0;
    assert!(g
        .offer(
            &mut b,
            ACTIVE,
            &Settings::new(),
            Purpose::Deposit,
            [6; 32],
            CREATED
        )
        .is_none());
}

#[test]
fn receiver_requires_the_authenticated_descriptor_before_reading_a_blob() {
    let v = fixtures();
    let ctx = context(&v);
    let d = bytes(&v["attachment"]);
    let blob = bytes(&v["blob"]);
    let req = bytes(&v["delivery"]["request"]);
    let plan = ctx.plan(&d, CREATED).unwrap();
    assert_eq!(
        plan,
        Manifest {
            len: 29,
            digest: hash(&blob)
        }
    );
    assert!(ctx.plan(&[], CREATED).is_none());
    assert!(ctx.plan(&d, CREATED + 30 * DAY).is_none());
    for expected in [
        Manifest { len: 30, ..plan },
        Manifest {
            digest: [0; 48],
            ..plan
        },
        plan,
    ] {
        let (mut g, mut b, local) = (gate(), budget(), Settings::new());
        issue(&mut g, &mut b, Purpose::Blob(expected));
        let authorized = g.admit(&mut b, ACTIVE, &local, CREATED, &req, None);
        if expected != plan {
            assert_eq!(b.checks, 4);
            assert!(authorized.is_none());
            continue;
        }
        authorized.unwrap();
        assert!(g.finish(&mut b, ACTIVE, &local, WINDOW, &blob, || ctx
            .open(&d, &blob, END - 1)
            .is_some()));
    }
}

#[test]
fn a_route_cannot_speak_for_an_author_or_override_a_private_withdrawal() {
    let v = fixtures();
    let contact = bytes(&v["contact"]);
    let msg = v["message"].as_str().unwrap().as_bytes();
    let header = bytes(&v["detached"]);
    let file = [header.as_slice(), msg].concat();
    let local = Settings::new();
    for case in 0..7 {
        let mut state = permissions::sample(&v, &contact, 2, &["mac"]);
        let public_before = state.contact.bundle.to_vec();
        let (mut g, mut b) = (gate(), budget());
        b.space = 8192;
        // A live delegated signer is insufficient when the owner was selected.
        let approved = if case == 5 {
            state.contact.heads[0]
        } else {
            permissions::reference(&v, "mac")
        };
        let challenge = issue(&mut g, &mut b, Purpose::Attached(approved));
        let len = file.len() as u64 + u64::from(case == 1);
        let mut frame = request(&challenge, len, hash(&file));
        frame.extend_from_slice(&header);
        assert_eq!(frame.len(), 8951);
        let withdraw = permissions::record(&v, "withdrawMac");
        if case == 0 {
            state.import(&withdraw).unwrap();
        }
        if case == 2 {
            frame[REQUEST + 50] ^= 1;
        }
        let response = g.admit(&mut b, ACTIVE, &local, CREATED, &frame, Some(&state));
        if case <= 2 || case == 5 {
            assert!(response.is_none());
            assert_eq!(b.space, 8192);
        } else {
            response.unwrap();
            assert_eq!(b.space, 8192 - 5525);
            if case == 3 {
                state.import(&withdraw).unwrap();
            }
            if case == 6 {
                state.update(history::alice(&contact, 4)).unwrap();
            }
            let released = g.finish(&mut b, ACTIVE, &local, WINDOW, msg, || {
                permitted_header(&state, &header, 0, [0; 48]).is_some()
            });
            assert_eq!(released, case == 4);
            assert_eq!(b.space, if released { 8192 - 5525 } else { 8192 });
        }
        if case == 6 {
            assert_eq!(state.contact.bundle, &contact[..history::ENDS[3]]);
        } else {
            assert_eq!(state.contact.bundle, public_before);
        }
        assert!(permitted_header(&state, &bytes(&v["firstSignature"]), 0, [0; 48]).is_some());
    }
}

// A sender retains the exact pending prefix on one session. A response can
// authorize only this attempt. The application still owns the final decision.
struct PendingSend {
    binding: Binding,
    prefix: [u8; 130],
    policy: Settings,
}
impl PendingSend {
    fn proceed(
        self,
        channel: Binding,
        local: &Settings,
        now: u64,
        response: &[u8],
        can_release: impl FnOnce() -> bool,
    ) -> bool {
        self.binding == channel
            && permits(local, &self.policy)
            && now < u64::from_be_bytes(self.prefix[66..74].try_into().unwrap())
            && response == ready(&self.prefix)
            && can_release()
    }
}

#[test]
fn ready_is_session_bound_and_never_replaces_mls_release_policy() {
    let v = fixtures();
    let d = &v["delivery"];
    let local = Settings::new();
    let request = bytes(&d["request"]);
    let response = bytes(&d["ready"]);
    let pending = || PendingSend {
        binding: ACTIVE,
        prefix: request[..130].try_into().unwrap(),
        policy: prepare(&local, &[Delivery(D2), Chat(C2)]).unwrap(),
    };
    let [mac, phone, bob, _] = chat::examples(&v);
    let mut roster = vec![mac, phone, bob];
    roster.sort();
    let mut founders = [mac.owner, bob.owner];
    founders.sort();
    assert!(pending().proceed(
        ACTIVE,
        &local,
        CREATED,
        &response,
        || chat::content_allowed(0, &founders, &roster)
    ));
    let other = Binding {
        session: ACTIVE.session + 1,
        ..ACTIVE
    };
    assert!(!pending().proceed(other, &local, CREATED, &response, || panic!()));
    assert!(!pending().proceed(ACTIVE, &local, END, &response, || panic!()));
    assert!(!pending().proceed(ACTIVE, &local, CREATED, b"100 Continue", || panic!()));
    for i in [0, 1, 2, 33, 34, 81] {
        let mut bad = response.clone();
        bad[i] ^= 1;
        assert!(!pending().proceed(ACTIVE, &local, CREATED, &bad, || panic!()));
    }
    let mut revised = ACTIVE;
    revised.revision += 1;
    assert!(!pending().proceed(revised, &local, CREATED, &response, || panic!()));
    roster.retain(|e| e.owner == mac.owner);
    for kind in [0, 1] {
        assert!(!pending().proceed(
            ACTIVE,
            &local,
            CREATED,
            &response,
            || chat::content_allowed(kind, &founders, &roster)
        ));
    }
}
