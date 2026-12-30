//! Provider checks and the local single-writer contract. No portable vault format.
use super::*;
use ml_dsa::{
    signature::rand_core::{TryCryptoRng, TryRng},
    MlDsa44, MlDsaParams,
};

#[derive(Default)]
struct Source {
    requests: Vec<usize>,
    fail: bool,
}
impl TryCryptoRng for Source {}
impl TryRng for Source {
    type Error = std::io::Error;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        self.requests.push(out.len());
        if self.fail {
            return Err(std::io::Error::other("test source unavailable"));
        }
        getrandom::fill(out).map_err(|_| std::io::Error::other("OS randomness unavailable"))
    }
}

fn hedged<P: MlDsaParams>() {
    let key = SigningKey::<P>::from_seed(&[42; 32].into()); // public fixture only
    let mut source = Source::default();
    let msg = b"Keys.pub signing provider self-test";
    let sign = |r: &mut Source| key.expanded_key().sign_randomized(msg, b"", r);
    let a = sign(&mut source).unwrap();
    let b = sign(&mut source).unwrap();
    key.verifying_key().verify(msg, &a).unwrap();
    key.verifying_key().verify(msg, &b).unwrap();
    assert_ne!(a.encode().as_slice(), b.encode().as_slice());
    source.fail = true;
    assert!(sign(&mut source).is_err());
    assert_eq!(source.requests, [32, 32, 32]);
}
#[test]
fn both_roles_use_fresh_signing_randomness_and_propagate_failure() {
    hedged::<MlDsa44>();
    hedged::<MlDsa65>();
}

// The protected store and compare-and-set below are assumptions to test on
// hardware. A restored journal cannot replace the store. Equality models
// authentication of the entire entry, including its exact signed bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    instance: u64,
    revision: u64,
    history: Vec<u8>,
    reserved: Option<Vec<u8>>,
}
impl Entry {
    fn stage(&self, p: &[u8]) -> Option<Self> {
        let prior = history::replay(&self.history)?;
        if prior.retired
            || self.reserved.is_some()
            || !p.starts_with(
                &[
                    prior.pin.id.as_slice(),
                    &[I2],
                    &(prior.pin.sequence + 1).to_be_bytes(),
                    &prior.pin.head,
                ]
                .concat(),
            )
        {
            return None;
        }
        Some(Self {
            revision: self.revision.checked_add(1)?,
            reserved: Some(p.into()),
            ..self.clone()
        })
    }
    fn finish(&self, signed: &[u8]) -> Option<Self> {
        let p = self.reserved.as_deref()?;
        if signed.len() != p.len() + SIG || !signed.starts_with(p) {
            return None;
        }
        let chain = history::append(&self.history, signed);
        history::replay(&chain)?;
        Some(Self {
            instance: self.instance,
            revision: self.revision.checked_add(1)?,
            history: chain,
            reserved: None,
        })
    }
}

struct Anchor {
    current: Entry,
    exclusive: bool,
}
impl Anchor {
    fn resume<'a>(&self, journal: &'a Entry) -> Option<&'a Entry> {
        (self.exclusive && &self.current == journal).then_some(journal)
    }
    // The caller stages and flushes first. Only these two state changes exist.
    fn advance(&mut self, from: &Entry, to: &Entry) -> Option<()> {
        self.resume(from)?;
        let expected = match &to.reserved {
            Some(p) => from.stage(p)?,
            None => from.finish(to.history.strip_prefix(from.history.as_slice())?.get(2..)?)?,
        };
        if &expected != to {
            return None;
        }
        self.current = expected;
        Some(())
    }
    fn authorize<'a>(&self, journal: &'a Entry, approved: &[u8]) -> Option<&'a [u8]> {
        let p = self.resume(journal)?.reserved.as_deref()?;
        (p == approved).then_some(p)
    }
    fn export<'a>(&self, journal: &'a Entry) -> Option<&'a [u8]> {
        self.resume(journal)?
            .reserved
            .is_none()
            .then_some(&journal.history)
    }
}

#[test]
fn restart_before_and_after_the_withdrawal_cannot_sign_a_sibling() {
    let raw = bytes(&fixtures()["contact"]);
    let base = history::ENDS[5]; // Two devices. The next event closes the Mac.
    let ready = Entry {
        instance: 42,
        revision: 12,
        history: raw[..base].to_vec(),
        reserved: None,
    };
    let mut a = Anchor {
        current: ready.clone(),
        exclusive: true,
    };
    let frame = &raw[base + 2..history::ENDS[6]];
    let p = &frame[..frame.len() - SIG];
    let mut sibling = p.to_vec();
    sibling[105] = 4; // Claim instead of RevokeDevice
    let r = ready.stage(p).unwrap();
    let other = ready.stage(&sibling).unwrap();
    assert!(a.authorize(&r, p).is_none()); // staged but unreserved
    a.advance(&ready, &r).unwrap();
    assert!(a.advance(&ready, &other).is_none());
    assert!(a.export(&ready).is_none());
    assert!(a.authorize(&other, &sibling).is_none());
    assert!(a.authorize(&r, &sibling).is_none());
    assert_eq!(a.authorize(&r, p), Some(p));
    assert!(r.finish(&sign_test(1, "history", &sibling)).is_none());
    let done = r.finish(frame).unwrap(); // signed but still private
    assert!(a.export(&done).is_none());
    assert!(a.export(&r).is_none());
    a.advance(&r, &done).unwrap();
    assert!(a.authorize(&r, p).is_none());
    assert!(a.export(&ready).is_none());
    assert_eq!(a.export(&done), Some(&raw[..history::ENDS[6]]));
    let latest = history::replay(a.export(&done).unwrap()).unwrap();
    assert!(latest.signer(&latest.heads[1], history::CHAT).is_none());
    assert!(latest.signer(&latest.heads[2], history::CHAT).is_some());
    for stale in [
        Entry {
            instance: 41,
            ..done.clone()
        },
        Entry {
            history: ready.history,
            ..done.clone()
        },
    ] {
        assert!(a.resume(&stale).is_none());
    }
    a.exclusive = false;
    assert!(a.resume(&done).is_none());
    assert!(Entry {
        revision: u64::MAX,
        ..r
    }
    .finish(frame)
    .is_none());
}
