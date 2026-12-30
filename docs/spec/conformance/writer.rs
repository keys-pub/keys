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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Purpose {
    PublicHistory,
    Permission,
}
use Purpose::*;
#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    instance: u64,
    revision: u64,
    history: Vec<u8>,
    private: Vec<Vec<u8>>,
    reserved: Option<(Purpose, Vec<u8>, Vec<HashBytes>)>,
}
impl Entry {
    fn authority(&self) -> Option<permissions::Authority<'_>> {
        let mut known = permissions::Authority::new(history::replay(&self.history)?);
        for f in &self.private {
            known.import(f)?;
        }
        Some(known)
    }
    fn stage(&self, purpose: Purpose, p: &[u8]) -> Option<Self> {
        self.reserve(purpose, p, &[])
    }
    fn reserve(&self, purpose: Purpose, p: &[u8], omit: &[HashBytes]) -> Option<Self> {
        let prior = history::replay(&self.history)?;
        if prior.retired
            || self.reserved.is_some()
            || match purpose {
                Permission => !omit.is_empty() || !self.authority()?.prepare(p),
                PublicHistory => {
                    !self.authority()?.check_snapshot(p, omit)
                        || !p.starts_with(
                            &[
                                prior.pin.id.as_slice(),
                                &[I3],
                                &(prior.pin.sequence + 1).to_be_bytes(),
                                &prior.pin.head,
                            ]
                            .concat(),
                        )
                }
            }
        {
            return None;
        }
        Some(Self {
            revision: self.revision.checked_add(1)?,
            reserved: Some((purpose, p.into(), omit.into())),
            ..self.clone()
        })
    }
    fn finish(&self, signed: &[u8]) -> Option<Self> {
        let (purpose, p, omit) = self.reserved.as_ref()?;
        if signed.len() != p.len() + SIG || !signed.starts_with(p) {
            return None;
        }
        let mut done = Self {
            revision: self.revision.checked_add(1)?,
            reserved: None,
            ..self.clone()
        };
        match purpose {
            PublicHistory => {
                if !self.authority()?.check_snapshot(p, omit) {
                    return None;
                }
                done.history = history::append(&self.history, signed);
                history::replay(&done.history)?;
            }
            Permission => {
                let mut known = self.authority()?;
                if !known.prepare(p) {
                    return None;
                }
                known.import(signed)?;
                done.private.push(signed.to_vec());
            }
        }
        Some(done)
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
            Some((purpose, p, omit)) => from.reserve(*purpose, p, omit)?,
            None => match from.reserved.as_ref()?.0 {
                PublicHistory => {
                    from.finish(to.history.strip_prefix(from.history.as_slice())?.get(2..)?)?
                }
                Permission => from.finish(to.private.last()?)?,
            },
        };
        if &expected != to {
            return None;
        }
        self.current = expected;
        Some(())
    }
    fn authorize<'a>(
        &self,
        journal: &'a Entry,
        purpose: Purpose,
        approved: &[u8],
    ) -> Option<&'a [u8]> {
        let (role, p, _) = self.resume(journal)?.reserved.as_ref()?;
        (*role == purpose && p == approved).then_some(p)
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
    let base = history::ENDS[1]; // The next public event withdraws the introduction.
    let ready = Entry {
        instance: 42,
        revision: 12,
        history: raw[..base].to_vec(),
        private: ["mac", "phone"]
            .map(|n| permissions::record(&fixtures(), n))
            .into(),
        reserved: None,
    };
    let mut a = Anchor {
        current: ready.clone(),
        exclusive: true,
    };
    let frame = &raw[base + 2..history::ENDS[2]];
    let p = &frame[..frame.len() - SIG];
    let mut sibling = p.to_vec();
    sibling[105] = 4; // A different public operation
    let r = ready.stage(PublicHistory, p).unwrap();
    let other = ready.stage(PublicHistory, &sibling).unwrap();
    assert!(a.authorize(&r, PublicHistory, p).is_none()); // staged but unreserved
    a.advance(&ready, &r).unwrap();
    assert!(a.advance(&ready, &other).is_none());
    assert!(a.export(&ready).is_none());
    assert!(a.authorize(&other, PublicHistory, &sibling).is_none());
    assert!(a.authorize(&r, PublicHistory, &sibling).is_none());
    assert_eq!(a.authorize(&r, PublicHistory, p), Some(p));
    assert!(r.finish(&sign_test(1, "history", &sibling)).is_none());
    let done = r.finish(frame).unwrap(); // signed but still private
    assert!(a.export(&done).is_none());
    assert!(a.export(&r).is_none());
    a.advance(&r, &done).unwrap();
    assert!(a.authorize(&r, PublicHistory, p).is_none());
    assert!(a.export(&ready).is_none());
    assert_eq!(a.export(&done), Some(&raw[..history::ENDS[2]]));
    let latest = history::replay(a.export(&done).unwrap()).unwrap();
    assert_eq!(latest.pin.sequence, 3);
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

#[test]
fn private_changes_use_the_same_protected_revision_even_with_an_identical_contact() {
    use permissions::{record, reference, CHAT};
    let v = fixtures();
    let raw = bytes(&v["contact"]);
    let ready = Entry {
        instance: 21,
        revision: 5,
        history: raw[..history::ENDS[1]].to_vec(),
        private: vec![record(&v, "mac"), record(&v, "phone")],
        reserved: None,
    };
    let mut a = Anchor {
        current: ready.clone(),
        exclusive: true,
    };
    let mut latest = ready.clone();
    let mut held = None;
    for name in ["linked", "withdrawMac"] {
        let bytes = record(&v, name);
        let p = &bytes[..bytes.len() - SIG];
        let staged = latest.stage(Permission, p).unwrap();
        assert!(latest.stage(PublicHistory, p).is_none());
        assert!(a.authorize(&staged, Permission, p).is_none());
        a.advance(&latest, &staged).unwrap();
        assert!(a.authorize(&staged, PublicHistory, p).is_none());
        assert_eq!(a.authorize(&staged, Permission, p), Some(p));
        assert!(staged.finish(&sign_test(1, "history", p)).is_none());
        let next = staged.finish(&bytes).unwrap();
        assert!(a.export(&next).is_none());
        a.advance(&staged, &next).unwrap();
        assert_eq!(a.export(&next), Some(ready.history.as_slice()));
        assert!(a.export(&latest).is_none());
        latest = next;
        if name == "linked" {
            held = Some(latest.clone());
        }
    }
    let stale = held.unwrap();
    let g = reference(&v, "mac");
    let j = reference(&v, "linked");
    assert_eq!(latest.history, stale.history);
    assert!(stale.authority().unwrap().signer(&g, CHAT).is_some());
    assert!(stale.authority().unwrap().a2(&j).is_some());
    assert!(latest.authority().unwrap().signer(&g, CHAT).is_none());
    assert!(latest.authority().unwrap().a2(&j).is_none());
    assert!(a.resume(&stale).is_none());
    assert!(a
        .resume(&Entry {
            revision: latest.revision,
            ..stale
        })
        .is_none());
    assert!(a.resume(&latest).is_some());
    let public = history::issue(&latest.history, 1, 3, &[]);
    let retire = &public[latest.history.len() + 2..];
    let staged = latest
        .stage(PublicHistory, &retire[..retire.len() - SIG])
        .unwrap();
    let retired = staged.finish(retire).unwrap();
    assert_eq!(retired.private, latest.private);
    assert!(retired.authority().unwrap().contact.retired);
}

#[test]
fn registry_change_reserves_survivors_and_omissions_before_signing() {
    use permissions::{record, reference, CHAT, DOCUMENT};
    let v = fixtures();
    let raw = bytes(&v["contact"]);
    let base = history::ENDS[2];
    let ready = Entry {
        instance: 41,
        revision: 115,
        history: raw[..base].to_vec(),
        private: ["mac", "phone", "linked", "recovery"]
            .map(|n| record(&v, n))
            .into(),
        reserved: None,
    };
    let mut a = Anchor {
        current: ready.clone(),
        exclusive: true,
    };
    let cert = record(&v, "replacement");
    let staged = ready.stage(Permission, &cert[..cert.len() - SIG]).unwrap();
    a.advance(&ready, &staged).unwrap();
    let pending = staged.finish(&cert).unwrap();
    a.advance(&staged, &pending).unwrap();
    let mac = reference(&v, "mac");
    let phone = reference(&v, "phone");
    let replacement = reference(&v, "replacement");
    let linked = reference(&v, "linked");
    let cold = reference(&v, "recovery");
    let before = pending.authority().unwrap();
    assert!(before.signer(&mac, CHAT).is_some());
    assert!(before.signer(&replacement, DOCUMENT).is_none());
    let frame = &raw[base + 2..history::ENDS[3]];
    let p = &frame[..frame.len() - SIG];
    for omit in [&[][..], &[phone], &[linked], &[mac, mac], &[mac, phone]] {
        assert!(pending.reserve(PublicHistory, p, omit).is_none());
    }
    let accidental = history::issue(&pending.history, 1, 11, &[]);
    assert!(pending
        .reserve(
            PublicHistory,
            &accidental[base + 2..accidental.len() - SIG],
            &[mac]
        )
        .is_none());
    let reserved = pending.reserve(PublicHistory, p, &[mac]).unwrap();
    a.advance(&pending, &reserved).unwrap();
    let mut different = p.to_vec();
    different[registry::CONTEXT + 1] ^= 1;
    assert!(a.authorize(&reserved, PublicHistory, &different).is_none());
    assert_eq!(a.authorize(&reserved, PublicHistory, p), Some(p));
    let mut incomplete = reserved.clone();
    incomplete.private.pop();
    assert!(a.resume(&incomplete).is_none());
    assert!(a.export(&pending).is_none());
    let done = reserved.finish(frame).unwrap();
    assert!(a.export(&done).is_none());
    a.advance(&reserved, &done).unwrap();
    assert_eq!(a.export(&done), Some(&raw[..history::ENDS[3]]));
    assert!(a.resume(&reserved).is_none());
    let latest = done.authority().unwrap();
    assert!(latest.signer(&mac, CHAT).is_none());
    assert!(latest.signer(&phone, CHAT).is_some());
    assert!(latest.signer(&replacement, DOCUMENT).is_some());
    assert!(latest.a2(&linked).is_none());
    assert!(latest.a2(&cold).is_some());
}
