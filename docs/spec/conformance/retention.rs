//! Accounting model only. It stores no secret bytes. A provider still has to
//! bound its private staging, implement erasure and commit these decisions
//! with ordinary authentication, consumption and replay state.
use super::{e, E};
use std::collections::BTreeMap;

#[derive(Clone, Copy, PartialOrd, Ord, PartialEq, Eq)]
enum Chain {
    Handshake,
    Application,
}
use Chain::*;

#[derive(Clone, Default)]
struct Epoch {
    heads: BTreeMap<(E, Chain), u32>,
    skipped: BTreeMap<(E, Chain, u32), u64>,
    last_checked: u64,
}

impl Epoch {
    fn expire(&mut self, clock: Option<u64>) -> Option<u64> {
        let Some(now) = clock.filter(|&n| n >= self.last_checked) else {
            // No usable deadline. A restored record cannot revive these keys.
            self.skipped.clear();
            return None;
        };
        self.last_checked = now;
        self.skipped.retain(|_, deadline| now < *deadline);
        Some(now)
    }

    // Called only for the correct sender and current epoch. No advance on
    // rejection. Ordinary in-order processing can still drain a full budget.
    fn receive(&mut self, who: E, chain: Chain, g: u32, clock: Option<u64>) -> Option<()> {
        let now = self.expire(clock)?;
        let next = self.heads.get(&(who, chain)).copied().unwrap_or(0);
        if g < next {
            return self.skipped.remove(&(who, chain, g)).map(|_| ());
        }
        let gap = g.checked_sub(next)?;
        let advance = g.checked_add(1)?;
        if gap > 128 {
            return None;
        }
        let mut staged = self.skipped.clone();
        staged.retain(|&(e, c, n), _| (who, chain) != (e, c) || g - n <= 128);
        if staged.len() + gap as usize > 1024
            || staged.keys().filter(|(e, _, _)| *e == who).count() + gap as usize > 128
        {
            return None;
        }
        for n in next..g {
            staged.insert((who, chain, n), now.checked_add(86400)?);
        }
        self.skipped = staged;
        self.heads.insert((who, chain), advance);
        Some(())
    }

    fn change_epoch(&mut self) {
        self.skipped.clear();
        self.heads.clear();
    }
}

#[test]
fn advance_window_and_retention_have_independent_bounds() {
    let mut g = Epoch::default();
    let a = e(1, 1);
    assert!(g.receive(a, Application, 129, Some(1)).is_none());
    assert!(g.heads.is_empty());
    g.receive(a, Application, 128, Some(1)).unwrap();
    assert_eq!(g.skipped.len(), 128);
    assert!(g.receive(a, Handshake, 1, Some(2)).is_none());
    g.receive(a, Application, 0, Some(2)).unwrap();
    assert!(g.receive(a, Application, 0, Some(2)).is_none());
    g.receive(a, Handshake, 1, Some(2)).unwrap();
    assert_eq!(g.skipped.len(), 128);
    for i in 2..=8 {
        g.receive(e(i, i), Application, 128, Some(3)).unwrap();
    }
    assert_eq!(g.skipped.len(), 1024);
    assert!(g.receive(e(9, 9), Handshake, 1, Some(3)).is_none());
    assert!(g.receive(e(9, 9), Handshake, 0, Some(3)).is_some());
    g.receive(a, Application, 130, Some(4)).unwrap();
    assert!(g.receive(a, Application, 1, Some(5)).is_none());
    assert!(g.receive(a, Application, 2, Some(5)).is_some());
    assert!(g.receive(a, Handshake, 0, Some(5)).is_some());
}

#[test]
fn restart_never_renews_a_skipped_generation() {
    let mut g = Epoch::default();
    let a = e(1, 1);
    g.receive(a, Application, 2, Some(100)).unwrap();
    g.receive(a, Handshake, 1, Some(200)).unwrap();
    let mut restored = g.clone();
    restored
        .receive(a, Application, 0, Some(100 + 86399))
        .unwrap();
    assert!(restored
        .receive(a, Application, 1, Some(100 + 86400))
        .is_none());
    assert_eq!(restored.skipped.len(), 1);
    restored.change_epoch();
    assert!(restored.skipped.is_empty() && restored.heads.is_empty());
    for clock in [None, Some(199)] {
        let mut r = g.clone();
        assert!(r.receive(a, Application, 0, clock).is_none());
        assert!(r.skipped.is_empty());
        assert!(r.receive(a, Application, 0, Some(202)).is_none());
    }
    let mut empty = Epoch::default();
    assert!(empty.receive(a, Application, 1, Some(u64::MAX)).is_none());
    assert!(empty.skipped.is_empty() && empty.heads.is_empty());
}
