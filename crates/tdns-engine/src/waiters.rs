use std::collections::HashMap;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::Mutex;

pub(super) struct Budget {
    limit: NonZeroUsize,
    active: Mutex<HashMap<IpAddr, usize>>,
}

pub(super) struct Permit<'a> {
    budget: &'a Budget,
    client: IpAddr,
}

impl Budget {
    pub(super) fn new(limit: NonZeroUsize) -> Self {
        Self {
            limit,
            active: Mutex::default(),
        }
    }

    pub(super) fn enter(&self, client: IpAddr) -> Option<Permit<'_>> {
        let client = client.to_canonical();
        let mut active = self.active.lock().unwrap();
        let count = active.entry(client).or_default();
        if *count >= self.limit.get() {
            return None;
        }
        *count += 1;
        Some(Permit {
            budget: self,
            client,
        })
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        let mut active = self.budget.active.lock().unwrap();
        let count = active.get_mut(&self.client).unwrap();
        *count -= 1;
        if *count == 0 {
            active.remove(&self.client);
        }
    }
}

#[test]
fn s05_admission_001_client_budget_reclaims_slots_and_merges_mapped_addresses() {
    let budget = Budget::new(NonZeroUsize::new(1).unwrap());
    let first = "192.0.2.1".parse().unwrap();
    let permit = budget.enter(first).unwrap();
    assert!(budget.enter("::ffff:192.0.2.1".parse().unwrap()).is_none());
    assert!(budget.enter("192.0.2.2".parse().unwrap()).is_some());
    drop(permit);
    assert!(budget.enter(first).is_some());
    assert!(budget.active.lock().unwrap().is_empty());
}
