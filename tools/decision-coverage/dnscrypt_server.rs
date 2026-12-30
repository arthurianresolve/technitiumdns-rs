// Prepare each boundary independently, then exercise the actual admission or pruning code.
#[cfg(test)]
pub(super) fn exercise_state(stamp: Stamp, bundle: &[u8]) {
    let point = *public_key(&[4; 32]).as_bytes();
    let shared_key =
        |resources| SharedKey::new(Shared::new(2, point, &[5; 32]).unwrap(), resources);
    let peer = |id: u32| {
        let mut b = [0; 32];
        b[..4].copy_from_slice(&id.to_be_bytes());
        (point, b, 2)
    };
    for (id, count) in [
        ("under-limit", 511),
        ("key-limit", 512),
        ("nonce-limit", 8192),
    ] {
        let mut state = State::new(Arc::new(ResourceCounters::default()));
        let shared = shared_key(state.resources.clone());
        for i in 0..count {
            let item = (peer(i), [0; 12]);
            state.seen.insert(item);
            state.recent.push_back(item);
            if i >= count.saturating_sub(512) {
                state.order.push_back(peer(i));
                state.keys.insert(peer(i), shared.clone());
            }
        }
        eprintln!("DC-CASE {id}");
        state.admit(peer(count), shared, [0; 12]).unwrap();
        assert_eq!(state.order.len(), 512);
        assert_eq!(state.keys.len(), 512);
        assert_eq!(state.keys.contains_key(&peer(0)), count < 512);
        assert_eq!(state.seen.contains(&(peer(0), [0; 12])), count < 8192);
        assert_eq!(state.recent.len(), state.seen.len());
    }
    for id in ["keep", "remove-key", "remove-suite"] {
        let s = Server::new(stamp.clone(), bundle).unwrap();
        let k = s.entries[0].cert.key;
        let peer = (
            if id == "remove-key" { point } else { k },
            point,
            if id == "remove-suite" { 1 } else { 2 },
        );
        s.state
            .lock()
            .unwrap()
            .admit(peer, shared_key(s.resources.clone()), [1; 12])
            .unwrap();
        eprintln!("DC-CASE {id}");
        s.retain_keys(&s.entries).unwrap();
        let state = s.state.lock().unwrap();
        assert_eq!(state.keys.contains_key(&peer), id == "keep");
        assert_eq!(state.order.contains(&peer), id == "keep");
    }
}
