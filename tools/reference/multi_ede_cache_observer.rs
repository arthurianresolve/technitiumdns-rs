// Development-only overlay for the frozen S05-MULTI-EDE-BOUND replay.
async fn observe_multi_ede_cache(
    peer: &PeerForwarder,
    request: &Datagram,
    phase: &str,
    rcode: Option<u16>,
) {
    let Some((name, _, _)) = request.single_question() else {
        return;
    };
    if name.to_ascii() != "oversized-ede.lab.example." {
        return;
    }
    let Some(path) = std::env::var_os("TDNS_SYNTHETIC_MULTI_EDE_CACHE") else {
        return;
    };
    let (entries, bytes) = {
        let cache = peer.cache.lock().await;
        (cache.len(), cache.bytes())
    };
    let (invalid_entries, invalid_bytes) = {
        let invalid = peer.invalid_responses.lock().await;
        (invalid.entries.len(), invalid.bytes)
    };
    let single_flights = peer.flights.lock().await.len();
    let multi_flights = peer.multi_flights.lock().await.len();
    let snapshot = serde_json::json!({
        "pid": std::process::id(), "phase": phase, "name": name.to_ascii(),
        "rcode": rcode, "entries": entries, "bytes": bytes,
        "invalid_entries": invalid_entries, "invalid_bytes": invalid_bytes,
        "single_flights": single_flights, "multi_flights": multi_flights,
    });
    use std::io::Write;
    let mut output = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .expect("open synthetic multi-EDE cache observations");
    writeln!(output, "{snapshot}").expect("write synthetic multi-EDE cache observation");
}
