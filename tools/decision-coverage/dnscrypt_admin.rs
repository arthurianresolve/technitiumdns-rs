// Runs in the collector's disposable directory with synthetic key material.
#[cfg(test)]
async fn admin_extension_cases() {
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32;
    let public = [
        145, 162, 138, 11, 116, 56, 21, 147, 164, 217, 70, 149, 121, 32, 137, 38, 175, 200, 173,
        130, 200, 131, 155, 118, 68, 53, 155, 158, 186, 154, 75, 58,
    ];
    let stamp =
        tdns_dnscrypt::Stamp::new("127.0.0.1:443".parse().unwrap(), public, "2.example").unwrap();
    let bundle = tdns_dnscrypt::issue(&[13; 32], 1, t - 1, t + 300).unwrap();
    fs::write("bundle", bundle.as_slice()).unwrap();
    let conf = crate::dns::Config {
        crypt: Some("127.0.0.1:0".parse().unwrap()),
        stamp: Some(stamp),
        bundle: Some("bundle".into()),
        ..Default::default()
    };
    let listeners = conf
        .bind(tdns_transport::IngressLimits::default())
        .await
        .unwrap();
    let mark = |id: &str| eprintln!("DC-CASE {id}");
    for id in [
        "private",
        "not-file",
        "mode",
        "size",
        "first-lf",
        "second-lf",
        "same",
        "hex",
    ] {
        let mut bytes = format!("{}\n{}\n", "a".repeat(64), "b".repeat(64)).into_bytes();
        match id {
            "first-lf" => bytes[64] = b' ',
            "second-lf" => bytes[129] = b' ',
            "same" => bytes[65..129].fill(b'a'),
            "hex" => bytes[0] = b'G',
            "size" => bytes.truncate(129),
            _ => {}
        }
        fs::write("tokens", bytes).unwrap();
        fs::set_permissions(
            "tokens",
            fs::Permissions::from_mode(if id == "mode" { 0o644 } else { 0o600 }),
        )
        .unwrap();
        let file = if id == "not-file" { "." } else { "tokens" };
        mark(id);
        assert_eq!(
            Access::load(file.into(), &listeners).is_ok(),
            id == "private"
        );
    }
    let local = "127.0.0.1:8080".parse().unwrap();
    let (channel, rx) = mpsc::channel(1);
    drop(rx);
    let mut tokens = Zeroizing::new([b'a'; 130]);
    tokens[65..129].fill(b'b');
    let access = Access { tokens, channel };
    mark("health");
    assert!(
        access
            .respond(b"GET /healthz HTTP/1.1\r\n\r\n", local)
            .await
            .is_none()
    );
    for (id, header, body, status) in [
        ("ok", "Content-Length: 0", "", "200"),
        ("body", "Content-Length: 0", "x", "400"),
        ("host", "Content-Length: 0", "", "400"),
        ("hosts", "Host: 127.0.0.1:8080", "", "400"),
        ("te", "Transfer-Encoding: chunked", "", "400"),
        ("cl", "Content-Length: 1", "", "400"),
        ("origin", "Origin: http://other.invalid", "", "400"),
        ("local", "Origin: http://127.0.0.1:8080", "", "200"),
        ("other", "X-Example: 1", "", "200"),
    ] {
        let host = if id == "host" {
            "other.invalid"
        } else {
            "127.0.0.1:8080"
        };
        let raw = format!("GET /dnscrypt HTTP/1.1\r\nHost: {host}\r\n{header}\r\n\r\n{body}");
        mark(id);
        assert!(
            access
                .respond(raw.as_bytes(), local)
                .await
                .unwrap()
                .starts_with(format!("HTTP/1.1 {status}").as_bytes())
        );
    }
    for (id, method) in [
        ("status-busy", "GET /dnscrypt/status"),
        ("reload-busy", "POST /dnscrypt/reload"),
    ] {
        let raw = format!(
            "{method} HTTP/1.1\r\nHost: {local}\r\nAuthorization: Bearer {}\r\n\r\n",
            "b".repeat(64)
        );
        mark(id);
        assert!(
            access
                .respond(raw.as_bytes(), local)
                .await
                .unwrap()
                .starts_with(b"HTTP/1.1 503")
        );
    }
}
