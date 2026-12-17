//! Optional loopback control surface for the configured DNSCrypt listener.
use crate::dns::Listener;
use std::{
    io::{self, Read},
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::Arc,
};
use subtle::ConstantTimeEq;
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

pub enum Command {
    Status(oneshot::Sender<Arc<tdns_dnscrypt::Server>>),
    Reload(oneshot::Sender<bool>),
}

pub struct Access {
    tokens: Zeroizing<[u8; 130]>,
    channel: mpsc::Sender<Command>,
}

fn reply(status: &str, mime: &str, body: &str) -> Vec<u8> {
    format!("HTTP/1.1 {status}\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\n\r\n{body}",body.len()).into_bytes()
}
fn error(status: &str) -> Vec<u8> {
    reply(status, "text/plain", status)
}

impl Access {
    pub fn load(path: PathBuf, listeners: &[Listener]) -> io::Result<Arc<Self>> {
        let bad = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "DNSCrypt admin requires a listener and a private two-token access file",
            )
        };
        let channel = listeners
            .iter()
            .find_map(|l| match l {
                Listener::Crypt(_, _, _, _, _, tx, _) => Some(tx.clone()),
                _ => None,
            })
            .ok_or_else(bad)?;
        let mut file = std::fs::File::open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 || meta.len() != 130 {
            return Err(bad());
        }
        let mut tokens = Zeroizing::new([0; 130]);
        file.read_exact(&mut *tokens)?;
        if tokens[64] != b'\n'
            || tokens[129] != b'\n'
            || tokens[..64] == tokens[65..129]
            || !tokens[..64]
                .iter()
                .chain(&tokens[65..129])
                .all(u8::is_ascii_hexdigit)
        {
            return Err(bad());
        }
        Ok(Arc::new(Self { tokens, channel }))
    }

    pub async fn respond(&self, bytes: &[u8], local: SocketAddr) -> Option<Vec<u8>> {
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut request = httparse::Request::new(&mut headers);
        let Ok(httparse::Status::Complete(n)) = request.parse(bytes) else {
            return Some(error("400 Bad Request"));
        };
        let path = request.path?;
        if !path.starts_with("/dnscrypt") {
            return None;
        }
        let mut hosts = request
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("host"));
        let host = local.to_string();
        if n != bytes.len()
            || hosts.next().map(|h| h.value) != Some(host.as_bytes())
            || hosts.next().is_some()
            || request.headers.iter().any(|h| {
                h.name.eq_ignore_ascii_case("transfer-encoding")
                    || (h.name.eq_ignore_ascii_case("content-length") && h.value != b"0")
                    || (h.name.eq_ignore_ascii_case("origin")
                        && h.value != format!("http://{local}").as_bytes())
            })
        {
            return Some(error("400 Bad Request"));
        }
        let write = match (request.method?, path) {
            ("GET", "/dnscrypt") => {
                return Some(reply(
                    "200 OK",
                    "text/html; charset=utf-8",
                    include_str!("crypt_admin.html"),
                ));
            }
            ("GET", "/dnscrypt/app.js") => {
                return Some(reply(
                    "200 OK",
                    "text/javascript",
                    include_str!("crypt_admin.js"),
                ));
            }
            ("GET", "/dnscrypt/status") => false,
            ("POST", "/dnscrypt/reload") => true,
            _ => return Some(error("404 Not Found")),
        };
        let mut auth = request
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("authorization"));
        let value = auth
            .next()
            .and_then(|h| h.value.strip_prefix(b"Bearer "))
            .unwrap_or_default();
        let operator = bool::from(self.tokens[65..129].ct_eq(value));
        let reader = bool::from(self.tokens[..64].ct_eq(value));
        let recognized = operator || reader;
        let duplicate = auth.next().is_some();
        if duplicate || !recognized {
            return Some(error("401 Unauthorized"));
        }
        if write && !operator {
            eprintln!("DNSCrypt admin role=reader action=reload result=denied");
            return Some(error("403 Forbidden"));
        }
        let busy = || error("503 Service Unavailable");
        if write {
            let (send, recv) = oneshot::channel();
            if self.channel.try_send(Command::Reload(send)).is_err() {
                return Some(busy());
            }
            eprintln!("DNSCrypt admin role=operator action=reload result=submitted");
            return Some(match recv.await {
                Ok(true) => reply("200 OK", "application/json", r#"{"applied":true}"#),
                Ok(false) => error("409 Conflict"),
                Err(_) => busy(),
            });
        }
        let (send, recv) = oneshot::channel();
        if self.channel.try_send(Command::Status(send)).is_err() {
            return Some(busy());
        }
        let Ok(server) = recv.await else {
            return Some(busy());
        };
        let schedule = server
            .schedule()
            .into_iter()
            .map(|(suite, serial, start, end)| {
                serde_json::json!({"suite": suite, "serial": serial, "start": start, "end": end})
            })
            .collect::<Vec<_>>();
        let data = serde_json::json!({
            "stamp": server.stamp(), "certificates": schedule, "canReload": operator,
        });
        Some(reply("200 OK", "application/json", &data.to_string()))
    }
}

#[tokio::test]
async fn dnscrypt_permission_cases() {
    let (channel, mut receiver) = mpsc::channel(1);
    let mut tokens = Zeroizing::new([b'a'; 130]);
    tokens[65..129].fill(b'b');
    let access = Access { tokens, channel };
    let local = "127.0.0.1:8080".parse().unwrap();
    // Rejecting the bundle in the mock distinguishes dispatch from denial.
    for (id, value, write, duplicate, expected) in [
        ("unknown", "c", false, false, 401),
        ("duplicate", "a", false, true, 401),
        ("reader", "a", false, false, 503),
        ("denied", "a", true, false, 403),
        ("operator", "b", true, false, 409),
    ] {
        let path = if write {
            "POST /dnscrypt/reload"
        } else {
            "GET /dnscrypt/status"
        };
        let auth = format!("Authorization: Bearer {}\r\n", value.repeat(64));
        let raw = format!(
            "{path} HTTP/1.1\r\nHost: {local}\r\n{auth}{}\r\n",
            if duplicate { &auth } else { "" }
        );
        eprintln!("DC-CASE {id}");
        let mut sent = false;
        let reply = access.respond(raw.as_bytes(), local);
        tokio::pin!(reply);
        let result = tokio::select! {
            result=&mut reply=>result,
            cmd=receiver.recv()=>{
                sent=true;
                match cmd.unwrap(){
                    Command::Reload(tx)=>{assert_eq!(id,"operator");tx.send(false).unwrap();}
                    Command::Status(tx)=>{assert_eq!(id,"reader");drop(tx);}
                }
                reply.await
            }
        };
        assert_eq!(sent, matches!(id, "reader" | "operator"));
        assert!(receiver.try_recv().is_err());
        assert!(
            result
                .unwrap()
                .starts_with(format!("HTTP/1.1 {expected} ").as_bytes())
        );
    }
}
