//! Local online publication through the daemon's existing authority writer.
use std::{
    collections::BTreeSet,
    fmt::Write as _,
    fs,
    io::{self, Read, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::UnixStream as Client,
    },
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tdns_authority::{MAX_BYTES, Snapshot, Store};
use tdns_resolver::ForwarderNames;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::watch,
    task::{JoinSet, spawn_blocking},
    time::timeout,
};

const SOCKET: &str = "authority-control.sock";
const HEADER_LIMIT: usize = 2 * 1024 * 1024;
const RESPONSE_LIMIT: usize = 16 * 1024 * 1024;
const BUDGET: Duration = Duration::from_secs(5);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pub operation: String,
    pub expected_digest: Option<String>,
    pub expected_base_generation: Option<u64>,
    pub confirmed_removals: BTreeSet<String>,
    #[serde(default)]
    pub confirmed_view_removals: BTreeSet<(String, String)>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    output: Option<String>,
    error: Option<String>,
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn size(value: u32, limit: usize) -> io::Result<usize> {
    let value = value as usize;
    if value > limit {
        return Err(invalid("authority control frame exceeds its budget"));
    }
    Ok(value)
}

pub(crate) fn client(state: &Path, request: &Request, manifest: &[u8]) -> io::Result<String> {
    if manifest.len() > MAX_BYTES {
        return Err(invalid("authority manifest exceeds its budget"));
    }
    let header = serde_json::to_vec(request)?;
    if header.len() > HEADER_LIMIT {
        return Err(invalid("authority control header exceeds its budget"));
    }
    let mut socket = Client::connect(state.join(SOCKET))?;
    socket.set_read_timeout(Some(BUDGET * 2))?;
    socket.set_write_timeout(Some(BUDGET * 2))?;
    socket.write_all(&(header.len() as u32).to_be_bytes())?;
    socket.write_all(&header)?;
    socket.write_all(&(manifest.len() as u32).to_be_bytes())?;
    socket.write_all(manifest)?;
    let mut length = [0; 4];
    socket.read_exact(&mut length)?;
    let mut bytes = vec![0; size(u32::from_be_bytes(length), RESPONSE_LIMIT)?];
    socket.read_exact(&mut bytes)?;
    let response: Response = serde_json::from_slice(&bytes)?;
    match (response.output, response.error) {
        (Some(output), None) => Ok(output),
        (None, Some(error)) => Err(invalid(&error)),
        _ => Err(invalid("invalid authority control response")),
    }
}

struct SocketFile {
    path: PathBuf,
    device: u64,
    inode: u64,
}
impl Drop for SocketFile {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path)
            .is_ok_and(|m| m.dev() == self.device && m.ino() == self.inode)
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub(crate) fn start(
    store: Arc<Store>,
    state: &Path,
    routes: ForwarderNames,
    services: &mut JoinSet<io::Result<()>>,
    stop: watch::Receiver<bool>,
) -> io::Result<()> {
    let state = state.canonicalize()?;
    if fs::metadata(&state)?.permissions().mode() & 0o077 != 0 {
        return Err(invalid(
            "authority control requires a private state directory (mode 0700)",
        ));
    }
    let path = state.join(SOCKET);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_socket() => fs::remove_file(&path)?,
        Ok(_) => return Err(invalid("authority control path contains a non-socket file")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    let listener = UnixListener::bind(&path)?;
    let metadata = fs::symlink_metadata(&path)?;
    let guard = SocketFile {
        path: path.clone(),
        device: metadata.dev(),
        inode: metadata.ino(),
    };
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    services.spawn(async move {
        let _guard = guard;
        let shutdown = crate::wait_for_shutdown(stop.clone());
        tokio::pin!(shutdown);
        loop {
            let (mut socket, _) = tokio::select! {
                biased;
                _ = &mut shutdown => return Ok(()),
                result = listener.accept() => result?,
            };
            let request = tokio::select! {
                biased;
                _ = &mut shutdown => return Ok(()),
                result = timeout(BUDGET, read_request(&mut socket)) => result,
            };
            let result = match request {
                Ok(Ok((request, bytes))) => {
                    let store = Arc::clone(&store);
                    let routes = routes.clone();
                    let cancel = stop.clone();
                    let deadline = Instant::now() + BUDGET;
                    // Join the writer even if the client disconnects. Its final
                    // check admits the rename, after which durability must finish.
                    spawn_blocking(move || {
                        evaluate(&store, request, &bytes, &routes, || {
                            if *cancel.borrow() || cancel.has_changed().is_err() {
                                return Err(io::Error::new(
                                    io::ErrorKind::Interrupted,
                                    "publication cancelled",
                                ));
                            }
                            if Instant::now() >= deadline {
                                return Err(io::Error::new(
                                    io::ErrorKind::TimedOut,
                                    "publication deadline expired",
                                ));
                            }
                            Ok(())
                        })
                    })
                    .await
                    .map_err(io::Error::other)?
                }
                Ok(Err(error)) => Err(error),
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "control request deadline expired",
                )),
            };
            let response = match result {
                Ok(output) => Response {
                    output: Some(output),
                    error: None,
                },
                Err(error) => Response {
                    output: None,
                    error: Some(error.to_string()),
                },
            };
            let mut encoded = serde_json::to_vec(&response)?;
            if encoded.len() > RESPONSE_LIMIT {
                encoded = serde_json::to_vec(&Response {
                    output: None,
                    error: Some("authority preview exceeds its response budget".into()),
                })?;
            }
            // A disconnected operator must not stop DNS or the control service.
            let _ = timeout(BUDGET, async {
                socket
                    .write_all(&(encoded.len() as u32).to_be_bytes())
                    .await?;
                socket.write_all(&encoded).await
            })
            .await;
        }
    });
    Ok(())
}

async fn read_request(socket: &mut UnixStream) -> io::Result<(Request, Vec<u8>)> {
    let header_size = size(socket.read_u32().await?, HEADER_LIMIT)?;
    let mut header = vec![0; header_size];
    socket.read_exact(&mut header).await?;
    let request = serde_json::from_slice(&header)?;
    let manifest_size = size(socket.read_u32().await?, MAX_BYTES)?;
    let mut bytes = vec![0; manifest_size];
    socket.read_exact(&mut bytes).await?;
    Ok((request, bytes))
}

fn evaluate(
    store: &Store,
    request: Request,
    bytes: &[u8],
    routes: &ForwarderNames,
    check: impl Fn() -> io::Result<()>,
) -> io::Result<String> {
    check()?;
    if request.operation != "preview" && request.operation != "approve" {
        return Err(invalid("unsupported authority operation"));
    }
    let digest = Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let preview = store.preview(bytes)?;
    let candidate = Snapshot::parse(bytes)?;
    let (base, generation) = preview.generations();
    if !preview.is_exact_replay() {
        store.snapshot().validate_successor(&candidate)?;
    }
    candidate.check_forwarders(|name| routes.contains(name))?;
    check()?;
    if request.operation == "approve" {
        if request.expected_digest.as_deref() != Some(&digest)
            || request.expected_base_generation != Some(base)
        {
            return Err(invalid(
                "authority digest or base generation differs from the review",
            ));
        }
        let removals = preview
            .changes()
            .iter()
            .filter(|change| change.after.is_none())
            .filter(|change| change.view.is_none())
            .map(|change| change.origin.clone())
            .collect::<BTreeSet<_>>();
        let view_removals = preview
            .changes()
            .iter()
            .filter(|change| change.after.is_none())
            .filter_map(|change| {
                change
                    .view
                    .as_ref()
                    .map(|view| (view.clone(), change.origin.clone()))
            })
            .collect::<BTreeSet<_>>();
        if removals != request.confirmed_removals
            || view_removals != request.confirmed_view_removals
        {
            return Err(invalid(
                "confirm exactly the default and scoped zone removals",
            ));
        }
        store.publish_preview(preview, check, |snapshot| {
            snapshot.check_forwarders(|name| routes.contains(name))
        })?;
        return Ok(format!(
            "Published authority generation {generation} ({digest})."
        ));
    }
    if request.expected_digest.is_some()
        || request.expected_base_generation.is_some()
        || !request.confirmed_removals.is_empty()
        || !request.confirmed_view_removals.is_empty()
    {
        return Err(invalid("preview does not accept approval arguments"));
    }
    let mut output = format!(
        "Authority publication preview\nmanifest sha256: {digest}\ngeneration: {base} -> {generation}\n"
    );
    let (before, after) = preview.locally_served_zones();
    writeln!(output, "locally served zones: {before} -> {after}").map_err(io::Error::other)?;
    for change in preview.view_changes() {
        writeln!(
            output,
            "View {}: {:?} -> {:?}",
            change.name, change.before, change.after
        )
        .map_err(io::Error::other)?;
    }
    for change in preview.changes() {
        writeln!(
            output,
            "Zone {}\n  before: {:?}\n  after: {:?}",
            change.display_name(),
            change.before,
            change.after
        )
        .map_err(io::Error::other)?;
        for rrset in &change.rrsets {
            writeln!(output, "  {} {}", rrset.name, rrset.record_type).map_err(io::Error::other)?;
            for record in &rrset.before {
                writeln!(output, "    - {record}").map_err(io::Error::other)?;
            }
            for record in &rrset.after {
                writeln!(output, "    + {record}").map_err(io::Error::other)?;
            }
        }
        if change.after.is_none() {
            if let Some(view) = &change.view {
                writeln!(output, "Add --confirm-remove-view {view} {}", change.origin)
                    .map_err(io::Error::other)?;
            } else {
                writeln!(output, "Add --confirm-remove {}", change.origin)
                    .map_err(io::Error::other)?;
            }
        }
        if output.len() > RESPONSE_LIMIT / 2 {
            return Err(invalid("authority preview exceeds its response budget"));
        }
    }
    writeln!(
        output,
        "Approve with --sha256 {digest} --base-generation {base}."
    )
    .map_err(io::Error::other)?;
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(operation: &str) -> Request {
        Request {
            operation: operation.into(),
            expected_digest: None,
            expected_base_generation: None,
            confirmed_removals: BTreeSet::new(),
            confirmed_view_removals: BTreeSet::new(),
        }
    }

    #[tokio::test]
    async fn malformed_and_oversized_frames_are_rejected_without_allocating_the_body() {
        for bytes in [
            u32::MAX.to_be_bytes().to_vec(),
            [
                2u32.to_be_bytes().as_slice(),
                b"{}",
                &u32::MAX.to_be_bytes(),
            ]
            .concat(),
            [1u32.to_be_bytes().as_slice(), b"!"].concat(),
        ] {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            client.write_all(&bytes).await.unwrap();
            client.shutdown().await.unwrap();
            assert!(read_request(&mut server).await.is_err());
        }
        assert!(size(u32::MAX, RESPONSE_LIMIT).is_err());
    }

    #[tokio::test]
    async fn private_control_preserves_existing_files_and_removes_its_socket_on_shutdown() {
        let path =
            std::env::temp_dir().join(format!("tdns-control-cleanup-{}", std::process::id()));
        let store = Arc::new(Store::open(&path).unwrap());
        let mut services = JoinSet::new();
        let (sender, stop) = watch::channel(false);
        fs::write(path.join(SOCKET), b"preserve this file").unwrap();
        assert!(
            start(
                Arc::clone(&store),
                &path,
                ForwarderNames::default(),
                &mut services,
                stop.clone()
            )
            .is_err()
        );
        assert_eq!(fs::read(path.join(SOCKET)).unwrap(), b"preserve this file");
        fs::remove_file(path.join(SOCKET)).unwrap();
        start(
            Arc::clone(&store),
            &path,
            ForwarderNames::default(),
            &mut services,
            stop,
        )
        .unwrap();
        assert_eq!(
            fs::metadata(path.join(SOCKET))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        sender.send_replace(true);
        services.join_next().await.unwrap().unwrap().unwrap();
        assert!(!path.join(SOCKET).exists());
        drop(store);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn cancellation_and_removal_confirmation_leave_the_original_generation_active() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "tdns-live-review-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let store = Store::open(&path).unwrap();
        store.publish(br#"{"generation":1,"zones":[{"origin":"example.org.","serial":1,"primary":"ns.example.org.","records":[]}]}"#).unwrap();
        let bytes = br#"{"generation":2,"zones":[]}"#;
        let routes = ForwarderNames::default();
        let output = evaluate(&store, request("preview"), bytes, &routes, || Ok(())).unwrap();
        assert!(output.contains("--confirm-remove example.org."));
        assert_eq!(store.snapshot().generation(), 1);
        let mut approve = request("approve");
        approve.expected_digest = Some(
            Sha256::digest(bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
        );
        approve.expected_base_generation = Some(1);
        assert!(evaluate(&store, approve, bytes, &routes, || Ok(())).is_err());
        assert!(
            evaluate(&store, request("preview"), bytes, &routes, || {
                Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "synthetic cancellation",
                ))
            })
            .is_err()
        );
        assert!(evaluate(&store, request("unsupported"), bytes, &routes, || Ok(())).is_err());
        assert_eq!(store.snapshot().generation(), 1);
        let mut approve = request("approve");
        approve.expected_digest = Some(
            Sha256::digest(bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
        );
        approve.expected_base_generation = Some(1);
        approve.confirmed_removals.insert("example.org.".into());
        evaluate(&store, approve, bytes, &routes, || Ok(())).unwrap();
        assert_eq!(store.snapshot().generation(), 2);
        store.publish(br#"{"generation":3,"zones":[],"views":[{"name":"office","clients":["192.0.2.0/24"],"zones":[{"origin":"example.org.","serial":1,"primary":"ns.example.org.","records":[]}]}]}"#).unwrap();
        let bytes = br#"{"generation":4,"zones":[]}"#;
        let approval = || {
            let mut approve = request("approve");
            approve.expected_digest = Some(
                Sha256::digest(bytes)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect(),
            );
            approve.expected_base_generation = Some(3);
            approve
        };
        // A default-zone confirmation cannot authorize a scoped removal.
        let mut wrong = approval();
        wrong
            .confirmed_removals
            .insert("office/example.org.".into());
        assert!(evaluate(&store, wrong, bytes, &routes, || Ok(())).is_err());
        assert_eq!(store.snapshot().generation(), 3);
        let mut correct = approval();
        correct
            .confirmed_view_removals
            .insert(("office".into(), "example.org.".into()));
        evaluate(&store, correct, bytes, &routes, || Ok(())).unwrap();
        assert_eq!(store.snapshot().generation(), 4);
        drop(store);
        assert_eq!(Store::open(&path).unwrap().snapshot().generation(), 4);
        fs::remove_dir_all(path).unwrap();
    }
}
