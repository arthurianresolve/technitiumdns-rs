//! HTTP/2 actions for the controlled DoH peer; none are used by the daemon.
use super::*;

pub(super) async fn serve<T: AsyncRead + AsyncWrite + Unpin>(
    stream: T,
    id: usize,
    window: Option<u32>,
    counts: Arc<Counts>,
    seen: mpsc::Sender<Request>,
    partial: mpsc::Sender<PartialPost>,
    progress: Arc<Progress>,
) {
    let mut builder = h2::server::Builder::new();
    if window.is_some() {
        builder.initial_window_size(1);
    }
    let mut connection = builder.handshake(stream).await.unwrap();
    let mut ping = connection.ping_pong().unwrap();
    let mut ordinal = 0;
    while let Some(Ok((request, mut response))) = connection.accept().await {
        assert_eq!(request.method(), http::Method::POST);
        assert_eq!(request.uri().path(), "/dns-query");
        counts.headers.fetch_add(1, Ordering::SeqCst);
        ordinal += 1;
        if let Some(window) = window.filter(|_| id == 1 && ordinal == 2) {
            reset_partial(&mut connection, id, window, request, response, &partial).await;
            continue;
        }
        let mut body = request.into_body();
        let mut wire = Vec::new();
        loop {
            let chunk = tokio::select! {
                chunk = body.data() => chunk,
                extra = connection.accept() => panic!("concurrent request before full body: {extra:?}"),
            };
            let Some(chunk) = chunk else { break };
            let chunk = chunk.unwrap();
            wire.extend_from_slice(&chunk);
            body.flow_control().release_capacity(chunk.len()).unwrap();
        }
        counts.complete.fetch_add(1, Ordering::SeqCst);
        if window == Some(0) && id == 1 && ordinal == 1 {
            // Witness the SETTINGS write before queueing PING, so PONG cannot
            // overtake the client's application of the zero stream window.
            // h2 permits another SETTINGS only after the previous one is
            // acknowledged. A complete priming POST can precede that ACK.
            let wanted = timeout(
                WAIT,
                std::future::poll_fn(|cx| {
                    if let Poll::Ready(closed) = connection.poll_closed(cx) {
                        panic!(
                            "connection closed before initial SETTINGS acknowledgement: {closed:?}"
                        );
                    }
                    match connection.set_initial_window_size(0) {
                        Ok(()) => {
                            let written = progress.settings.load(Ordering::SeqCst);
                            assert_eq!(written, 1);
                            Poll::Ready(written + 1)
                        }
                        // For a valid window, this API's only error is a pending
                        // previous SETTINGS. poll_closed registered the wakeup.
                        Err(_) => Poll::Pending,
                    }
                }),
            )
            .await
            .unwrap();
            tokio::select! {
                _ = progress.until(&progress.settings, wanted) => {},
                extra = connection.accept() => panic!("connection changed before SETTINGS write: {extra:?}"),
            }
            tokio::select! {
                pong = ping.ping(h2::Ping::opaque()) => { pong.unwrap(); }
                extra = connection.accept() => panic!("connection changed before SETTINGS/PING witness: {extra:?}"),
            }
        }
        let query = Message::from_vec(&wire).unwrap();
        assert_eq!(query.metadata.id, 0);
        assert_eq!(query.queries.len(), 1);
        let (reply, result) = oneshot::channel();
        seen.send(Request {
            connection: id,
            query,
            response: reply,
        })
        .unwrap();
        let action = tokio::select! {
            action = result => action.unwrap(),
            extra = connection.accept() => { assert!(!matches!(extra, Some(Ok(_)))); break; }
        };
        match action {
            Action::Reset => response.send_reset(h2::Reason::INTERNAL_ERROR),
            Action::Answer(wire) => {
                let headers = http::Response::builder()
                    .header("content-type", "application/dns-message")
                    .body(())
                    .unwrap();
                response
                    .send_response(headers, false)
                    .unwrap()
                    .send_data(bytes::Bytes::from(wire), true)
                    .unwrap();
            }
            Action::HoldEnd {
                wire,
                witnessed,
                release,
            } => {
                let wanted = progress.data.load(Ordering::SeqCst) + wire.len();
                let headers = http::Response::builder()
                    .header("content-type", "application/dns-message")
                    .body(())
                    .unwrap();
                let mut body = response.send_response(headers, false).unwrap();
                body.send_data(bytes::Bytes::from(wire), false).unwrap();
                tokio::select! {
                    _ = progress.until(&progress.data, wanted) => {},
                    extra = connection.accept() => panic!("connection ended before DATA write: {extra:?}"),
                }
                tokio::select! {
                    pong = ping.ping(h2::Ping::opaque()) => { pong.unwrap(); }
                    extra = connection.accept() => panic!("connection ended before DATA/PING witness: {extra:?}"),
                }
                witnessed.send(()).unwrap();
                tokio::select! {
                    reset = release => reset.unwrap(),
                    extra = connection.accept() => panic!("connection changed before controlled reset: {extra:?}"),
                }
                body.send_reset(h2::Reason::INTERNAL_ERROR);
            }
        }
    }
}

/// Withhold WINDOW_UPDATE at the declared incomplete-body boundary. The
/// priming exchange has established the window before the next POST arrives.
async fn reset_partial<T: AsyncRead + AsyncWrite + Unpin>(
    connection: &mut h2::server::Connection<T, bytes::Bytes>,
    id: usize,
    window: u32,
    request: http::Request<h2::RecvStream>,
    mut response: h2::server::SendResponse<bytes::Bytes>,
    seen: &mpsc::Sender<PartialPost>,
) {
    let declared_length = request.headers()[http::header::CONTENT_LENGTH]
        .to_str()
        .unwrap()
        .parse::<usize>()
        .unwrap();
    assert!((12..=4096).contains(&declared_length));
    let mut body = request.into_body();
    let wire = if window == 0 {
        Vec::new()
    } else {
        tokio::select! {
            chunk = body.data() => chunk.unwrap().unwrap().to_vec(),
            extra = connection.accept() => panic!("connection changed before partial DATA: {extra:?}"),
        }
    };
    assert_eq!(wire.len(), window as usize);
    assert!(!body.is_end_stream());
    let (reset, command) = oneshot::channel();
    seen.send(PartialPost {
        connection: id,
        wire,
        declared_length,
        reset,
    })
    .unwrap();
    tokio::select! {
        reset = command => reset.unwrap(),
        chunk = body.data() => panic!("body advanced without stream credit: {chunk:?}"),
        extra = connection.accept() => panic!("connection changed before partial reset: {extra:?}"),
    }
    response.send_reset(h2::Reason::INTERNAL_ERROR);
}
