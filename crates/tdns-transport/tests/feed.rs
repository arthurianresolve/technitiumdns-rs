use std::net::SocketAddr;
use std::time::{Duration, SystemTime};

use tdns_transport::feed::{FeedDownload, FeedDownloader, FeedFetchError, FeedUrl};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

const OLD_DATE: &str = "Mon, 14 Dec 2026 10:00:00 GMT";
const OLD_SECS: u64 = 1_797_242_400;

async fn awaitable_peer(reply: &'static [u8]) -> (SocketAddr, JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut request = String::new();
        loop {
            let begin = request.len();
            assert_ne!(reader.read_line(&mut request).await.unwrap(), 0);
            if &request[begin..] == "\r\n" {
                break;
            }
        }
        reader.into_inner().write_all(reply).await.unwrap();
        request
    });
    (addr, task)
}

fn url(addr: SocketAddr) -> FeedUrl {
    format!("http://{addr}/feed").parse().unwrap()
}

#[tokio::test]
async fn refresh_sends_conditional_get_and_distinguishes_download_from_not_modified() {
    let downloader = FeedDownloader::new(Duration::from_secs(2)).unwrap();
    let (addr, request) = awaitable_peer(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nLast-Modified: Mon, 14 Dec 2026 10:00:00 GMT\r\n\r\nabc").await;
    let downloaded = downloader.fetch(&url(addr), None, 3).await.unwrap();
    let request = request.await.unwrap().to_ascii_lowercase();
    assert!(request.starts_with("get /feed http/1.1\r\n"));
    assert!(request.contains("\r\naccept-encoding: identity\r\n"));
    assert!(!request.contains("\r\nif-modified-since:"));
    let FeedDownload::Downloaded {
        bytes,
        last_modified,
    } = downloaded
    else {
        panic!("expected a body")
    };
    assert_eq!(bytes, b"abc");
    assert_eq!(
        last_modified,
        Some(SystemTime::UNIX_EPOCH + Duration::from_secs(OLD_SECS))
    );

    let (addr, request) = awaitable_peer(b"HTTP/1.1 304 Not Modified\r\n\r\n").await;
    assert!(matches!(
        downloader
            .fetch(&url(addr), last_modified, 3)
            .await
            .unwrap(),
        FeedDownload::NotModified
    ));
    assert!(
        request
            .await
            .unwrap()
            .to_ascii_lowercase()
            .contains(&format!(
                "\r\nif-modified-since: {}\r\n",
                OLD_DATE.to_ascii_lowercase()
            ))
    );
}

#[tokio::test]
async fn feed_limits_content_length_and_streamed_body_size() {
    let downloader = FeedDownloader::new(Duration::from_secs(2)).unwrap();
    for response in [
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabcd".as_slice(),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n",
    ] {
        let (addr, request) = awaitable_peer(response).await;
        assert!(matches!(
            downloader.fetch(&url(addr), None, 3).await,
            Err(FeedFetchError::TooLarge)
        ));
        assert!(!request.await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn feed_distinguishes_redirect_failure_encoding_and_incomplete_body() {
    let downloader = FeedDownloader::new(Duration::from_secs(2)).unwrap();
    let (redirect, observed) =
        awaitable_peer(b"HTTP/1.1 302 Found\r\nLocation: /another\r\nContent-Length: 0\r\n\r\n")
            .await;
    assert!(
        matches!(downloader.fetch(&url(redirect), None, 100).await, Err(FeedFetchError::Status(status)) if status.as_u16() == 302)
    );
    assert!(!observed.await.unwrap().is_empty());
    let (unavailable, observed) =
        awaitable_peer(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n").await;
    assert!(
        matches!(downloader.fetch(&url(unavailable), None, 100).await, Err(FeedFetchError::Status(status)) if status.as_u16() == 503)
    );
    assert!(!observed.await.unwrap().is_empty());
    let (encoded, observed) = awaitable_peer(
        b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\nabc",
    )
    .await;
    assert!(matches!(
        downloader.fetch(&url(encoded), None, 100).await,
        Err(FeedFetchError::UnsupportedEncoding)
    ));
    assert!(!observed.await.unwrap().is_empty());
    let (incomplete, observed) =
        awaitable_peer(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabc").await;
    assert!(matches!(
        downloader.fetch(&url(incomplete), None, 100).await,
        Err(FeedFetchError::Request(_))
    ));
    assert!(!observed.await.unwrap().is_empty());
}

#[tokio::test]
async fn feed_deadline_includes_body_and_hides_request_url() {
    let downloader = FeedDownloader::new(Duration::from_millis(500)).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let source: FeedUrl = format!(
        "http://{}/feed?token=synthetic-secret",
        listener.local_addr().unwrap()
    )
    .parse()
    .unwrap();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        while reader.read_line(&mut line).await.unwrap() != 0 {
            if line == "\r\n" {
                break;
            }
            line.clear();
        }
        reader
            .get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabc")
            .await
            .unwrap();
        std::future::pending::<()>().await;
    });
    let result = tokio::time::timeout(Duration::from_secs(3), downloader.fetch(&source, None, 100))
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(&result, FeedFetchError::Request(error) if error.is_timeout() && error.url().is_none())
    );
    assert!(!result.to_string().contains("synthetic-secret"));
    task.abort();
}

#[tokio::test]
async fn rejects_unsupported_sources_and_unrepresentable_conditional_dates() {
    for source in [
        "file:///etc/hosts",
        "https://example.test/a#fragment",
        "http://sensitive@example.test/",
        "ftp://example.test/",
    ] {
        assert!(matches!(
            source.parse::<FeedUrl>(),
            Err(FeedFetchError::InvalidUrl)
        ));
    }
    let downloader = FeedDownloader::new(Duration::from_secs(2)).unwrap();
    let source = url("127.0.0.1:1".parse().unwrap());
    for time in [
        SystemTime::UNIX_EPOCH - Duration::from_secs(1),
        SystemTime::UNIX_EPOCH + Duration::from_secs(253_402_300_800),
    ] {
        assert!(matches!(
            downloader.fetch(&source, Some(time), 1).await,
            Err(FeedFetchError::InvalidConditionalDate)
        ));
    }
}
