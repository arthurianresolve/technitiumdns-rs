//! Bounded outbound HTTP fetches for operator-configured policy feeds.

use std::fmt;
use std::str::FromStr;
use std::time::{Duration, SystemTime};

use reqwest::header::{ACCEPT_ENCODING, CONTENT_ENCODING, IF_MODIFIED_SINCE, LAST_MODIFIED};
use reqwest::{Client, ClientBuilder, StatusCode, Url};
use sha2::{Digest, Sha256};

#[cfg(test)]
mod tests;

pub struct FeedUrl(Url);

impl FeedUrl {
    /// Identify the canonical URL without exposing its contents in cache paths.
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.0.as_str()).into()
    }

    /// Only separately configured, bounded URLs without a query string belong in reports.
    pub fn report_label(&self) -> Option<&str> {
        (self.0.query().is_none() && self.0.as_str().len() <= 1024).then(|| self.0.as_str())
    }
}

impl FromStr for FeedUrl {
    type Err = FeedFetchError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let url = Url::parse(input).map_err(|_| FeedFetchError::InvalidUrl)?;
        if !matches!(url.scheme(), "http" | "https")
            || url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err(FeedFetchError::InvalidUrl);
        }
        Ok(Self(url))
    }
}

#[derive(Debug)]
pub enum FeedFetchError {
    InvalidUrl,
    InvalidConditionalDate,
    Request(reqwest::Error),
    Status(StatusCode),
    UnsupportedEncoding,
    TooLarge,
}

impl fmt::Display for FeedFetchError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl => {
                out.write_str("feed URL must use HTTP or HTTPS without credentials or a fragment")
            }
            Self::InvalidConditionalDate => {
                out.write_str("feed validator is outside the HTTP date range")
            }
            Self::Request(error) => write!(out, "feed request failed: {error}"),
            Self::Status(status) => write!(out, "feed request returned HTTP {status}"),
            Self::UnsupportedEncoding => {
                out.write_str("feed response must use identity content encoding")
            }
            Self::TooLarge => out.write_str("feed response exceeds the byte limit"),
        }
    }
}

impl std::error::Error for FeedFetchError {}

impl From<reqwest::Error> for FeedFetchError {
    fn from(error: reqwest::Error) -> Self {
        Self::Request(error.without_url())
    }
}

#[derive(Debug)]
pub enum FeedDownload {
    NotModified,
    Downloaded {
        bytes: Vec<u8>,
        last_modified: Option<SystemTime>,
    },
}

pub struct FeedDownloader(Client);

impl FeedDownloader {
    /// A single timeout covers the connection, response headers and full body.
    pub fn new(timeout: Duration) -> Result<Self, FeedFetchError> {
        Ok(Self(Self::builder(timeout).build()?))
    }

    fn builder(timeout: Duration) -> ClientBuilder {
        Client::builder()
            .tls_backend_rustls()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy()
            .user_agent(concat!("tdnsd/", env!("CARGO_PKG_VERSION")))
            .pool_max_idle_per_host(1)
            .timeout(timeout)
    }

    pub async fn fetch(
        &self,
        source: &FeedUrl,
        last_modified: Option<SystemTime>,
        byte_limit: usize,
    ) -> Result<FeedDownload, FeedFetchError> {
        let mut request = self
            .0
            .get(source.0.clone())
            .header(ACCEPT_ENCODING, "identity");
        if let Some(time) = last_modified {
            request = request.header(IF_MODIFIED_SINCE, conditional_date(time)?);
        }
        let mut response = request.send().await?;
        match response.status() {
            StatusCode::NOT_MODIFIED => return Ok(FeedDownload::NotModified),
            StatusCode::OK => {}
            status => return Err(FeedFetchError::Status(status)),
        }
        if response
            .headers()
            .get_all(CONTENT_ENCODING)
            .iter()
            .any(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"))
        {
            return Err(FeedFetchError::UnsupportedEncoding);
        }
        if response
            .content_length()
            .is_some_and(|size| size > byte_limit as u64)
        {
            return Err(FeedFetchError::TooLarge);
        }
        let last_modified = response
            .headers()
            .get(LAST_MODIFIED)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| httpdate::parse_http_date(value).ok());
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if chunk.len() > byte_limit - bytes.len() {
                return Err(FeedFetchError::TooLarge);
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(FeedDownload::Downloaded {
            bytes,
            last_modified,
        })
    }
}

fn conditional_date(time: SystemTime) -> Result<String, FeedFetchError> {
    // httpdate formats dates from the Unix epoch through the end of 9999.
    const YEAR_10000: u64 = 253_402_300_800;
    if time
        .duration_since(SystemTime::UNIX_EPOCH)
        .is_ok_and(|value| value.as_secs() < YEAR_10000)
    {
        Ok(httpdate::fmt_http_date(time))
    } else {
        Err(FeedFetchError::InvalidConditionalDate)
    }
}
