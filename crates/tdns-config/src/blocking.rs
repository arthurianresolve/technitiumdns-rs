//! The daemon's native blocking configuration.

mod advanced;

use std::collections::HashMap;
use std::io::{self, Read};
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::time::Duration;

use ipnet::IpNet;
use serde::Deserialize;

pub use advanced::{
    AdvancedBlocking, BlockingGroup, BlockingResponse, GroupFeed, ListenerEndpoint,
    valid_listener_host,
};

const MAX_CONFIG_BYTES: u64 = 128 * 1024;
const MAX_FEEDS: usize = 32;

pub struct BlockingConfig {
    pub cache_directory: PathBuf,
    pub server_name: String,
    pub ttl: u32,
    pub interval: Duration,
    pub clients: Vec<IpNet>,
    pub reporting: bool,
    pub feeds: Vec<BlockingFeed>,
    pub advanced: Option<AdvancedBlocking>,
}

pub struct BlockingFeed {
    pub id: String,
    pub url: String,
    pub report_url: Option<String>,
    pub format: FeedFormat,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum FeedFormat {
    Core(FeedAction),
    Advanced(AdvancedFeedFormat),
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum AdvancedFeedFormat {
    Hosts(FeedAction),
    Regex(FeedAction),
    Adblock,
}

#[derive(Clone, Copy, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum FeedAction {
    #[default]
    Block,
    Allow,
}

impl BlockingConfig {
    /// Decode one bounded configuration and validate its structure and references.
    pub fn read(reader: impl Read) -> io::Result<Self> {
        let mut bytes = Vec::new();
        reader.take(MAX_CONFIG_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_CONFIG_BYTES {
            return Err(invalid("blocking configuration exceeds 128 KiB"));
        }
        let raw: RawConfig = serde_json::from_slice(&bytes).map_err(|error| {
            invalid(format!(
                "invalid blocking configuration at line {} column {}",
                error.line(),
                error.column()
            ))
        })?;
        raw.validate()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    cache_directory: PathBuf,
    #[serde(default = "default_server_name")]
    server_name: String,
    #[serde(default = "default_ttl")]
    ttl: u32,
    #[serde(default = "default_refresh")]
    refresh_seconds: NonZeroU32,
    #[serde(default = "loopback_clients")]
    clients: Vec<String>,
    #[serde(default)]
    reporting: bool,
    #[serde(default)]
    feeds: Vec<RawFeed>,
    advanced: Option<advanced::RawAdvanced>,
}

impl RawConfig {
    fn validate(self) -> io::Result<BlockingConfig> {
        if self.feeds.len() > MAX_FEEDS || (self.feeds.is_empty() && self.advanced.is_none()) {
            return Err(invalid(
                "blocking configuration needs a policy and permits at most 32 feeds",
            ));
        }
        if self.cache_directory.as_os_str().is_empty() {
            return Err(invalid("blocking cache directory is empty"));
        }
        let clients = self
            .clients
            .iter()
            .map(|network| {
                network
                    .parse::<IpNet>()
                    .map_err(|_| invalid("invalid blocking client network"))
            })
            .collect::<io::Result<Vec<_>>>()?;
        let mut formats = HashMap::new();
        let mut feeds = Vec::with_capacity(self.feeds.len());
        for source in self.feeds {
            let format = source.resolved_format()?;
            if !valid_id(&source.id) || formats.insert(source.id.clone(), format).is_some() {
                return Err(invalid(
                    "blocking feed IDs must be unique and contain 1 to 32 letters, digits, hyphens or underscores",
                ));
            }
            feeds.push(BlockingFeed {
                id: source.id,
                url: source.url,
                report_url: source.report_url,
                format,
            });
        }
        let advanced = self
            .advanced
            .map(|advanced| advanced.validate(&formats))
            .transpose()?;
        if advanced.is_none()
            && formats
                .values()
                .any(|format| matches!(format, FeedFormat::Advanced(_)))
        {
            return Err(invalid("Advanced feeds require an Advanced Blocking group"));
        }
        Ok(BlockingConfig {
            cache_directory: self.cache_directory,
            server_name: self.server_name,
            ttl: self.ttl,
            interval: Duration::from_secs(u64::from(self.refresh_seconds.get())),
            clients,
            reporting: self.reporting,
            feeds,
            advanced,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFeed {
    id: String,
    url: String,
    report_url: Option<String>,
    #[serde(default)]
    mode: FeedAction,
    #[serde(default)]
    format: RawFormat,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RawFormat {
    #[default]
    Core,
    AdvancedHosts,
    AdvancedRegex,
    AdvancedAdblock,
}

impl RawFeed {
    fn resolved_format(&self) -> io::Result<FeedFormat> {
        let format = match self.format {
            RawFormat::Core => return Ok(FeedFormat::Core(self.mode)),
            RawFormat::AdvancedHosts => AdvancedFeedFormat::Hosts(self.mode),
            RawFormat::AdvancedRegex => AdvancedFeedFormat::Regex(self.mode),
            RawFormat::AdvancedAdblock if self.mode == FeedAction::Block => {
                AdvancedFeedFormat::Adblock
            }
            RawFormat::AdvancedAdblock => {
                return Err(invalid(
                    "Advanced Adblock feeds include their own allow rules",
                ));
            }
        };
        Ok(FeedFormat::Advanced(format))
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn default_server_name() -> String {
    "localhost".into()
}

fn default_ttl() -> u32 {
    30
}

fn default_refresh() -> NonZeroU32 {
    NonZeroU32::new(86400).unwrap()
}

fn loopback_clients() -> Vec<String> {
    vec!["127.0.0.0/8".into(), "::1/128".into()]
}

fn invalid(message: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
