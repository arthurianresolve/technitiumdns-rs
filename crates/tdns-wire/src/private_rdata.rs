//! Typed views of Technitium's private ANAME, FWD and APP RDATA.

use std::{fmt, str};

use hickory_proto::rr::Name;
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder, BinEncodable, BinEncoder};

use crate::datagram::PrivateType;

const MAX_RDATA: usize = u16::MAX as usize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrivateRdataError {
    Truncated,
    TrailingBytes,
    InvalidName,
    InvalidText,
    InvalidEncoding,
    UnsupportedApplication(u8),
    TooLong,
}

impl fmt::Display for PrivateRdataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated private record data"),
            Self::TrailingBytes => f.write_str("trailing bytes in private record data"),
            Self::InvalidName => f.write_str("invalid uncompressed ANAME target"),
            Self::InvalidText => f.write_str("invalid private record text encoding"),
            Self::InvalidEncoding => f.write_str("invalid private record field encoding"),
            Self::UnsupportedApplication(version) => write!(f, "unsupported APP version {version}"),
            Self::TooLong => f.write_str("private record exceeds its field length limit"),
        }
    }
}

impl std::error::Error for PrivateRdataError {}

#[derive(Clone, Eq, PartialEq)]
pub enum PrivateRdata<'a> {
    Aname(Name),
    Forwarder(Forwarder<'a>),
    Application(Application<'a>),
}

impl fmt::Debug for PrivateRdata<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateRdata")
            .field("kind", &self.kind())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Application<'a> {
    pub name: &'a str,
    pub class_path: &'a str,
    pub data: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForwardTransport {
    Udp,
    Tcp,
    Tls,
    Https,
    HttpsJson,
    Quic,
    UdpProxy,
    TcpProxy,
    Other(u8),
}

impl ForwardTransport {
    fn from_code(code: u8) -> Self {
        match code {
            0 => Self::Udp,
            1 => Self::Tcp,
            2 => Self::Tls,
            3 => Self::Https,
            4 => Self::HttpsJson,
            5 => Self::Quic,
            253 => Self::UdpProxy,
            254 => Self::TcpProxy,
            code => Self::Other(code),
        }
    }

    fn code(self) -> u8 {
        match self {
            Self::Udp => 0,
            Self::Tcp => 1,
            Self::Tls => 2,
            Self::Https => 3,
            Self::HttpsJson => 4,
            Self::Quic => 5,
            Self::UdpProxy => 253,
            Self::TcpProxy => 254,
            Self::Other(code) => code,
        }
    }

    /// The reference reader treats the obsolete JSON selector as ordinary HTTPS.
    pub fn effective(self) -> Self {
        match self {
            Self::HttpsJson => Self::Https,
            value => value,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Forwarder<'a> {
    pub transport: ForwardTransport,
    pub target: &'a str,
    /// Early FWD records end immediately after the target.
    pub settings: Option<ForwardSettings<'a>>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ForwardSettings<'a> {
    /// Technitium enables validation only when this byte equals one.
    pub validation_flag: u8,
    pub proxy: ForwardProxy<'a>,
    pub priority: Option<u8>,
    /// Retained for lossless offline export. It has no routing meaning.
    pub extension: &'a [u8],
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum ForwardProxy<'a> {
    Default,
    Http(ProxyEndpoint<'a>),
    Socks5(ProxyEndpoint<'a>),
    Direct,
    Other(u8),
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ProxyEndpoint<'a> {
    pub host: &'a str,
    pub port: u16,
    pub username: &'a str,
    pub password: &'a str,
}

impl<'a> PrivateRdata<'a> {
    /// Interpret bounded RDATA without opening connections or invoking applications.
    pub fn decode(kind: PrivateType, bytes: &'a [u8]) -> Result<Self, PrivateRdataError> {
        if bytes.len() > MAX_RDATA {
            return Err(PrivateRdataError::TooLong);
        }
        let mut reader = Reader(bytes);
        let value = match kind {
            PrivateType::Aname => {
                let mut decoder = BinDecoder::new(bytes);
                let name = Name::read(&mut decoder).map_err(|_| PrivateRdataError::InvalidName)?;
                if decoder.index() != name.iter().map(|label| label.len() + 1).sum::<usize>() + 1 {
                    return Err(PrivateRdataError::InvalidName);
                }
                reader.take(decoder.index())?;
                Self::Aname(name)
            }
            PrivateType::Forwarder => Self::Forwarder(read_forwarder(&mut reader)?),
            PrivateType::Application => {
                let version = reader.byte()?;
                if version != 1 {
                    return Err(PrivateRdataError::UnsupportedApplication(version));
                }
                let name = reader.short_text(false)?;
                let class_path = reader.short_text(false)?;
                let size = reader.application_length()?;
                Self::Application(Application {
                    name,
                    class_path,
                    data: text(reader.take(size)?, false)?,
                })
            }
        };
        if !reader.0.is_empty() {
            return Err(PrivateRdataError::TrailingBytes);
        }
        Ok(value)
    }

    pub const fn kind(&self) -> PrivateType {
        match self {
            Self::Aname(_) => PrivateType::Aname,
            Self::Forwarder(_) => PrivateType::Forwarder,
            Self::Application(_) => PrivateType::Application,
        }
    }

    /// Serialize private RDATA for migration. Client replies reject these record types.
    pub fn encode(&self) -> Result<Vec<u8>, PrivateRdataError> {
        let mut out = Vec::new();
        match self {
            Self::Aname(name) => name
                .emit(&mut BinEncoder::new(&mut out))
                .map_err(|_| PrivateRdataError::InvalidName)?,
            Self::Forwarder(data) => write_forwarder(&mut out, data)?,
            Self::Application(app) => {
                if app.data.len() > MAX_RDATA {
                    return Err(PrivateRdataError::TooLong);
                }
                out.push(1);
                write_short_text(&mut out, app.name, false)?;
                write_short_text(&mut out, app.class_path, false)?;
                let mut size = app.data.len();
                while size >= 128 {
                    out.push((size & 127) as u8 | 128);
                    size >>= 7;
                }
                out.push(size as u8);
                out.extend_from_slice(app.data.as_bytes());
            }
        }
        if out.len() > MAX_RDATA {
            return Err(PrivateRdataError::TooLong);
        }
        Ok(out)
    }
}

fn read_forwarder<'a>(reader: &mut Reader<'a>) -> Result<Forwarder<'a>, PrivateRdataError> {
    let transport = ForwardTransport::from_code(reader.byte()?);
    let target = reader.short_text(true)?;
    let settings = if reader.0.is_empty() {
        None
    } else {
        let validation_flag = reader.byte()?;
        let proxy = match reader.byte()? {
            0 => ForwardProxy::Default,
            code @ (1 | 2) => {
                let endpoint = ProxyEndpoint {
                    host: reader.short_text(true)?,
                    port: u16::from_be_bytes(reader.word()?),
                    username: reader.short_text(true)?,
                    password: reader.short_text(true)?,
                };
                if code == 1 {
                    ForwardProxy::Http(endpoint)
                } else {
                    ForwardProxy::Socks5(endpoint)
                }
            }
            254 => ForwardProxy::Direct,
            code => ForwardProxy::Other(code),
        };
        let priority = reader.0.split_off_first();
        Some(ForwardSettings {
            validation_flag,
            proxy,
            priority: priority.copied(),
            extension: std::mem::take(&mut reader.0),
        })
    };
    Ok(Forwarder {
        transport,
        target,
        settings,
    })
}

fn write_forwarder(out: &mut Vec<u8>, data: &Forwarder<'_>) -> Result<(), PrivateRdataError> {
    let code = data.transport.code();
    if ForwardTransport::from_code(code) != data.transport {
        return Err(PrivateRdataError::InvalidEncoding);
    }
    out.push(code);
    write_short_text(out, data.target, true)?;
    let Some(settings) = data.settings else {
        return Ok(());
    };
    if settings.extension.len() > MAX_RDATA {
        return Err(PrivateRdataError::TooLong);
    }
    out.push(settings.validation_flag);
    match settings.proxy {
        ForwardProxy::Default => out.push(0),
        ForwardProxy::Direct => out.push(254),
        ForwardProxy::Other(0..=2 | 254) => return Err(PrivateRdataError::InvalidEncoding),
        ForwardProxy::Other(code) => out.push(code),
        ForwardProxy::Http(endpoint) | ForwardProxy::Socks5(endpoint) => {
            out.push(if matches!(settings.proxy, ForwardProxy::Http(_)) {
                1
            } else {
                2
            });
            write_short_text(out, endpoint.host, true)?;
            out.extend_from_slice(&endpoint.port.to_be_bytes());
            write_short_text(out, endpoint.username, true)?;
            write_short_text(out, endpoint.password, true)?;
        }
    }
    if let Some(priority) = settings.priority {
        out.push(priority);
        out.extend_from_slice(settings.extension);
    } else if !settings.extension.is_empty() {
        return Err(PrivateRdataError::InvalidEncoding);
    }
    Ok(())
}

fn text(bytes: &[u8], ascii: bool) -> Result<&str, PrivateRdataError> {
    if ascii && !bytes.is_ascii() {
        return Err(PrivateRdataError::InvalidText);
    }
    str::from_utf8(bytes).map_err(|_| PrivateRdataError::InvalidText)
}

fn write_short_text(out: &mut Vec<u8>, value: &str, ascii: bool) -> Result<(), PrivateRdataError> {
    if ascii && !value.is_ascii() {
        return Err(PrivateRdataError::InvalidText);
    }
    out.push(u8::try_from(value.len()).map_err(|_| PrivateRdataError::TooLong)?);
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], PrivateRdataError> {
        self.0.split_off(..len).ok_or(PrivateRdataError::Truncated)
    }

    fn byte(&mut self) -> Result<u8, PrivateRdataError> {
        self.0
            .split_off_first()
            .copied()
            .ok_or(PrivateRdataError::Truncated)
    }

    fn word(&mut self) -> Result<[u8; 2], PrivateRdataError> {
        let (word, rest) = self
            .0
            .split_first_chunk()
            .ok_or(PrivateRdataError::Truncated)?;
        self.0 = rest;
        Ok(*word)
    }

    fn short_text(&mut self, ascii: bool) -> Result<&'a str, PrivateRdataError> {
        let len = usize::from(self.byte()?);
        text(self.take(len)?, ascii)
    }

    fn application_length(&mut self) -> Result<usize, PrivateRdataError> {
        let mut length = 0;
        for shift in [0, 7, 14] {
            let byte = self.byte()?;
            length |= usize::from(byte & 127) << shift;
            if byte < 128 {
                if shift != 0 && byte == 0 {
                    return Err(PrivateRdataError::InvalidEncoding);
                }
                return if length <= MAX_RDATA {
                    Ok(length)
                } else {
                    Err(PrivateRdataError::TooLong)
                };
            }
        }
        Err(PrivateRdataError::TooLong)
    }
}
