//! Read-only import of early DZ zone envelopes with supported record metadata.

use std::{fmt, num::NonZeroU32};

use tdns_wire::standalone::StandaloneRecord;

use crate::{ZoneEnvelope, ZoneEnvelopeError, inspect_zone};

#[derive(Debug)]
pub struct ImportedZone {
    pub disabled: bool,
    pub records: Vec<ImportedRecord>,
    pub soa_index: usize,
}

#[derive(Debug)]
pub struct ImportedRecord {
    pub disabled: bool,
    pub data: StandaloneRecord,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ZoneImportError {
    Envelope(ZoneEnvelopeError),
    UnsupportedZoneBody(u8),
    InvalidRecord { index: u32 },
    TruncatedRecordInfo { index: u32 },
    UnsupportedRecordInfo { index: u32, version: u8 },
    TrailingBytes,
    MissingSoa,
}

impl fmt::Display for ZoneImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Envelope(error) => fmt::Display::fmt(error, f),
            Self::UnsupportedZoneBody(version) => write!(f, "unsupported DZ {version} zone body"),
            Self::InvalidRecord { index } => write!(f, "invalid legacy record {index}"),
            Self::TruncatedRecordInfo { index } => {
                write!(f, "missing metadata for legacy record {index}")
            }
            Self::UnsupportedRecordInfo { index, version } => write!(
                f,
                "legacy record {index} metadata version {version} is unsupported"
            ),
            Self::TrailingBytes => f.write_str("trailing bytes after legacy zone records"),
            Self::MissingSoa => f.write_str("legacy zone has no SOA resource record"),
        }
    }
}

impl std::error::Error for ZoneImportError {}

/// Import DZ v2 records and DZ v3 with AuthRecordInfo v1. The source bytes stay
/// borrowed and this function does not publish the zone or infer its runtime role.
pub fn read_early_zone(
    bytes: &[u8],
    max_records: NonZeroU32,
) -> Result<ImportedZone, ZoneImportError> {
    let (zone_disabled, record_info, count, mut input) =
        match inspect_zone(bytes, max_records).map_err(ZoneImportError::Envelope)? {
            ZoneEnvelope::V2 {
                record_count,
                record_stream,
            } => (false, false, record_count.get(), record_stream),
            ZoneEnvelope::V3 {
                disabled,
                record_count,
                record_stream,
            } => (disabled, true, record_count.get(), record_stream),
            ZoneEnvelope::V4 { .. } => return Err(ZoneImportError::UnsupportedZoneBody(4)),
        };

    let mut records = Vec::new();
    let mut soa_index = None;
    for index in 0..count {
        let (data, rest) = StandaloneRecord::read_prefix(input)
            .map_err(|_| ZoneImportError::InvalidRecord { index })?;
        input = rest;
        let disabled = if record_info {
            let version = input
                .split_off_first()
                .copied()
                .ok_or(ZoneImportError::TruncatedRecordInfo { index })?;
            if version != 1 {
                return Err(ZoneImportError::UnsupportedRecordInfo { index, version });
            }
            *input
                .split_off_first()
                .ok_or(ZoneImportError::TruncatedRecordInfo { index })?
                != 0
        } else {
            false
        };
        if data.soa_serial().is_some() {
            soa_index = Some(records.len());
        }
        records.push(ImportedRecord { disabled, data });
    }
    if !input.is_empty() {
        return Err(ZoneImportError::TrailingBytes);
    }
    Ok(ImportedZone {
        disabled: zone_disabled,
        records,
        soa_index: soa_index.ok_or(ZoneImportError::MissingSoa)?,
    })
}
