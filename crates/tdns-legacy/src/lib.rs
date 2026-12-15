//! Read-only probes for pinned binary migration formats.

use std::{fmt, num::NonZeroU32};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ZoneEnvelope<'a> {
    V2 {
        record_count: NonZeroU32,
        record_stream: &'a [u8],
    },
    V3 {
        disabled: bool,
        record_count: NonZeroU32,
        record_stream: &'a [u8],
    },
    V4 {
        info_version: u8,
        zone_body: &'a [u8],
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ZoneEnvelopeError {
    Truncated,
    Magic,
    UnsupportedEnvelope(u8),
    UnsupportedZoneInfo(u8),
    InvalidRecordCount(i32),
    RecordBudget(u32),
}

impl fmt::Display for ZoneEnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("incomplete legacy zone header"),
            Self::Magic => f.write_str("invalid legacy zone marker"),
            Self::UnsupportedEnvelope(version) => write!(f, "unsupported DZ version {version}"),
            Self::UnsupportedZoneInfo(version) => {
                write!(f, "unsupported zone metadata version {version}")
            }
            Self::InvalidRecordCount(count) => {
                write!(f, "invalid legacy zone record count {count}")
            }
            Self::RecordBudget(count) => write!(
                f,
                "legacy zone record count {count} exceeds the import budget"
            ),
        }
    }
}

impl std::error::Error for ZoneEnvelopeError {}

/// Identify the versioned DZ envelope and check record counts available in its prefix.
/// No record or zone metadata has been decoded. The V4 count follows the nested metadata.
pub fn inspect_zone(
    input: &[u8],
    max_records: NonZeroU32,
) -> Result<ZoneEnvelope<'_>, ZoneEnvelopeError> {
    let ([d, z, version], body) = input
        .split_first_chunk()
        .ok_or(ZoneEnvelopeError::Truncated)?;
    if [*d, *z] != *b"DZ" {
        return Err(ZoneEnvelopeError::Magic);
    }
    match version {
        2 => {
            let (record_count, record_stream) = count_prefix(body, max_records)?;
            Ok(ZoneEnvelope::V2 {
                record_count,
                record_stream,
            })
        }
        3 => {
            let (&disabled, body) = body.split_first().ok_or(ZoneEnvelopeError::Truncated)?;
            let (record_count, record_stream) = count_prefix(body, max_records)?;
            Ok(ZoneEnvelope::V3 {
                disabled: disabled != 0,
                record_count,
                record_stream,
            })
        }
        4 => {
            let &info_version = body.first().ok_or(ZoneEnvelopeError::Truncated)?;
            if !(1..=14).contains(&info_version) {
                return Err(ZoneEnvelopeError::UnsupportedZoneInfo(info_version));
            }
            Ok(ZoneEnvelope::V4 {
                info_version,
                zone_body: body,
            })
        }
        &version => Err(ZoneEnvelopeError::UnsupportedEnvelope(version)),
    }
}

fn count_prefix(
    body: &[u8],
    max_records: NonZeroU32,
) -> Result<(NonZeroU32, &[u8]), ZoneEnvelopeError> {
    let (word, remaining) = body
        .split_first_chunk()
        .ok_or(ZoneEnvelopeError::Truncated)?;
    let count = i32::from_le_bytes(*word);
    let Some(count) = u32::try_from(count).ok().and_then(NonZeroU32::new) else {
        return Err(ZoneEnvelopeError::InvalidRecordCount(count));
    };
    if count > max_records {
        return Err(ZoneEnvelopeError::RecordBudget(count.get()));
    }
    Ok((count, remaining))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUDGET: NonZeroU32 = NonZeroU32::new(500).unwrap();

    #[test]
    fn recognizes_all_pinned_envelope_versions() {
        assert_eq!(
            inspect_zone(b"DZ\x02\x02\x01\0\0r", BUDGET),
            Ok(ZoneEnvelope::V2 {
                record_count: NonZeroU32::new(258).unwrap(),
                record_stream: b"r",
            })
        );
        assert_eq!(
            inspect_zone(b"DZ\x03\x02\x01\0\0\0r", BUDGET),
            Ok(ZoneEnvelope::V3 {
                disabled: true,
                record_count: NonZeroU32::MIN,
                record_stream: b"r",
            })
        );
        assert_eq!(
            inspect_zone(b"DZ\x04\x0eb", BUDGET),
            Ok(ZoneEnvelope::V4 {
                info_version: 14,
                zone_body: b"\x0eb",
            })
        );
    }

    #[test]
    fn rejects_missing_or_invalid_prefixes_before_record_allocation() {
        for input in [
            b"".as_slice(),
            b"DZ",
            b"DZ\x03",
            b"DZ\x03\0\x01\0\0",
            b"DZ\x04",
        ] {
            assert_eq!(
                inspect_zone(input, BUDGET),
                Err(ZoneEnvelopeError::Truncated)
            );
        }
        for (input, error) in [
            (b"ZZ\x02".as_slice(), ZoneEnvelopeError::Magic),
            (b"DZ\x01", ZoneEnvelopeError::UnsupportedEnvelope(1)),
            (b"DZ\x02\0\0\0\0", ZoneEnvelopeError::InvalidRecordCount(0)),
            (
                b"DZ\x02\xff\xff\xff\xff",
                ZoneEnvelopeError::InvalidRecordCount(-1),
            ),
            (b"DZ\x02\xf5\x01\0\0", ZoneEnvelopeError::RecordBudget(501)),
            (b"DZ\x04\x0f", ZoneEnvelopeError::UnsupportedZoneInfo(15)),
        ] {
            assert_eq!(inspect_zone(input, BUDGET), Err(error));
        }
    }
}
