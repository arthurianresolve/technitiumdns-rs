//! Check the exact ECS option payload length before the decoded option loses
//! its original RDLEN. Hickory's `ClientSubnet` decoder reads the expected
//! address bytes but does not reject surplus bytes in that option.

use super::WireError;

fn read_u16(packet: &[u8], offset: usize) -> Result<u16, WireError> {
    let bytes = packet
        .get(offset..offset + 2)
        .ok_or(WireError::InvalidMessage)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn skip_name(packet: &[u8], offset: &mut usize) -> Result<(), WireError> {
    for _ in 0..128 {
        let label = *packet.get(*offset).ok_or(WireError::InvalidMessage)?;
        *offset += 1;
        match label {
            0 => return Ok(()),
            1..=63 => {
                *offset = offset
                    .checked_add(usize::from(label))
                    .filter(|end| *end <= packet.len())
                    .ok_or(WireError::InvalidMessage)?;
            }
            0xc0..=0xff => {
                *offset = offset
                    .checked_add(1)
                    .filter(|end| *end <= packet.len())
                    .ok_or(WireError::InvalidMessage)?;
                return Ok(());
            }
            _ => return Err(WireError::InvalidMessage),
        }
    }
    Err(WireError::InvalidMessage)
}

pub(super) fn validate_ecs_lengths(packet: &[u8]) -> Result<(), WireError> {
    if packet.len() < 12 {
        return Err(WireError::InvalidMessage);
    }
    let question_count = usize::from(read_u16(packet, 4)?);
    let record_count = usize::from(read_u16(packet, 6)?)
        + usize::from(read_u16(packet, 8)?)
        + usize::from(read_u16(packet, 10)?);
    let mut offset = 12;
    for _ in 0..question_count {
        skip_name(packet, &mut offset)?;
        offset = offset
            .checked_add(4)
            .filter(|end| *end <= packet.len())
            .ok_or(WireError::InvalidMessage)?;
    }
    for _ in 0..record_count {
        skip_name(packet, &mut offset)?;
        let rr_type = read_u16(packet, offset)?;
        let data_len = usize::from(read_u16(packet, offset + 8)?);
        let data_start = offset.checked_add(10).ok_or(WireError::InvalidMessage)?;
        let data_end = data_start
            .checked_add(data_len)
            .filter(|end| *end <= packet.len())
            .ok_or(WireError::InvalidMessage)?;
        if rr_type == 41 {
            let mut cursor = data_start;
            while cursor < data_end {
                let code = read_u16(packet, cursor)?;
                let option_len = usize::from(read_u16(packet, cursor + 2)?);
                let option_start = cursor.checked_add(4).ok_or(WireError::InvalidMessage)?;
                cursor = option_start
                    .checked_add(option_len)
                    .filter(|end| *end <= data_end)
                    .ok_or(WireError::InvalidMessage)?;
                if code == 8 {
                    let ecs = packet
                        .get(option_start..cursor)
                        .ok_or(WireError::InvalidMessage)?;
                    if ecs.len() < 4 {
                        return Err(WireError::InvalidEcs);
                    }
                    let source = usize::from(ecs[2]);
                    let expected = 4 + source.div_ceil(8);
                    if ecs.len() != expected {
                        return Err(WireError::InvalidEcs);
                    }
                }
            }
        }
        offset = data_end;
    }
    Ok(())
}
