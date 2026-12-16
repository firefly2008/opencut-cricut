//! Android "Bluetooth HCI snoop log" (`btsnoop_hci.log`).
//! Formaat: RFC 1761-achtig, big endian.

use super::{CaptureError, Direction, Frame, Link};

/// Microseconden tussen 0 n.Chr. en 1970 (btsnoop-epoch).
const EPOCH_DELTA_US: i64 = 0x00dc_ddb3_0f2f_8000;

pub fn frames(b: &[u8]) -> Result<Vec<Frame>, CaptureError> {
    let be32 = |o: usize| b.get(o..o + 4).map(|s| u32::from_be_bytes(s.try_into().unwrap()));
    let datalink = be32(12).ok_or(CaptureError::Truncated("btsnoop-header"))?;
    // 1002 = HCI UART (H4); 1001 = HCI zonder typebyte (zeldzaam).
    if datalink != 1002 {
        return Err(CaptureError::UnsupportedLinkType(datalink));
    }
    let mut out = Vec::new();
    let mut o = 16;
    while o + 24 <= b.len() {
        let incl = be32(o + 4).unwrap() as usize;
        let flags = be32(o + 8).unwrap();
        let ts = i64::from_be_bytes(b[o + 16..o + 24].try_into().unwrap());
        let data = b
            .get(o + 24..o + 24 + incl)
            .ok_or(CaptureError::Truncated("btsnoop-record"))?;
        let dir = if flags & 1 == 1 {
            Direction::DeviceToHost
        } else {
            Direction::HostToDevice
        };
        out.push(Frame {
            ts_us: (ts - EPOCH_DELTA_US).max(0) as u64,
            link: Link::H4 { dir: Some(dir) },
            data: data.to_vec(),
        });
        o += 24 + incl;
    }
    Ok(out)
}
