//! USBPcap-pakketheader (Windows, Wireshark linktype 249).
//! Alleen bulk- en interrupt-overdrachten met data.

use super::{Channel, Direction};

const TRANSFER_INTERRUPT: u8 = 1;
const TRANSFER_BULK: u8 = 3;

pub fn parse(b: &[u8]) -> Option<(Direction, Channel, Vec<u8>)> {
    let le16 = |o: usize| b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]));
    let header_len = le16(0)? as usize;
    let device = le16(19)?;
    let endpoint = *b.get(21)?;
    let transfer = *b.get(22)?;
    if transfer != TRANSFER_BULK && transfer != TRANSFER_INTERRUPT {
        return None;
    }
    let len = u32::from_le_bytes(b.get(23..27)?.try_into().ok()?) as usize;
    let data = b.get(header_len..header_len + len)?.to_vec();
    let dir = if endpoint & 0x80 != 0 {
        Direction::DeviceToHost
    } else {
        Direction::HostToDevice
    };
    Some((dir, Channel::Usb { device, endpoint }, data))
}
