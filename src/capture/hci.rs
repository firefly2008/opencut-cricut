//! Bluetooth HCI (H4) → BLE ATT-berichten.
//! Alleen ACL-data op L2CAP-kanaal 4 (ATT): writes, notificaties, indicaties.
//! Gefragmenteerde ACL-pakketten (lange writes) worden niet samengevoegd.

use super::{Channel, Direction};

const H4_ACL: u8 = 0x02;
const CID_ATT: u16 = 0x0004;

pub fn parse_h4(b: &[u8], dir: Option<Direction>) -> Option<(Direction, Channel, Vec<u8>)> {
    if *b.first()? != H4_ACL {
        return None;
    }
    let le = |o: usize| b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]));
    let pb_flag = (le(1)? >> 12) & 0x3;
    if pb_flag == 0x1 {
        return None; // vervolgfragment
    }
    let cid = le(7)?;
    if cid != CID_ATT {
        return None;
    }
    let op = *b.get(9)?;
    let (guess, has_value) = match op {
        0x12 | 0x52 | 0x16 => (Direction::HostToDevice, true), // write req/cmd, prepare write
        0x1B | 0x1D => (Direction::DeviceToHost, true),        // notificatie / indicatie
        _ => return None,
    };
    let handle = le(10)?;
    let start = if op == 0x16 { 14 } else { 12 };
    let value = if has_value { b.get(start..)?.to_vec() } else { Vec::new() };
    Some((dir.unwrap_or(guess), Channel::Ble { handle }, value))
}
