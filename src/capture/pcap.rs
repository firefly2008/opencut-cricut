//! Klassiek pcap en pcapng (Wireshark). Alleen wat nodig is: linktype,
//! tijdstempel (µs) en pakketdata.

use super::{CaptureError, Direction, Frame, Link};

const LINKTYPE_H4: u32 = 187;
const LINKTYPE_H4_PHDR: u32 = 201;
const LINKTYPE_USBPCAP: u32 = 249;

pub fn is_pcap(b: &[u8]) -> bool {
    b.len() >= 4
        && matches!(
            [b[0], b[1], b[2], b[3]],
            [0xd4, 0xc3, 0xb2, 0xa1] | [0xa1, 0xb2, 0xc3, 0xd4] | [0x0a, 0x0d, 0x0d, 0x0a]
        )
}

#[derive(Clone, Copy)]
struct Endian(bool); // true = little endian

impl Endian {
    fn u16(self, b: &[u8], o: usize) -> Option<u16> {
        let a: [u8; 2] = b.get(o..o + 2)?.try_into().ok()?;
        Some(if self.0 { u16::from_le_bytes(a) } else { u16::from_be_bytes(a) })
    }
    fn u32(self, b: &[u8], o: usize) -> Option<u32> {
        let a: [u8; 4] = b.get(o..o + 4)?.try_into().ok()?;
        Some(if self.0 { u32::from_le_bytes(a) } else { u32::from_be_bytes(a) })
    }
}

fn link_for(linktype: u32, data: &[u8]) -> Result<(Link, Vec<u8>), CaptureError> {
    match linktype {
        LINKTYPE_USBPCAP => Ok((Link::UsbPcap, data.to_vec())),
        LINKTYPE_H4 => Ok((Link::H4 { dir: None }, data.to_vec())),
        LINKTYPE_H4_PHDR => {
            // 4 bytes richting (big endian): 0 = verzonden door host, 1 = ontvangen.
            let d = data.get(..4).ok_or(CaptureError::Truncated("H4-richting"))?;
            let dir = if d[3] & 1 == 1 {
                Direction::DeviceToHost
            } else {
                Direction::HostToDevice
            };
            Ok((Link::H4 { dir: Some(dir) }, data[4..].to_vec()))
        }
        other => Err(CaptureError::UnsupportedLinkType(other)),
    }
}

pub fn frames(b: &[u8]) -> Result<Vec<Frame>, CaptureError> {
    if b.starts_with(&[0x0a, 0x0d, 0x0d, 0x0a]) {
        pcapng(b)
    } else {
        classic(b)
    }
}

fn classic(b: &[u8]) -> Result<Vec<Frame>, CaptureError> {
    let e = Endian(b[0] == 0xd4);
    let t = CaptureError::Truncated("pcap-header");
    let linktype = e.u32(b, 20).ok_or(t)?;
    let mut out = Vec::new();
    let mut o = 24;
    while o + 16 <= b.len() {
        let sec = e.u32(b, o).unwrap() as u64;
        let usec = e.u32(b, o + 4).unwrap() as u64;
        let incl = e.u32(b, o + 12).unwrap() as usize;
        let data = b
            .get(o + 16..o + 16 + incl)
            .ok_or(CaptureError::Truncated("pcap-pakket"))?;
        let (link, data) = link_for(linktype, data)?;
        out.push(Frame { ts_us: sec * 1_000_000 + usec, link, data });
        o += 16 + incl;
    }
    Ok(out)
}

fn pcapng(b: &[u8]) -> Result<Vec<Frame>, CaptureError> {
    let mut e = Endian(true);
    let mut links: Vec<u32> = Vec::new();
    let mut out = Vec::new();
    let mut o = 0;
    while o + 12 <= b.len() {
        let raw_type = u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        if raw_type == 0x0A0D0D0A {
            // Section Header: byte-order magic bepaalt endianness.
            e = Endian(b.get(o + 8..o + 12) == Some(&[0x4d, 0x3c, 0x2b, 0x1a]));
            links.clear();
        }
        let typ = e.u32(b, o).unwrap();
        let len = e.u32(b, o + 4).ok_or(CaptureError::Truncated("pcapng-blok"))? as usize;
        if len < 12 || o + len > b.len() {
            return Err(CaptureError::Truncated("pcapng-blok"));
        }
        let body = &b[o + 8..o + len - 4];
        match typ {
            1 => links.push(e.u16(body, 0).ok_or(CaptureError::Truncated("IDB"))? as u32),
            6 => {
                let t = CaptureError::Truncated("EPB");
                let iface = e.u32(body, 0).ok_or(t)? as usize;
                let hi = e.u32(body, 4).unwrap_or(0) as u64;
                let lo = e.u32(body, 8).unwrap_or(0) as u64;
                let cap = e.u32(body, 12).unwrap_or(0) as usize;
                let data = body.get(20..20 + cap).ok_or(CaptureError::Truncated("EPB-data"))?;
                let lt = *links.get(iface).ok_or(CaptureError::Truncated("interface-id"))?;
                let (link, data) = link_for(lt, data)?;
                // Standaard-resolutie µs (if_tsresol wordt niet gelezen).
                out.push(Frame { ts_us: (hi << 32) | lo, link, data });
            }
            _ => {}
        }
        o += len;
    }
    Ok(out)
}
