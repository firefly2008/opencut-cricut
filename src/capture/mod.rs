//! Opnametool voor clean-room stap 1 (Team A, zie `docs/CLEAN-ROOM.md`).
//!
//! Leest opnames die de gebruiker zelf maakt van het verkeer tussen
//! Design Space en de eigen machine, met standaardgereedschap:
//! * Wireshark + USBPcap op Windows (`.pcapng` of `.pcap`, USB),
//! * Android "Bluetooth HCI snoop log" (`btsnoop_hci.log`, BLE),
//! * Wireshark-opnames van Bluetooth HCI (H4).
//!
//! Er wordt niets naar de machine gestuurd en niets uit Design Space of de
//! firmware gelezen. De tool haalt alleen payloads uit de opname, maakt een
//! overzicht (kanalen, lengtes, entropie) en een spec-sjabloon dat Team A in
//! eigen woorden invult.

pub mod analyze;
pub mod btsnoop;
pub mod hci;
pub mod pcap;
pub mod usbpcap;

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Direction {
    HostToDevice,
    DeviceToHost,
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Direction::HostToDevice => "pc->machine",
            Direction::DeviceToHost => "machine->pc",
        })
    }
}

/// Logisch kanaal: USB-endpoint of BLE-attribuut-handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Channel {
    Usb { device: u16, endpoint: u8 },
    Ble { handle: u16 },
}

impl fmt::Display for Channel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Channel::Usb { device, endpoint } => write!(f, "usb:dev{device}:ep0x{endpoint:02x}"),
            Channel::Ble { handle } => write!(f, "ble:handle0x{handle:04x}"),
        }
    }
}

/// Eén bericht met inhoud.
#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    /// Microseconden sinds het eerste pakket van de opname.
    pub t_us: u64,
    pub dir: Direction,
    pub channel: Channel,
    pub data: Vec<u8>,
}

#[derive(Debug, PartialEq)]
pub enum CaptureError {
    UnknownFormat,
    Truncated(&'static str),
    UnsupportedLinkType(u32),
}

impl fmt::Display for CaptureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CaptureError::UnknownFormat => f.write_str(
                "onbekend bestandsformaat; verwacht .pcapng, .pcap of btsnoop_hci.log",
            ),
            CaptureError::Truncated(w) => write!(f, "bestand afgekapt in {w}"),
            CaptureError::UnsupportedLinkType(l) => write!(
                f,
                "linktype {l} niet ondersteund; gebruik USBPcap (249) of Bluetooth HCI H4 (187/201)"
            ),
        }
    }
}

impl std::error::Error for CaptureError {}

/// Herkent het formaat en haalt alle berichten met inhoud eruit.
/// Pakketten die niet te ontleden zijn worden overgeslagen en geteld.
pub fn import(bytes: &[u8]) -> Result<Import, CaptureError> {
    let frames = if bytes.starts_with(b"btsnoop\0") {
        btsnoop::frames(bytes)?
    } else if pcap::is_pcap(bytes) {
        pcap::frames(bytes)?
    } else {
        return Err(CaptureError::UnknownFormat);
    };
    let t0 = frames.iter().map(|f| f.ts_us).min().unwrap_or(0);
    let mut out = Import::default();
    for f in frames {
        let msg = match f.link {
            Link::UsbPcap => usbpcap::parse(&f.data),
            Link::H4 { dir } => hci::parse_h4(&f.data, dir),
        };
        match msg {
            Some((dir, channel, data)) if !data.is_empty() => out.messages.push(Message {
                t_us: f.ts_us.saturating_sub(t0),
                dir,
                channel,
                data,
            }),
            Some(_) => out.empty += 1,
            None => out.skipped += 1,
        }
    }
    Ok(out)
}

#[derive(Debug, Default)]
pub struct Import {
    pub messages: Vec<Message>,
    /// Pakketten zonder inhoud (bv. USB-bevestigingen).
    pub empty: usize,
    /// Pakketten die geen USB-data of BLE-ATT-data waren.
    pub skipped: usize,
}

/// Ruw frame uit een opnamebestand.
#[derive(Debug, Clone, PartialEq)]
pub struct Frame {
    pub ts_us: u64,
    pub link: Link,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Link {
    UsbPcap,
    /// H4 met (indien bekend) richting uit de opname zelf.
    H4 { dir: Option<Direction> },
}

pub fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// Eén regel JSON per bericht (JSON Lines), zonder externe crates.
pub fn to_jsonl(msgs: &[Message]) -> String {
    let mut s = String::new();
    for m in msgs {
        s.push_str(&format!(
            "{{\"t_us\":{},\"dir\":\"{}\",\"channel\":\"{}\",\"len\":{},\"hex\":\"{}\"}}\n",
            m.t_us,
            m.dir,
            m.channel,
            m.data.len(),
            hex(&m.data)
        ));
    }
    s
}
