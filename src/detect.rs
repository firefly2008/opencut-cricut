//! Herkent een Cricut aan wat het besturingssysteem toch al laat zien:
//! de Bluetooth-naam of de USB-vendor-id. Er wordt niets naar de machine
//! gestuurd.

use crate::models::{CricutModel, MODELS};

/// USB-vendor-id van Provo Craft (Cricut), zoals `lsusb`/Apparaatbeheer toont.
pub const USB_VENDOR_ID: u16 = 0x20D0;

#[derive(Debug, Clone, PartialEq)]
pub struct Detected {
    pub model: Option<&'static CricutModel>,
    /// Bij BLE: het achtervoegsel na het streepje (bv. `6F75`).
    pub serial_hint: Option<String>,
}

/// `Explore4-6F75` → Explore 4, hint `6F75`. Windows toont soms alleen
/// `F-6F75`; dat herkennen we niet als model, wel als mogelijke Cricut.
pub fn from_ble_name(name: &str) -> Option<Detected> {
    let n = name.trim();
    let lower = n.to_ascii_lowercase();
    let (head, tail) = match lower.split_once('-') {
        Some((h, _)) => (h.to_string(), Some(n[h.len() + 1..].to_string())),
        None => (lower.clone(), None),
    };
    // Exacte prefix eerst ("joyxtra" vóór "joy").
    if let Some(m) = MODELS.iter().find(|m| head == m.ble_prefix) {
        return Some(Detected { model: Some(m), serial_hint: tail });
    }
    let fam_prefix = ["explore", "maker", "joy", "cricut"];
    if fam_prefix.iter().any(|p| head.starts_with(p)) {
        return Some(Detected { model: None, serial_hint: tail });
    }
    None
}

pub fn is_cricut_usb(vendor_id: u16) -> bool {
    vendor_id == USB_VENDOR_ID
}
