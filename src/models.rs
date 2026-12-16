//! Modelprofielen. Alleen publieke productgegevens (snijbreedte, houders,
//! verbindingen) en eigen metingen; geen data uit firmware of Design Space.
//!
//! Waarden met `verified: false` komen uit productpagina's en moeten op een
//! echte machine nagemeten worden (zie `docs/KALIBRATIE.md`).

use opencut_core::Tool;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    Explore,
    Maker,
    Joy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Connections {
    pub usb: bool,
    pub ble: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CricutModel {
    /// Stabiele id, bv. `"explore4"`.
    pub id: &'static str,
    pub name: &'static str,
    pub family: Family,
    /// Prefix van de Bluetooth-naam (bv. `Explore4-6F75` → `explore4`), kleine letters.
    pub ble_prefix: &'static str,
    /// Maximale snijbreedte in mm.
    pub max_width_mm: f64,
    /// Maximale lengte met mat (mm). Matloze materialen kunnen langer.
    pub max_length_mat_mm: f64,
    /// Gereedschappen die de machine kan dragen.
    pub tools: &'static [Tool],
    pub connections: Connections,
    /// Nagemeten op een echte machine?
    pub verified: bool,
}

const KNIFE_PEN: &[Tool] = &[Tool::Knife, Tool::Pen];

/// Bekende modellen. Volgorde: meest specifieke BLE-prefix eerst.
pub const MODELS: &[CricutModel] = &[
    CricutModel {
        id: "explore4",
        name: "Cricut Explore 4",
        family: Family::Explore,
        ble_prefix: "explore4",
        max_width_mm: 292.1, // 11,5"
        max_length_mat_mm: 609.6,
        tools: KNIFE_PEN,
        connections: Connections { usb: true, ble: true },
        verified: false,
    },
    CricutModel {
        id: "explore3",
        name: "Cricut Explore 3",
        family: Family::Explore,
        ble_prefix: "explore3",
        max_width_mm: 292.1,
        max_length_mat_mm: 609.6,
        tools: KNIFE_PEN,
        connections: Connections { usb: true, ble: true },
        verified: false,
    },
    CricutModel {
        id: "maker4",
        name: "Cricut Maker 4",
        family: Family::Maker,
        ble_prefix: "maker4",
        max_width_mm: 292.1,
        max_length_mat_mm: 609.6,
        tools: KNIFE_PEN,
        connections: Connections { usb: true, ble: true },
        verified: false,
    },
    CricutModel {
        id: "maker3",
        name: "Cricut Maker 3",
        family: Family::Maker,
        ble_prefix: "maker3",
        max_width_mm: 292.1,
        max_length_mat_mm: 609.6,
        tools: KNIFE_PEN,
        connections: Connections { usb: true, ble: true },
        verified: false,
    },
    CricutModel {
        id: "joyxtra",
        name: "Cricut Joy Xtra",
        family: Family::Joy,
        ble_prefix: "joyxtra",
        max_width_mm: 215.9, // 8,5"
        max_length_mat_mm: 304.8,
        tools: KNIFE_PEN,
        connections: Connections { usb: false, ble: true },
        verified: false,
    },
    CricutModel {
        id: "joy",
        name: "Cricut Joy",
        family: Family::Joy,
        ble_prefix: "joy",
        max_width_mm: 114.3, // 4,5"
        max_length_mat_mm: 304.8,
        tools: KNIFE_PEN, // één houder: mes óf pen per opdracht
        connections: Connections { usb: false, ble: true },
        verified: false,
    },
];

pub fn by_id(id: &str) -> Option<&'static CricutModel> {
    MODELS.iter().find(|m| m.id == id)
}
