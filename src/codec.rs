//! Plug-in-punt voor het eigenlijke machineprotocol.
//!
//! Cricut-machines met fabrieksfirmware accepteren alleen versleutelde,
//! ondertekende opdrachten. Deze crate bevat daarom **geen** codec: geen
//! sleutels, geen code of data uit Design Space, geen firmware-dumps.
//! Een codec komt pas na juridisch advies (zie `docs/LEGAL.md`) en moet
//! clean-room gebouwd zijn (zie `docs/CLEAN-ROOM.md`).

use opencut_core::MachineJob;
use opencut_driver_api::{DriverError, EncodedJob};

use crate::models::CricutModel;

/// Zet een gevalideerde opdracht om naar bytes voor één model.
pub trait ProtocolCodec: Send + Sync {
    /// Korte id voor logs en de UI.
    fn id(&self) -> &'static str;
    /// Ondersteunt deze codec dit model (en deze firmware)?
    fn supports(&self, model: &CricutModel) -> bool;
    fn encode(&self, model: &CricutModel, job: &MachineJob) -> Result<EncodedJob, DriverError>;
}

pub const NO_CODEC_MSG: &str = "Cricut herkend, maar er is geen protocol-codec geïnstalleerd. \
Cricut-fabrieksfirmware gebruikt een versleuteld protocol; OpenCut levert daarvoor \
(nog) geen codec, in afwachting van juridisch advies. Gebruik een machine met open \
firmware (HPGL/GRBL) of exporteer een snijbestand";
