//! # opencut-driver-cricut
//!
//! Losse driver voor Cricut-snijplotters (Explore, Maker, Joy), apart van
//! OpenCut zelf zodat het juridisch gevoelige deel geïsoleerd blijft.
//!
//! Wat er wél in zit:
//! * [`detect`]: model herkennen aan BLE-naam of USB-vendor-id.
//! * [`models`]: modelprofielen (snijbreedte, houders, verbindingen).
//! * [`CricutDriver`]: controleert een [`MachineJob`] tegen het model
//!   (afmetingen, gereedschap, druk) vóór er iets naar de machine gaat.
//! * [`codec::ProtocolCodec`]: plug-in voor het machineprotocol.
//!
//! Wat er níet in zit: een codec voor de versleutelde fabrieksfirmware.
//! Zonder codec geeft [`CricutDriver::encode`] een duidelijke fout.

pub mod capture;
pub mod codec;
pub mod detect;
pub mod models;

use std::sync::Arc;

use codec::{ProtocolCodec, NO_CODEC_MSG};
use models::CricutModel;
use opencut_core::MachineJob;
use opencut_driver_api::{Driver, DriverError, DriverInfo, EncodedJob};

pub struct CricutDriver {
    model: &'static CricutModel,
    codec: Option<Arc<dyn ProtocolCodec>>,
}

impl CricutDriver {
    pub fn new(model: &'static CricutModel) -> Self {
        Self { model, codec: None }
    }

    /// Koppelt een codec. Faalt als de codec dit model niet kent.
    pub fn with_codec(mut self, codec: Arc<dyn ProtocolCodec>) -> Result<Self, DriverError> {
        if !codec.supports(self.model) {
            return Err(DriverError::Unsupported(format!(
                "codec '{}' ondersteunt {} niet",
                codec.id(),
                self.model.name
            )));
        }
        self.codec = Some(codec);
        Ok(self)
    }

    pub fn model(&self) -> &'static CricutModel {
        self.model
    }

    /// Controles die voor elke codec gelden. Puur, zonder I/O.
    pub fn validate(&self, job: &MachineJob) -> Result<(), DriverError> {
        let m = self.model;
        if job.units_per_mm <= 0.0 || !job.units_per_mm.is_finite() {
            return Err(DriverError::Unsupported("ongeldige units_per_mm".into()));
        }
        let max_x = (m.max_width_mm * job.units_per_mm).round() as i32;
        let max_y = (m.max_length_mat_mm * job.units_per_mm).round() as i32;
        for p in &job.paths {
            if !m.tools.contains(&p.tool) {
                return Err(DriverError::Unsupported(format!(
                    "{:?} past niet in de {}",
                    p.tool, m.name
                )));
            }
            for pt in &p.points {
                if pt.x < 0 || pt.y < 0 || pt.x > max_x || pt.y > max_y {
                    return Err(DriverError::CoordinateOutOfRange { x: pt.x, y: pt.y });
                }
            }
        }
        job.settings
            .validate()
            .map_err(|e| DriverError::Unsupported(e.to_string()))
    }
}

impl Driver for CricutDriver {
    fn info(&self) -> DriverInfo {
        DriverInfo {
            id: "cricut",
            name: "Cricut (losse driver)",
            description: "Explore, Maker en Joy. Vereist een protocol-codec; die wordt niet meegeleverd.",
            file_extension: "",
        }
    }

    fn encode(&self, job: &MachineJob) -> Result<EncodedJob, DriverError> {
        self.validate(job)?;
        match &self.codec {
            Some(c) => c.encode(self.model, job),
            None => Err(DriverError::Unsupported(NO_CODEC_MSG.into())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opencut_core::{CutSettings, MachinePath, MachinePoint, Tool};

    fn job(x: i32, y: i32, tool: Tool) -> MachineJob {
        MachineJob {
            settings: CutSettings::default(),
            units_per_mm: 40.0,
            paths: vec![MachinePath {
                tool,
                points: vec![MachinePoint { x: 0, y: 0 }, MachinePoint { x, y }],
            }],
        }
    }

    /// Test-codec die alleen bevestigt dat hij is aangeroepen.
    struct Echo;
    impl ProtocolCodec for Echo {
        fn id(&self) -> &'static str {
            "echo"
        }
        fn supports(&self, m: &CricutModel) -> bool {
            m.family == models::Family::Joy
        }
        fn encode(&self, _: &CricutModel, j: &MachineJob) -> Result<EncodedJob, DriverError> {
            Ok(EncodedJob {
                chunks: vec![vec![j.paths.len() as u8]],
                ..Default::default()
            })
        }
    }

    #[test]
    fn detects_arthurs_machines() {
        let e = detect::from_ble_name("Explore4-6F75").unwrap();
        assert_eq!(e.model.unwrap().id, "explore4");
        assert_eq!(e.serial_hint.as_deref(), Some("6F75"));
        assert_eq!(detect::from_ble_name("Joy-E99F").unwrap().model.unwrap().id, "joy");
        assert_eq!(detect::from_ble_name("JoyXtra-0001").unwrap().model.unwrap().id, "joyxtra");
        assert!(detect::from_ble_name("Maker-9").unwrap().model.is_none());
        assert!(detect::from_ble_name("HC-08").is_none());
        assert!(detect::is_cricut_usb(0x20D0));
    }

    #[test]
    fn no_codec_gives_clear_error() {
        let d = CricutDriver::new(models::by_id("explore4").unwrap());
        let err = d.encode(&job(400, 400, Tool::Knife)).unwrap_err();
        assert!(matches!(err, DriverError::Unsupported(ref s) if s.contains("geen protocol-codec")));
    }

    #[test]
    fn rejects_too_wide_for_joy() {
        let d = CricutDriver::new(models::by_id("joy").unwrap());
        // 120 mm > 114,3 mm
        assert!(matches!(
            d.validate(&job(4800, 400, Tool::Knife)),
            Err(DriverError::CoordinateOutOfRange { .. })
        ));
        d.validate(&job(4000, 400, Tool::Knife)).unwrap();
    }

    #[test]
    fn codec_plugin_is_used_and_checked() {
        let joy = CricutDriver::new(models::by_id("joy").unwrap())
            .with_codec(Arc::new(Echo))
            .unwrap();
        assert_eq!(joy.encode(&job(100, 100, Tool::Knife)).unwrap().chunks, vec![vec![1]]);
        assert!(CricutDriver::new(models::by_id("explore4").unwrap())
            .with_codec(Arc::new(Echo))
            .is_err());
    }

    #[test]
    fn model_ids_unique() {
        let mut ids: Vec<_> = models::MODELS.iter().map(|m| m.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), models::MODELS.len());
    }
}
