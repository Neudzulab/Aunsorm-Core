#![forbid(unsafe_code)]
#![deny(warnings)]
#![deny(clippy::all, clippy::pedantic, clippy::nursery)]
#![allow(clippy::module_name_repetitions)]
#![doc = "Aunsorm çekirdek kütüphanesi; Argon2 tabanlı KDF, EXTERNAL kalibrasyon bağlamı ve\
oturum ratchet mekanizmalarını sağlar."]

pub mod calibration;
pub mod calibration_v2;
pub mod clock;
pub mod error;
pub mod kdf;
pub mod salts;
pub mod session;
pub mod transparency;

// Sealed native RNG module
mod sealed {
    pub mod aunsorm_rng;
}
pub use sealed::aunsorm_rng::AunsormNativeRng;

pub use calibration::{
    calib_from_text, coord32_derive, normalize_calibration_text, Calibration, CalibrationId,
    CalibrationRange,
};
pub use clock::{
    ClockAuthority, ClockError, ClockValidation, SecureClockSnapshot, SecureClockVerifier,
};
pub use error::CoreError;
pub use kdf::{
    derive_seed64_and_pdk, KdfInfo, KdfPreset, KdfPresetParseError, KdfProfile, SensitiveVec,
};
pub use salts::Salts;
pub use session::{DuplexRatchet, SessionRatchet, SessionRatchetState, SessionRole, StepSecret};
pub use transparency::{
    unix_timestamp, KeyTransparencyLog, TransparencyCheckpoint, TransparencyError,
    TransparencyEvent, TransparencyEventKind, TransparencyRecord,
};
