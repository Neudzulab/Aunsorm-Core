#![forbid(unsafe_code)]
#![deny(warnings)]
#![deny(clippy::all, clippy::pedantic, clippy::nursery)]
#![allow(clippy::module_name_repetitions)]
#![doc = "Aunsorm post-kuantum kriptografi köprüsü"]

pub mod error;
#[cfg(feature = "kem-rustcrypto")]
pub mod experimental_mlkem;
pub mod kem;
#[cfg(feature = "sig-rustcrypto-mldsa-65")]
pub mod rustcrypto_mldsa;
pub mod signature;
pub mod strict;

pub use error::{PqcError, Result};
