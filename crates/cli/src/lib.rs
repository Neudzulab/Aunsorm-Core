#![forbid(unsafe_code)]
#![deny(warnings)]
#![warn(clippy::pedantic, clippy::nursery)]

//! Internal building blocks for opt-in Aunsorm CLI development.
//! Nothing here selects an existing CLI storage format.

#[cfg(all(target_os = "linux", feature = "experimental-receive-checkpoint"))]
pub mod receive_outbox;
