//! Platform independent FIDO2 (CTAP 2.1) authenticator core with
//! post-quantum ML-DSA (FIPS 204) credentials.
//!
//! The crate is `no_std` (it needs `alloc`). Hardware access goes through the
//! [`Platform`] trait, so the same code runs on the RP2350 firmware and in
//! host tests.
#![no_std]

extern crate alloc;

pub mod authenticator;
pub mod cbor;
pub mod crypto;
pub mod ctaphid;
pub mod der;
pub mod error;
pub mod platform;
pub mod ssh;
pub mod x509;

pub use authenticator::Authenticator;
pub use platform::{Platform, StoreError, UserPresence};
pub use x509::AttestationConfig;
