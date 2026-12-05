//! Device identity: edit this file to customize the authenticator.
//!
//! The attestation certificate is generated on the device at first boot,
//! self-signed with a P-256 key that never leaves the device.

use fido_core::AttestationConfig;

pub const ATTESTATION: AttestationConfig = AttestationConfig {
    // Subject / issuer of the attestation certificate.
    country: "AR",
    organization: "PiQuantumKey",
    common_name: "PiQuantumKey PQC Authenticator",
    // Validity period, UTCTime (YYMMDDHHMMSSZ).
    not_before: "261205000000Z",
    not_after: "461205000000Z",
    // Authenticator model identifier (AAGUID): 8f1d2c64-5b7a-4e39-a0c6-3d9e71b2f450
    aaguid: [
        0x8f, 0x1d, 0x2c, 0x64, 0x5b, 0x7a, 0x4e, 0x39, 0xa0, 0xc6, 0x3d, 0x9e, 0x71, 0xb2, 0xf4,
        0x50,
    ],
};

// USB identity.
pub const USB_VID: u16 = 0x2E8A;
pub const USB_PID: u16 = 0x10FE;
pub const USB_MANUFACTURER: &str = "PiQuantumKey";
pub const USB_PRODUCT: &str = "PiQuantumKey (PQC)";
