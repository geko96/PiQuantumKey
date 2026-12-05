//! Self-signed X.509 attestation certificate (ECDSA P-256), following the
//! WebAuthn "packed" attestation certificate requirements.

use alloc::vec::Vec;

use crate::crypto;
use crate::der::{self, tlv};

/// Identity placed in the attestation certificate and reported by getInfo.
#[derive(Clone, Copy, Debug)]
pub struct AttestationConfig {
    /// ISO 3166 two letter country code (subject C).
    pub country: &'static str,
    /// Legal name of the authenticator vendor (subject O).
    pub organization: &'static str,
    /// Subject CN.
    pub common_name: &'static str,
    /// Validity start, UTCTime `YYMMDDHHMMSSZ`.
    pub not_before: &'static str,
    /// Validity end, UTCTime `YYMMDDHHMMSSZ`.
    pub not_after: &'static str,
    /// Authenticator model identifier.
    pub aaguid: [u8; 16],
}

const OID_ECDSA_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
const OID_PRIME256V1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_C: &[u8] = &[0x55, 0x04, 0x06];
const OID_O: &[u8] = &[0x55, 0x04, 0x0A];
const OID_OU: &[u8] = &[0x55, 0x04, 0x0B];
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];
/// id-fido-gen-ce-aaguid 1.3.6.1.4.1.45724.1.1.4
const OID_FIDO_AAGUID: &[u8] =
    &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0xE5, 0x1C, 0x01, 0x01, 0x04];

fn rdn(oid: &[u8], value: Vec<u8>) -> Vec<u8> {
    der::set(&[&der::seq(&[&der::oid(oid), &value])])
}

fn name(cfg: &AttestationConfig) -> Vec<u8> {
    der::seq(&[
        &rdn(OID_C, der::printable(cfg.country)),
        &rdn(OID_O, der::utf8(cfg.organization)),
        &rdn(OID_OU, der::utf8("Authenticator Attestation")),
        &rdn(OID_CN, der::utf8(cfg.common_name)),
    ])
}

/// Builds and signs the attestation certificate for `key`.
pub fn self_signed(cfg: &AttestationConfig, key: &p256::SecretKey, serial: &[u8; 16]) -> Vec<u8> {
    let sig_alg = der::seq(&[&der::oid(OID_ECDSA_SHA256)]);
    let subject = name(cfg);
    let validity = der::seq(&[
        &tlv(0x17, cfg.not_before.as_bytes()),
        &tlv(0x17, cfg.not_after.as_bytes()),
    ]);
    let (x, y) = crypto::p256_public_xy(key);
    let mut point = [0u8; 65];
    point[0] = 4;
    point[1..33].copy_from_slice(&x);
    point[33..].copy_from_slice(&y);
    let spki = der::seq(&[
        &der::seq(&[&der::oid(OID_EC_PUBLIC_KEY), &der::oid(OID_PRIME256V1)]),
        &der::bit_string(&point),
    ]);
    let extensions = der::seq(&[
        // basicConstraints: critical, CA = FALSE
        &der::seq(&[
            &der::oid(OID_BASIC_CONSTRAINTS),
            &tlv(0x01, &[0xFF]),
            &der::octet_string(&der::seq(&[])),
        ]),
        &der::seq(&[
            &der::oid(OID_FIDO_AAGUID),
            &der::octet_string(&der::octet_string(&cfg.aaguid)),
        ]),
    ]);
    // Positive serial number: clear the top bit.
    let mut sn = *serial;
    sn[0] &= 0x7F;
    sn[0] |= 0x01;
    let tbs = der::seq(&[
        &tlv(0xA0, &der::uint(&[2])),
        &der::uint(&sn),
        &sig_alg,
        &subject, // issuer == subject (self-signed)
        &validity,
        &subject,
        &spki,
        &tlv(0xA3, &extensions),
    ]);
    let sig = crypto::p256_sign_der(key, &tbs);
    der::seq(&[&tbs, &sig_alg, &der::bit_string(&sig)])
}
