//! CTAP2 status codes.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CtapError(pub u8);

pub const INVALID_COMMAND: u8 = 0x01;
pub const INVALID_PARAMETER: u8 = 0x02;
pub const INVALID_LENGTH: u8 = 0x03;
pub const CBOR_UNEXPECTED_TYPE: u8 = 0x11;
pub const INVALID_CBOR: u8 = 0x12;
pub const MISSING_PARAMETER: u8 = 0x14;
pub const CREDENTIAL_EXCLUDED: u8 = 0x19;
pub const UNSUPPORTED_ALGORITHM: u8 = 0x26;
pub const KEY_STORE_FULL: u8 = 0x28;
pub const UNSUPPORTED_OPTION: u8 = 0x2B;
pub const INVALID_OPTION: u8 = 0x2C;
pub const KEEPALIVE_CANCEL: u8 = 0x2D;
pub const NO_CREDENTIALS: u8 = 0x2E;
pub const USER_ACTION_TIMEOUT: u8 = 0x2F;
pub const NOT_ALLOWED: u8 = 0x30;
pub const PIN_INVALID: u8 = 0x31;
pub const PIN_BLOCKED: u8 = 0x32;
pub const PIN_AUTH_INVALID: u8 = 0x33;
pub const PIN_AUTH_BLOCKED: u8 = 0x34;
pub const PIN_NOT_SET: u8 = 0x35;
pub const PUAT_REQUIRED: u8 = 0x36;
pub const PIN_POLICY_VIOLATION: u8 = 0x37;
pub const INVALID_SUBCOMMAND: u8 = 0x3E;
pub const UNAUTHORIZED_PERMISSION: u8 = 0x40;
pub const OTHER: u8 = 0x7F;

impl From<minicbor::decode::Error> for CtapError {
    fn from(e: minicbor::decode::Error) -> Self {
        if e.is_type_mismatch() {
            CtapError(CBOR_UNEXPECTED_TYPE)
        } else {
            CtapError(INVALID_CBOR)
        }
    }
}

pub(crate) fn err<T>(code: u8) -> Result<T, CtapError> {
    Err(CtapError(code))
}
