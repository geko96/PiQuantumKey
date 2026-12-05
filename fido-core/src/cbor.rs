//! Small helpers on top of `minicbor` for CTAP2 canonical CBOR.

use alloc::vec::Vec;
use minicbor::{Decoder, Encoder};

use crate::error::{self, CtapError};

/// Infallible CBOR encoder writing into a `Vec<u8>`.
pub struct Enc(Encoder<Vec<u8>>);

impl Enc {
    pub fn new() -> Self {
        Enc(Encoder::new(Vec::new()))
    }
    pub fn map(&mut self, n: u64) -> &mut Self {
        self.0.map(n).unwrap();
        self
    }
    pub fn array(&mut self, n: u64) -> &mut Self {
        self.0.array(n).unwrap();
        self
    }
    pub fn uint(&mut self, v: u64) -> &mut Self {
        self.0.u64(v).unwrap();
        self
    }
    pub fn int(&mut self, v: i64) -> &mut Self {
        self.0.i64(v).unwrap();
        self
    }
    pub fn str(&mut self, v: &str) -> &mut Self {
        self.0.str(v).unwrap();
        self
    }
    pub fn bytes(&mut self, v: &[u8]) -> &mut Self {
        self.0.bytes(v).unwrap();
        self
    }
    pub fn bool(&mut self, v: bool) -> &mut Self {
        self.0.bool(v).unwrap();
        self
    }
    /// Appends already encoded CBOR.
    pub fn raw(&mut self, v: &[u8]) -> &mut Self {
        self.0.writer_mut().extend_from_slice(v);
        self
    }
    pub fn finish(self) -> Vec<u8> {
        self.0.into_writer()
    }
}

impl Default for Enc {
    fn default() -> Self {
        Self::new()
    }
}

pub fn map_len(d: &mut Decoder<'_>) -> Result<u64, CtapError> {
    d.map()?.ok_or(CtapError(error::INVALID_CBOR))
}

pub fn array_len(d: &mut Decoder<'_>) -> Result<u64, CtapError> {
    d.array()?.ok_or(CtapError(error::INVALID_CBOR))
}

/// Parses a list of PublicKeyCredentialDescriptor and returns the IDs of the
/// entries of type "public-key".
pub fn descriptors<'a>(d: &mut Decoder<'a>) -> Result<Vec<&'a [u8]>, CtapError> {
    let n = array_len(d)?;
    let mut out = Vec::new();
    for _ in 0..n {
        if let Some(id) = descriptor(d)? {
            out.push(id);
        }
    }
    Ok(out)
}

/// Parses one PublicKeyCredentialDescriptor.
pub fn descriptor<'a>(d: &mut Decoder<'a>) -> Result<Option<&'a [u8]>, CtapError> {
    let n = map_len(d)?;
    let mut id = None;
    let mut is_pk = false;
    for _ in 0..n {
        match d.str()? {
            "id" => id = Some(d.bytes()?),
            "type" => is_pk = d.str()? == "public-key",
            _ => d.skip()?,
        }
    }
    let id = id.ok_or(CtapError(error::MISSING_PARAMETER))?;
    Ok(if is_pk { Some(id) } else { None })
}
