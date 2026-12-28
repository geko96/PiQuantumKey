//! SSH wire encoding (RFC 4251) and the key and signature blobs of
//! `ssh-mldsa44-ed25519` (draft-ietf-sshm-composite-sigs).

/// Appends an SSH `string`: 32-bit big-endian length, then the bytes.
pub fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

/// Cursor over a received message.
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn u32(&mut self) -> Option<u32> {
        let (head, rest) = self.0.split_first_chunk::<4>()?;
        self.0 = rest;
        Some(u32::from_be_bytes(*head))
    }

    pub fn string(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        if len > self.0.len() {
            return None;
        }
        let (s, rest) = self.0.split_at(len);
        self.0 = rest;
        Some(s)
    }
}

/// Public key blob: `string key_type || string (mldsa_pk || ed25519_pk)`.
pub fn key_blob(key_type: &str, public_key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(public_key.len() + key_type.len() + 8);
    put_string(&mut out, key_type.as_bytes());
    put_string(&mut out, public_key);
    out
}

/// Signature blob: `string key_type || string (mldsa_sig || ed25519_sig)`.
pub fn signature_blob(key_type: &str, signature: &[u8]) -> Vec<u8> {
    key_blob(key_type, signature)
}

/// The key as a line for `authorized_keys`.
pub fn authorized_key(key_type: &str, public_key: &[u8], comment: &str) -> String {
    let mut line = format!("{key_type} {}", base64(&key_blob(key_type, public_key)));
    if !comment.is_empty() {
        line.push(' ');
        line.push_str(comment);
    }
    line
}

pub fn base64(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = chunk.iter().fold(0u32, |n, &b| n << 8 | b as u32) << (8 * (3 - chunk.len()));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_rfc4648_vectors() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(plain.as_bytes()), encoded);
        }
        assert_eq!(base64(&[0xFB, 0xFF, 0xFE]), "+//+");
    }

    #[test]
    fn strings_round_trip() {
        let blob = key_blob("ssh-x", &[1, 2, 3]);
        assert_eq!(blob, [0, 0, 0, 5, b's', b's', b'h', b'-', b'x', 0, 0, 0, 3, 1, 2, 3]);
        let mut r = Reader(&blob);
        assert_eq!(r.string(), Some(&b"ssh-x"[..]));
        assert_eq!(r.string(), Some(&[1u8, 2, 3][..]));
        assert_eq!(r.string(), None);
        assert_eq!(r.u32(), None);
    }

    #[test]
    fn truncated_string_is_rejected() {
        assert_eq!(Reader(&[0, 0, 0, 9, 1, 2]).string(), None);
        assert_eq!(Reader(&[0xFF, 0xFF, 0xFF, 0xFF]).string(), None);
        assert_eq!(Reader(&[0, 0]).u32(), None);
    }

    #[test]
    fn authorized_key_line() {
        assert_eq!(authorized_key("t", &[], "me@host"), "t AAAAAXQAAAAA me@host");
        assert_eq!(authorized_key("t", &[], ""), "t AAAAAXQAAAAA");
    }
}
