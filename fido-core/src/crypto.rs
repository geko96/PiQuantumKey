//! Cryptographic primitives used by the authenticator.
//!
//! Classical: ECDSA P-256 (ES256), ECDH P-256 (PIN/UV protocols 1 and 2).
//! Post-quantum: ML-DSA-44/65/87 (FIPS 204) credential signatures.
//! SSH: composite ML-DSA-44 + Ed25519 signatures (`ssh-mldsa44-ed25519`).

use alloc::vec;
use alloc::vec::Vec;

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use chacha20poly1305::aead::AeadInOut;
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use p256::ecdsa::signature::Signer;
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::der;

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("hmac accepts any key size");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) {
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, out)
        .expect("hkdf output length is small");
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// AES-256-CBC without padding, in place. `data.len()` must be a multiple of 16.
pub fn aes256_cbc_encrypt(key: &[u8; 32], iv: &[u8; 16], data: &mut [u8]) {
    let cipher = aes::Aes256::new(key.into());
    let mut prev = *iv;
    for chunk in data.chunks_exact_mut(16) {
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = chunk[i] ^ prev[i];
        }
        cipher.encrypt_block((&mut block).into());
        chunk.copy_from_slice(&block);
        prev = block;
    }
}

/// AES-256-CBC without padding, in place. `data.len()` must be a multiple of 16.
pub fn aes256_cbc_decrypt(key: &[u8; 32], iv: &[u8; 16], data: &mut [u8]) {
    let cipher = aes::Aes256::new(key.into());
    let mut prev = *iv;
    for chunk in data.chunks_exact_mut(16) {
        let mut ct = [0u8; 16];
        ct.copy_from_slice(chunk);
        let mut block = ct;
        cipher.decrypt_block((&mut block).into());
        for i in 0..16 {
            chunk[i] = block[i] ^ prev[i];
        }
        prev = ct;
    }
}

// Credential signature algorithms

/// Signature algorithms supported for credentials.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Alg {
    /// ECDSA P-256 with SHA-256 (COSE -7).
    Es256,
    /// ML-DSA-44, FIPS 204 (COSE -48).
    MlDsa44,
    /// ML-DSA-65, FIPS 204 (COSE -49).
    MlDsa65,
    /// ML-DSA-87, FIPS 204 (COSE -50).
    MlDsa87,
}

impl Alg {
    /// Algorithms advertised in getInfo, in order of preference.
    pub const ALL: [Alg; 4] = [Alg::MlDsa65, Alg::MlDsa44, Alg::MlDsa87, Alg::Es256];

    pub fn cose(self) -> i32 {
        match self {
            Alg::Es256 => -7,
            Alg::MlDsa44 => -48,
            Alg::MlDsa65 => -49,
            Alg::MlDsa87 => -50,
        }
    }

    pub fn from_cose(v: i64) -> Option<Alg> {
        Some(match v {
            -7 => Alg::Es256,
            -48 => Alg::MlDsa44,
            -49 => Alg::MlDsa65,
            -50 => Alg::MlDsa87,
            _ => return None,
        })
    }

    /// Compact code stored inside credential IDs.
    pub fn code(self) -> u8 {
        match self {
            Alg::Es256 => 1,
            Alg::MlDsa44 => 2,
            Alg::MlDsa65 => 3,
            Alg::MlDsa87 => 4,
        }
    }

    pub fn from_code(v: u8) -> Option<Alg> {
        Some(match v {
            1 => Alg::Es256,
            2 => Alg::MlDsa44,
            3 => Alg::MlDsa65,
            4 => Alg::MlDsa87,
            _ => return None,
        })
    }

    pub fn is_post_quantum(self) -> bool {
        !matches!(self, Alg::Es256)
    }
}

/// Derives a P-256 private key from a 32-byte seed.
pub fn p256_from_seed(seed: &[u8; 32]) -> p256::SecretKey {
    let mut ctr = 0u8;
    loop {
        let mut okm = [0u8; 32];
        hkdf_sha256(&[], seed, &[b'p', b'2', b'5', b'6', ctr], &mut okm);
        let sk = p256::SecretKey::from_slice(&okm);
        okm.zeroize();
        if let Ok(sk) = sk {
            return sk;
        }
        ctr = ctr.wrapping_add(1);
    }
}

/// Returns the affine coordinates (x, y) of a P-256 public key.
pub fn p256_public_xy(sk: &p256::SecretKey) -> ([u8; 32], [u8; 32]) {
    let enc = sk.public_key().to_sec1_bytes();
    let mut x = [0u8; 32];
    let mut y = [0u8; 32];
    // Uncompressed SEC1: 0x04 || X || Y
    x.copy_from_slice(&enc[1..33]);
    y.copy_from_slice(&enc[33..65]);
    (x, y)
}

/// ECDSA P-256/SHA-256 signature, DER encoded (deterministic, RFC 6979).
#[inline(never)]
pub fn p256_sign_der(sk: &p256::SecretKey, msg: &[u8]) -> Vec<u8> {
    let key = p256::ecdsa::SigningKey::from(sk);
    let sig: p256::ecdsa::Signature = key.sign(msg);
    let raw = sig.to_bytes();
    der::ecdsa_sig(&raw[..32], &raw[32..])
}

// ML-DSA (FIPS 204) through libcrux-ml-dsa (portable, formally verified).
//
// Key material lives on the heap and key generation and signing are separate,
// non-inlined functions: each needs a large stack frame (up to ~200 KiB for
// ML-DSA-87) and they must not be added together on a microcontroller.
macro_rules! mldsa {
    ($module:ident, $keygen:ident, $sign_inner:ident, $sign:ident, $sk_len:expr, $vk_len:expr) => {
        /// Derives the key pair from `seed` (FIPS 204 ML-DSA.KeyGen_internal).
        #[inline(never)]
        fn $keygen(seed: &[u8; 32], sk: &mut [u8], vk: &mut [u8]) {
            libcrux_ml_dsa::$module::portable::generate_key_pair_mut(
                *seed,
                sk.try_into().expect("signing key size"),
                vk.try_into().expect("verification key size"),
            );
        }

        #[inline(never)]
        fn $sign_inner(sk: &[u8], msg: &[u8], ctx: &[u8], rnd: &[u8; 32]) -> Vec<u8> {
            let mut key =
                libcrux_ml_dsa::MLDSASigningKey::new(sk.try_into().expect("signing key size"));
            let out = match libcrux_ml_dsa::$module::portable::sign(&key, msg, ctx, *rnd) {
                Ok(sig) => sig.as_ref().to_vec(),
                // Only possible if rejection sampling does not terminate,
                // which has negligible probability.
                Err(_) => Vec::new(),
            };
            key.as_ref_mut().zeroize();
            out
        }

        /// ML-DSA.Sign with context `ctx`, hedged with `rnd`.
        fn $sign(seed: &[u8; 32], msg: &[u8], ctx: &[u8], rnd: &[u8; 32]) -> Vec<u8> {
            let mut sk = vec![0u8; $sk_len];
            let mut vk = vec![0u8; $vk_len];
            // Key generation returns before signing starts, so their stack
            // frames are never live at the same time.
            $keygen(seed, &mut sk, &mut vk);
            let out = $sign_inner(&sk, msg, ctx, rnd);
            sk.zeroize();
            out
        }
    };
}

mldsa!(
    ml_dsa_44,
    mldsa44_keygen,
    mldsa44_sign_inner,
    mldsa44_sign,
    2560,
    1312
);
mldsa!(
    ml_dsa_65,
    mldsa65_keygen,
    mldsa65_sign_inner,
    mldsa65_sign,
    4032,
    1952
);
mldsa!(
    ml_dsa_87,
    mldsa87_keygen,
    mldsa87_sign_inner,
    mldsa87_sign,
    4896,
    2592
);

fn mldsa_public(alg: Alg, seed: &[u8; 32]) -> Vec<u8> {
    let (sk_len, vk_len) = match alg {
        Alg::MlDsa44 => (2560, 1312),
        Alg::MlDsa65 => (4032, 1952),
        _ => (4896, 2592),
    };
    let mut sk = vec![0u8; sk_len];
    let mut vk = vec![0u8; vk_len];
    match alg {
        Alg::MlDsa44 => mldsa44_keygen(seed, &mut sk, &mut vk),
        Alg::MlDsa65 => mldsa65_keygen(seed, &mut sk, &mut vk),
        _ => mldsa87_keygen(seed, &mut sk, &mut vk),
    }
    sk.zeroize();
    vk
}

/// Raw public key bytes for `alg` derived from `seed`.
/// ES256: uncompressed SEC1 point; ML-DSA: FIPS 204 encoded public key.
pub fn public_key(alg: Alg, seed: &[u8; 32]) -> Vec<u8> {
    match alg {
        Alg::Es256 => p256_from_seed(seed).public_key().to_sec1_bytes().to_vec(),
        _ => mldsa_public(alg, seed),
    }
}

/// COSE_Key encoding (CTAP2 canonical CBOR) of the credential public key.
pub fn public_key_cose(alg: Alg, seed: &[u8; 32]) -> Vec<u8> {
    let pk = public_key(alg, seed);
    let mut e = minicbor::Encoder::new(Vec::new());
    match alg {
        Alg::Es256 => {
            // {1: EC2, 3: ES256, -1: P-256, -2: x, -3: y}
            e.map(5).unwrap();
            e.u8(1).unwrap().u8(2).unwrap();
            e.u8(3).unwrap().i32(alg.cose()).unwrap();
            e.i8(-1).unwrap().u8(1).unwrap();
            e.i8(-2).unwrap().bytes(&pk[1..33]).unwrap();
            e.i8(-3).unwrap().bytes(&pk[33..65]).unwrap();
        }
        _ => {
            // RFC 9964 (ML-DSA for JOSE and COSE): {1: AKP (7), 3: alg, -1: pub}
            e.map(3).unwrap();
            e.u8(1).unwrap().u8(7).unwrap();
            e.u8(3).unwrap().i32(alg.cose()).unwrap();
            e.i8(-1).unwrap().bytes(&pk).unwrap();
        }
    }
    e.into_writer()
}

/// Signs `msg` with the credential key derived from `seed`.
/// `rnd` hedges ML-DSA signing; it is unused for ES256.
pub fn sign(alg: Alg, seed: &[u8; 32], msg: &[u8], rnd: &[u8; 32]) -> Vec<u8> {
    match alg {
        Alg::Es256 => p256_sign_der(&p256_from_seed(seed), msg),
        Alg::MlDsa44 => mldsa44_sign(seed, msg, &[], rnd),
        Alg::MlDsa65 => mldsa65_sign(seed, msg, &[], rnd),
        Alg::MlDsa87 => mldsa87_sign(seed, msg, &[], rnd),
    }
}

// SSH composite signatures: ML-DSA-44 + Ed25519
// (draft-ietf-sshm-composite-sigs, MLDSA44-Ed25519-SHA512 of the LAMPS
// composite signatures draft).

/// Private key: ML-DSA-44 seed (32 bytes) followed by the Ed25519 seed (32).
pub const SSH_SEED_LEN: usize = 64;
/// Public key: ML-DSA-44 public key (1312 bytes) followed by Ed25519 (32).
pub const SSH_PUBLIC_KEY_LEN: usize = 1312 + 32;
/// Signature: ML-DSA-44 signature (2420 bytes) followed by Ed25519 (64).
pub const SSH_SIGNATURE_LEN: usize = 2420 + 64;

const COMPOSITE_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const COMPOSITE_LABEL: &[u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";

fn ssh_seeds(seed: &[u8; SSH_SEED_LEN]) -> ([u8; 32], [u8; 32]) {
    let mut mldsa = [0u8; 32];
    let mut ed = [0u8; 32];
    mldsa.copy_from_slice(&seed[..32]);
    ed.copy_from_slice(&seed[32..]);
    (mldsa, ed)
}

#[inline(never)]
fn ed25519_public(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

#[inline(never)]
fn ed25519_sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    use ed25519_dalek::Signer;
    ed25519_dalek::SigningKey::from_bytes(seed).sign(msg).to_bytes()
}

/// Composite public key (`mldsa_pk || ed25519_pk`) of the SSH key `seed`.
pub fn ssh_public_key(seed: &[u8; SSH_SEED_LEN]) -> Vec<u8> {
    let (mut mldsa, mut ed) = ssh_seeds(seed);
    let mut pk = mldsa_public(Alg::MlDsa44, &mldsa);
    pk.extend_from_slice(&ed25519_public(&ed));
    mldsa.zeroize();
    ed.zeroize();
    pk
}

/// Composite signature (`mldsa_sig || ed25519_sig`) of `msg`. Both
/// algorithms sign `M' = Prefix || Label || len(ctx) || ctx || SHA-512(msg)`
/// with an empty `ctx`; ML-DSA uses the label as its own context string and
/// is hedged with `rnd`. Returns an empty vector if signing fails.
pub fn ssh_sign(seed: &[u8; SSH_SEED_LEN], msg: &[u8], rnd: &[u8; 32]) -> Vec<u8> {
    let mut m = Vec::with_capacity(COMPOSITE_PREFIX.len() + COMPOSITE_LABEL.len() + 1 + 64);
    m.extend_from_slice(COMPOSITE_PREFIX);
    m.extend_from_slice(COMPOSITE_LABEL);
    m.push(0);
    m.extend_from_slice(&Sha512::digest(msg));

    let (mut mldsa, mut ed) = ssh_seeds(seed);
    let mut sig = mldsa44_sign(&mldsa, &m, COMPOSITE_LABEL, rnd);
    if !sig.is_empty() {
        sig.extend_from_slice(&ed25519_sign(&ed, &m));
    }
    mldsa.zeroize();
    ed.zeroize();
    sig
}

// Credential ID wrapping

const CRED_VERSION: u8 = 1;
/// version(1) | alg(1) | nonce(12) | encrypted seed(32) | tag(16)
pub const CRED_ID_LEN: usize = 62;

fn wrap_key(master: &[u8; 32]) -> [u8; 32] {
    let mut k = [0u8; 32];
    hkdf_sha256(&[], master, b"piquantumkey credential wrap", &mut k);
    k
}

/// Builds a credential ID that carries the (encrypted) key seed, bound to the
/// relying party and the algorithm.
pub fn wrap_credential(
    master: &[u8; 32],
    rp_id_hash: &[u8; 32],
    alg: Alg,
    seed: &[u8; 32],
    nonce: &[u8; 12],
) -> Vec<u8> {
    let mut key = wrap_key(master);
    let cipher = ChaCha20Poly1305::new((&key).into());
    key.zeroize();
    let mut aad = [0u8; 34];
    aad[0] = CRED_VERSION;
    aad[1] = alg.code();
    aad[2..].copy_from_slice(rp_id_hash);
    let mut ct = *seed;
    let tag = cipher
        .encrypt_inout_detached(nonce.into(), &aad, (&mut ct[..]).into())
        .expect("fixed size plaintext");
    let mut id = Vec::with_capacity(CRED_ID_LEN);
    id.push(CRED_VERSION);
    id.push(alg.code());
    id.extend_from_slice(nonce);
    id.extend_from_slice(&ct);
    id.extend_from_slice(&tag);
    id
}

/// Recovers algorithm and key seed from a credential ID. Returns `None` if the
/// ID was not created by this device for this relying party.
pub fn unwrap_credential(
    master: &[u8; 32],
    rp_id_hash: &[u8; 32],
    id: &[u8],
) -> Option<(Alg, [u8; 32])> {
    if id.len() != CRED_ID_LEN || id[0] != CRED_VERSION {
        return None;
    }
    let alg = Alg::from_code(id[1])?;
    let mut key = wrap_key(master);
    let cipher = ChaCha20Poly1305::new((&key).into());
    key.zeroize();
    let mut aad = [0u8; 34];
    aad[..2].copy_from_slice(&id[..2]);
    aad[2..].copy_from_slice(rp_id_hash);
    let nonce: [u8; 12] = id[2..14].try_into().ok()?;
    let mut seed: [u8; 32] = id[14..46].try_into().ok()?;
    let tag: [u8; 16] = id[46..62].try_into().ok()?;
    cipher
        .decrypt_inout_detached((&nonce).into(), &aad, (&mut seed[..]).into(), (&tag).into())
        .ok()?;
    Some((alg, seed))
}

// PIN/UV auth protocols

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PinProtocol {
    One,
    Two,
}

impl PinProtocol {
    pub fn from_u64(v: u64) -> Option<Self> {
        match v {
            1 => Some(PinProtocol::One),
            2 => Some(PinProtocol::Two),
            _ => None,
        }
    }

    /// authenticate(key, message) verification.
    pub fn verify(self, key: &[u8], parts: &[&[u8]], sig: &[u8]) -> bool {
        let mac = hmac_sha256(key, parts);
        match self {
            PinProtocol::One => ct_eq(&mac[..16], sig),
            PinProtocol::Two => ct_eq(&mac, sig),
        }
    }
}

/// Shared secret established through ECDH with the platform.
pub struct SharedSecret {
    pub proto: PinProtocol,
    hmac_key: [u8; 32],
    aes_key: [u8; 32],
}

impl Drop for SharedSecret {
    fn drop(&mut self) {
        self.hmac_key.zeroize();
        self.aes_key.zeroize();
    }
}

impl SharedSecret {
    pub fn verify(&self, parts: &[&[u8]], sig: &[u8]) -> bool {
        self.proto.verify(&self.hmac_key, parts, sig)
    }

    /// Full HMAC-SHA-256 over `parts` (platform side of `verify`; protocol 1
    /// uses the first 16 bytes).
    pub fn authenticate(&self, parts: &[&[u8]]) -> [u8; 32] {
        hmac_sha256(&self.hmac_key, parts)
    }

    /// Encrypts `pt` (multiple of 16 bytes). `iv` is only used by protocol 2.
    pub fn encrypt(&self, iv: &[u8; 16], pt: &[u8]) -> Vec<u8> {
        match self.proto {
            PinProtocol::One => {
                let mut out = pt.to_vec();
                aes256_cbc_encrypt(&self.aes_key, &[0u8; 16], &mut out);
                out
            }
            PinProtocol::Two => {
                let mut out = Vec::with_capacity(16 + pt.len());
                out.extend_from_slice(iv);
                out.extend_from_slice(pt);
                aes256_cbc_encrypt(&self.aes_key, iv, &mut out[16..]);
                out
            }
        }
    }

    pub fn decrypt(&self, ct: &[u8]) -> Option<Vec<u8>> {
        match self.proto {
            PinProtocol::One => {
                if ct.is_empty() || !ct.len().is_multiple_of(16) {
                    return None;
                }
                let mut out = ct.to_vec();
                aes256_cbc_decrypt(&self.aes_key, &[0u8; 16], &mut out);
                Some(out)
            }
            PinProtocol::Two => {
                if ct.len() < 32 || !ct.len().is_multiple_of(16) {
                    return None;
                }
                let iv: [u8; 16] = ct[..16].try_into().ok()?;
                let mut out = ct[16..].to_vec();
                aes256_cbc_decrypt(&self.aes_key, &iv, &mut out);
                Some(out)
            }
        }
    }
}

/// Authenticator side ECDH key agreement key.
pub struct KeyAgreement {
    sk: p256::SecretKey,
}

impl KeyAgreement {
    pub fn new(seed: &[u8; 32]) -> Self {
        Self {
            sk: p256_from_seed(seed),
        }
    }

    pub fn public_xy(&self) -> ([u8; 32], [u8; 32]) {
        p256_public_xy(&self.sk)
    }

    pub fn shared_secret(&self, proto: PinProtocol, x: &[u8], y: &[u8]) -> Option<SharedSecret> {
        if x.len() != 32 || y.len() != 32 {
            return None;
        }
        let mut sec1 = [0u8; 65];
        sec1[0] = 4;
        sec1[1..33].copy_from_slice(x);
        sec1[33..].copy_from_slice(y);
        let peer = p256::PublicKey::from_sec1_bytes(&sec1).ok()?;
        let z = p256::ecdh::diffie_hellman(self.sk.to_nonzero_scalar(), peer.as_affine());
        let z = z.raw_secret_bytes();
        let mut hmac_key = [0u8; 32];
        let mut aes_key = [0u8; 32];
        match proto {
            PinProtocol::One => {
                hmac_key = sha256(&[z.as_slice()]);
                aes_key = hmac_key;
            }
            PinProtocol::Two => {
                hkdf_sha256(&[0u8; 32], z.as_slice(), b"CTAP2 HMAC key", &mut hmac_key);
                hkdf_sha256(&[0u8; 32], z.as_slice(), b"CTAP2 AES key", &mut aes_key);
            }
        }
        Some(SharedSecret {
            proto,
            hmac_key,
            aes_key,
        })
    }
}
