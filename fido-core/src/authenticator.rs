//! CTAP2 authenticator logic.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use minicbor::Decoder;
use zeroize::Zeroize;

use crate::cbor::{self, Enc};
use crate::crypto::{self, Alg, KeyAgreement, PinProtocol, SharedSecret};
use crate::ctaphid;
use crate::error::{self, err, CtapError};
use crate::platform::{Platform, UserPresence};
use crate::x509::{self, AttestationConfig};

/// Maximum number of discoverable (resident) credentials.
pub const MAX_RESIDENT_CREDENTIALS: usize = 64;
/// Maximum number of credential descriptors accepted in allow/exclude lists.
pub const MAX_CREDENTIAL_COUNT_IN_LIST: usize = 16;
pub const MAX_PIN_RETRIES: u8 = 8;
/// Stored relying party IDs and user names are truncated to these lengths
/// (bytes), which keeps every resident credential record below 512 bytes.
pub const MAX_STORED_RP_ID: usize = 128;
pub const MAX_STORED_NAME: usize = 64;
pub const MIN_PIN_LENGTH: usize = 4;
pub const FIRMWARE_VERSION: u32 = 0x0001_0000;

// Persistent record keys
const KEY_STATE: u16 = 1;
const KEY_COUNTER: u16 = 2;
const KEY_IDENTITY: u16 = 3;
// 4: SSH key (`ssh::KEY_SSH`)
const KEY_RESIDENT_BASE: u16 = 0x100;

// CTAP2 commands
const CMD_MAKE_CREDENTIAL: u8 = 0x01;
const CMD_GET_ASSERTION: u8 = 0x02;
const CMD_GET_INFO: u8 = 0x04;
const CMD_CLIENT_PIN: u8 = 0x06;
const CMD_RESET: u8 = 0x07;
const CMD_GET_NEXT_ASSERTION: u8 = 0x08;
const CMD_CREDENTIAL_MANAGEMENT: u8 = 0x0A;
const CMD_SELECTION: u8 = 0x0B;
const CMD_CREDENTIAL_MANAGEMENT_PREVIEW: u8 = 0x41;

// authenticatorData flags
const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;

// pinUvAuthToken permissions
const PERM_MC: u8 = 0x01;
const PERM_GA: u8 = 0x02;
const PERM_CM: u8 = 0x04;
const PERM_SUPPORTED: u8 = PERM_MC | PERM_GA | PERM_CM;

/// pinUvAuthToken lifetime.
const TOKEN_LIFETIME_MS: u64 = 10 * 60 * 1000;
/// getNextAssertion / enumeration state lifetime.
const STATE_LIFETIME_MS: u64 = 30 * 1000;
/// Reset is only accepted shortly after power up.
const RESET_WINDOW_MS: u64 = 10 * 1000;

#[derive(Clone)]
struct Resident {
    slot: u16,
    seq: u32,
    rp_id_hash: [u8; 32],
    rp_id: String,
    user_id: Vec<u8>,
    user_name: Option<String>,
    display_name: Option<String>,
    cred_id: Vec<u8>,
}

impl Resident {
    fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.map(7);
        e.uint(1).bytes(&self.rp_id_hash);
        e.uint(2).str(&self.rp_id);
        e.uint(3).bytes(&self.user_id);
        e.uint(4).str(self.user_name.as_deref().unwrap_or(""));
        e.uint(5).str(self.display_name.as_deref().unwrap_or(""));
        e.uint(6).bytes(&self.cred_id);
        e.uint(7).uint(self.seq as u64);
        e.finish()
    }

    fn decode(slot: u16, data: &[u8]) -> Option<Self> {
        fn opt(s: &str) -> Option<String> {
            if s.is_empty() {
                None
            } else {
                Some(s.into())
            }
        }
        let mut d = Decoder::new(data);
        let n = d.map().ok()??;
        let mut r = Resident {
            slot,
            seq: 0,
            rp_id_hash: [0; 32],
            rp_id: String::new(),
            user_id: Vec::new(),
            user_name: None,
            display_name: None,
            cred_id: Vec::new(),
        };
        for _ in 0..n {
            match d.u8().ok()? {
                1 => r.rp_id_hash = d.bytes().ok()?.try_into().ok()?,
                2 => r.rp_id = d.str().ok()?.into(),
                3 => r.user_id = d.bytes().ok()?.to_vec(),
                4 => r.user_name = opt(d.str().ok()?),
                5 => r.display_name = opt(d.str().ok()?),
                6 => r.cred_id = d.bytes().ok()?.to_vec(),
                7 => r.seq = d.u32().ok()?,
                _ => d.skip().ok()?,
            }
        }
        Some(r)
    }
}

struct Token {
    value: [u8; 32],
    proto: PinProtocol,
    permissions: u8,
    rp_id_hash: Option<[u8; 32]>,
    issued_ms: u64,
}

/// A credential that can answer a getAssertion request.
struct Candidate {
    cred_id: Vec<u8>,
    alg: Alg,
    seed: [u8; 32],
    user: Option<(Vec<u8>, Option<String>, Option<String>)>,
}

impl Drop for Candidate {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

struct NextAssertion {
    rp_id_hash: [u8; 32],
    client_data_hash: Vec<u8>,
    remaining: Vec<Candidate>,
    flags: u8,
    started_ms: u64,
}

struct Enumeration {
    /// Indices into `resident`, consumed from the end.
    remaining: Vec<u16>,
    rps: bool,
    started_ms: u64,
}

/// The FIDO2 authenticator.
pub struct Authenticator {
    cfg: AttestationConfig,
    att_seed: [u8; 32],
    cert: Vec<u8>,
    master: [u8; 32],
    pin_hash: Option<[u8; 16]>,
    pin_retries: u8,
    counter: u32,
    seq: u32,
    resident: Vec<Resident>,
    key_agreement: KeyAgreement,
    token: Option<Token>,
    pin_failures: u8,
    next_assertion: Option<NextAssertion>,
    enumeration: Option<Enumeration>,
    next_cid: u32,
}

/// Truncates `s` to at most `max` bytes on a character boundary. CTAP allows
/// authenticators to truncate stored names; it bounds the record size.
fn truncated(s: &str, max: usize) -> String {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].into()
}

fn random<const N: usize, P: Platform>(p: &mut P) -> [u8; N] {
    let mut b = [0u8; N];
    p.fill_random(&mut b);
    b
}

async fn require_presence<P: Platform>(p: &mut P) -> Result<(), CtapError> {
    match p.user_presence().await {
        UserPresence::Present => Ok(()),
        UserPresence::Timeout => err(error::USER_ACTION_TIMEOUT),
        UserPresence::Cancelled => err(error::KEEPALIVE_CANCEL),
    }
}

fn store<T>(r: Result<T, crate::platform::StoreError>) -> Result<T, CtapError> {
    r.map_err(|_| CtapError(error::OTHER))
}

impl Authenticator {
    /// Loads the persistent state, creating the device identity (attestation
    /// key and certificate) and master secret on first boot.
    pub async fn new<P: Platform>(cfg: AttestationConfig, p: &mut P) -> Self {
        let mut a = Authenticator {
            cfg,
            att_seed: [0; 32],
            cert: Vec::new(),
            master: [0; 32],
            pin_hash: None,
            pin_retries: MAX_PIN_RETRIES,
            counter: 0,
            seq: 0,
            resident: Vec::new(),
            key_agreement: KeyAgreement::new(&random(p)),
            token: None,
            pin_failures: 0,
            next_assertion: None,
            enumeration: None,
            next_cid: 1,
        };

        if !a.load_identity(p).await {
            a.att_seed = random(p);
            let key = crypto::p256_from_seed(&a.att_seed);
            a.cert = x509::self_signed(&a.cfg, &key, &random(p));
            let mut e = Enc::new();
            e.map(2).uint(1).bytes(&a.att_seed).uint(2).bytes(&a.cert);
            let _ = p.save(KEY_IDENTITY, &e.finish()).await;
        }
        if !a.load_state(p).await {
            a.master = random(p);
            let _ = a.save_state(p).await;
        }
        if let Some(c) = p.load(KEY_COUNTER).await {
            if let Ok(b) = <[u8; 4]>::try_from(c.as_slice()) {
                a.counter = u32::from_be_bytes(b);
            }
        }
        for slot in 0..MAX_RESIDENT_CREDENTIALS as u16 {
            if let Some(data) = p.load(KEY_RESIDENT_BASE + slot).await {
                if let Some(r) = Resident::decode(slot, &data) {
                    a.seq = a.seq.max(r.seq);
                    a.resident.push(r);
                }
            }
        }
        a
    }

    async fn load_identity<P: Platform>(&mut self, p: &mut P) -> bool {
        let Some(data) = p.load(KEY_IDENTITY).await else {
            return false;
        };
        let mut d = Decoder::new(&data);
        let parsed = (|| {
            let n = d.map().ok()??;
            let (mut seed, mut cert) = (None, None);
            for _ in 0..n {
                match d.u8().ok()? {
                    1 => seed = <[u8; 32]>::try_from(d.bytes().ok()?).ok(),
                    2 => cert = Some(d.bytes().ok()?.to_vec()),
                    _ => d.skip().ok()?,
                }
            }
            Some((seed?, cert?))
        })();
        match parsed {
            Some((seed, cert)) => {
                self.att_seed = seed;
                self.cert = cert;
                true
            }
            None => false,
        }
    }

    async fn load_state<P: Platform>(&mut self, p: &mut P) -> bool {
        let Some(data) = p.load(KEY_STATE).await else {
            return false;
        };
        let mut d = Decoder::new(&data);
        let parsed = (|| {
            let n = d.map().ok()??;
            let (mut master, mut pin, mut retries) = (None, None, MAX_PIN_RETRIES);
            for _ in 0..n {
                match d.u8().ok()? {
                    1 => master = <[u8; 32]>::try_from(d.bytes().ok()?).ok(),
                    2 => pin = <[u8; 16]>::try_from(d.bytes().ok()?).ok(),
                    3 => retries = d.u8().ok()?,
                    _ => d.skip().ok()?,
                }
            }
            Some((master?, pin, retries))
        })();
        match parsed {
            Some((master, pin, retries)) => {
                self.master = master;
                self.pin_hash = pin;
                self.pin_retries = retries;
                true
            }
            None => false,
        }
    }

    async fn save_state<P: Platform>(&mut self, p: &mut P) -> Result<(), CtapError> {
        let mut e = Enc::new();
        e.map(if self.pin_hash.is_some() { 3 } else { 2 });
        e.uint(1).bytes(&self.master);
        if let Some(h) = &self.pin_hash {
            e.uint(2).bytes(h);
        }
        e.uint(3).uint(self.pin_retries as u64);
        let mut buf = e.finish();
        let r = p.save(KEY_STATE, &buf).await;
        buf.zeroize();
        store(r)
    }

    async fn bump_counter<P: Platform>(&mut self, p: &mut P) -> Result<u32, CtapError> {
        self.counter = self.counter.wrapping_add(1);
        store(p.save(KEY_COUNTER, &self.counter.to_be_bytes()).await)?;
        Ok(self.counter)
    }

    /// DER encoded attestation certificate.
    pub fn attestation_certificate(&self) -> &[u8] {
        &self.cert
    }

    // CTAPHID level

    /// Processes one complete CTAPHID request and returns the response
    /// `(command, payload)`, if any.
    pub async fn handle_hid<P: Platform>(
        &mut self,
        cid: u32,
        cmd: u8,
        data: &[u8],
        p: &mut P,
    ) -> Option<(u8, Vec<u8>)> {
        let hid_err = |code: u8| Some((ctaphid::CMD_ERROR, vec![code]));
        match cmd {
            ctaphid::CMD_INIT => {
                if data.len() != 8 {
                    return hid_err(ctaphid::ERR_INVALID_LEN);
                }
                let new_cid = if cid == ctaphid::BROADCAST_CID {
                    let c = self.next_cid;
                    self.next_cid = if c >= 0xFFFF_FFFE { 1 } else { c + 1 };
                    c
                } else {
                    cid
                };
                let mut out = Vec::with_capacity(17);
                out.extend_from_slice(data);
                out.extend_from_slice(&new_cid.to_be_bytes());
                out.push(2); // CTAPHID protocol version
                out.push((FIRMWARE_VERSION >> 16) as u8);
                out.push((FIRMWARE_VERSION >> 8) as u8);
                out.push(FIRMWARE_VERSION as u8);
                out.push(ctaphid::CAP_WINK | ctaphid::CAP_CBOR | ctaphid::CAP_NMSG);
                Some((ctaphid::CMD_INIT, out))
            }
            ctaphid::CMD_PING => Some((ctaphid::CMD_PING, data.to_vec())),
            ctaphid::CMD_WINK => Some((ctaphid::CMD_WINK, Vec::new())),
            ctaphid::CMD_LOCK => Some((ctaphid::CMD_LOCK, Vec::new())),
            ctaphid::CMD_CANCEL => None,
            ctaphid::CMD_CBOR => {
                if data.is_empty() {
                    return hid_err(ctaphid::ERR_INVALID_LEN);
                }
                Some((ctaphid::CMD_CBOR, self.ctap2(data, p).await))
            }
            ctaphid::CMD_VENDOR_SSH => {
                if data.is_empty() {
                    return hid_err(ctaphid::ERR_INVALID_LEN);
                }
                Some((ctaphid::CMD_VENDOR_SSH, crate::ssh::handle(data, p).await))
            }
            _ => hid_err(ctaphid::ERR_INVALID_CMD),
        }
    }

    /// Processes a CTAP2 request (`command byte || CBOR`) and returns the
    /// response (`status byte || CBOR`).
    pub async fn ctap2<P: Platform>(&mut self, req: &[u8], p: &mut P) -> Vec<u8> {
        let Some((&cmd, body)) = req.split_first() else {
            return vec![error::INVALID_LENGTH];
        };
        if cmd != CMD_GET_NEXT_ASSERTION {
            self.next_assertion = None;
        }
        if cmd != CMD_CREDENTIAL_MANAGEMENT && cmd != CMD_CREDENTIAL_MANAGEMENT_PREVIEW {
            self.enumeration = None;
        }
        let result = match cmd {
            CMD_MAKE_CREDENTIAL => self.make_credential(body, p).await,
            CMD_GET_ASSERTION => self.get_assertion(body, p).await,
            CMD_GET_NEXT_ASSERTION => self.get_next_assertion(p).await,
            CMD_GET_INFO => Ok(self.get_info()),
            CMD_CLIENT_PIN => self.client_pin(body, p).await,
            CMD_RESET => self.reset(p).await,
            CMD_SELECTION => require_presence(p).await.map(|_| Vec::new()),
            CMD_CREDENTIAL_MANAGEMENT | CMD_CREDENTIAL_MANAGEMENT_PREVIEW => {
                self.credential_management(body, p).await
            }
            _ => err(error::INVALID_COMMAND),
        };
        match result {
            Ok(body) => {
                let mut out = Vec::with_capacity(body.len() + 1);
                out.push(0);
                out.extend_from_slice(&body);
                out
            }
            Err(e) => vec![e.0],
        }
    }

    // authenticatorGetInfo

    fn get_info(&self) -> Vec<u8> {
        let mut e = Enc::new();
        e.map(12);
        e.uint(0x01).array(2).str("FIDO_2_0").str("FIDO_2_1");
        e.uint(0x03).bytes(&self.cfg.aaguid);
        e.uint(0x04).map(6);
        e.str("rk").bool(true);
        e.str("up").bool(true);
        e.str("plat").bool(false);
        e.str("credMgmt").bool(true);
        e.str("clientPin").bool(self.pin_hash.is_some());
        e.str("pinUvAuthToken").bool(true);
        e.uint(0x05).uint(ctaphid::MAX_MSG_SIZE as u64);
        e.uint(0x06).array(2).uint(2).uint(1);
        e.uint(0x07).uint(MAX_CREDENTIAL_COUNT_IN_LIST as u64);
        e.uint(0x08).uint(crypto::CRED_ID_LEN as u64);
        e.uint(0x09).array(1).str("usb");
        e.uint(0x0A).array(Alg::ALL.len() as u64);
        for alg in Alg::ALL {
            e.map(2)
                .str("alg")
                .int(alg.cose() as i64)
                .str("type")
                .str("public-key");
        }
        e.uint(0x0D).uint(MIN_PIN_LENGTH as u64);
        e.uint(0x0E).uint(FIRMWARE_VERSION as u64);
        e.uint(0x14)
            .uint((MAX_RESIDENT_CREDENTIALS - self.resident.len()) as u64);
        e.finish()
    }

    // pinUvAuthToken checks

    /// Verifies `pinUvAuthParam` over `msg` with the current pinUvAuthToken.
    fn verify_token(
        &mut self,
        pin_auth: &[u8],
        proto: Option<u64>,
        msg: &[&[u8]],
        permission: u8,
        rp_id_hash: Option<&[u8; 32]>,
        now_ms: u64,
    ) -> Result<(), CtapError> {
        let proto = proto.ok_or(CtapError(error::MISSING_PARAMETER))?;
        let proto = PinProtocol::from_u64(proto).ok_or(CtapError(error::INVALID_PARAMETER))?;
        let Some(token) = &mut self.token else {
            return err(error::PIN_AUTH_INVALID);
        };
        if now_ms.saturating_sub(token.issued_ms) > TOKEN_LIFETIME_MS {
            self.token = None;
            return err(error::PIN_AUTH_INVALID);
        }
        if token.proto != proto || !proto.verify(&token.value, msg, pin_auth) {
            return err(error::PIN_AUTH_INVALID);
        }
        if token.permissions & permission == 0 {
            return err(error::PIN_AUTH_INVALID);
        }
        if let Some(rp) = rp_id_hash {
            match &token.rp_id_hash {
                Some(bound) if bound != rp => return err(error::PIN_AUTH_INVALID),
                Some(_) => {}
                None => token.rp_id_hash = Some(*rp),
            }
        }
        Ok(())
    }

    // authenticatorMakeCredential

    async fn make_credential<P: Platform>(
        &mut self,
        body: &[u8],
        p: &mut P,
    ) -> Result<Vec<u8>, CtapError> {
        let mut d = Decoder::new(body);
        let mut cdh: Option<&[u8]> = None;
        let mut rp_id: Option<&str> = None;
        let mut user_id: Option<&[u8]> = None;
        let mut user_name: Option<&str> = None;
        let mut display_name: Option<&str> = None;
        let mut alg: Option<Alg> = None;
        let mut has_params = false;
        let mut exclude: Vec<&[u8]> = Vec::new();
        let mut rk = false;
        let mut pin_auth: Option<&[u8]> = None;
        let mut pin_proto: Option<u64> = None;

        for _ in 0..cbor::map_len(&mut d)? {
            match d.u32()? {
                1 => cdh = Some(d.bytes()?),
                2 => {
                    for _ in 0..cbor::map_len(&mut d)? {
                        match d.str()? {
                            "id" => rp_id = Some(d.str()?),
                            _ => d.skip()?,
                        }
                    }
                }
                3 => {
                    for _ in 0..cbor::map_len(&mut d)? {
                        match d.str()? {
                            "id" => user_id = Some(d.bytes()?),
                            "name" => user_name = Some(d.str()?),
                            "displayName" => display_name = Some(d.str()?),
                            _ => d.skip()?,
                        }
                    }
                }
                4 => {
                    has_params = true;
                    for _ in 0..cbor::array_len(&mut d)? {
                        let mut entry_alg = None;
                        let mut is_pk = false;
                        for _ in 0..cbor::map_len(&mut d)? {
                            match d.str()? {
                                "alg" => entry_alg = Some(d.i64()?),
                                "type" => is_pk = d.str()? == "public-key",
                                _ => d.skip()?,
                            }
                        }
                        let entry_alg = entry_alg.ok_or(CtapError(error::MISSING_PARAMETER))?;
                        if alg.is_none() && is_pk {
                            alg = Alg::from_cose(entry_alg);
                        }
                    }
                }
                5 => exclude = cbor::descriptors(&mut d)?,
                7 => {
                    for _ in 0..cbor::map_len(&mut d)? {
                        match d.str()? {
                            "rk" => rk = d.bool()?,
                            "up" => {
                                if !d.bool()? {
                                    return err(error::INVALID_OPTION);
                                }
                            }
                            "uv" => {
                                if d.bool()? {
                                    return err(error::UNSUPPORTED_OPTION);
                                }
                            }
                            _ => d.skip()?,
                        }
                    }
                }
                8 => pin_auth = Some(d.bytes()?),
                9 => pin_proto = Some(d.u64()?),
                _ => d.skip()?,
            }
        }

        let missing = CtapError(error::MISSING_PARAMETER);
        let cdh = cdh.ok_or(missing)?;
        let rp_id = rp_id.ok_or(missing)?;
        let user_id = user_id.ok_or(missing)?;
        if !has_params {
            return Err(missing);
        }
        if cdh.len() != 32 {
            return err(error::INVALID_LENGTH);
        }
        if user_id.is_empty() || user_id.len() > 64 {
            return err(error::INVALID_LENGTH);
        }
        if exclude.len() > MAX_CREDENTIAL_COUNT_IN_LIST {
            return err(error::INVALID_LENGTH);
        }
        let rp_id_hash = crypto::sha256(&[rp_id.as_bytes()]);

        // Legacy platform probe: zero length pinUvAuthParam.
        if let Some(pa) = pin_auth {
            if pa.is_empty() {
                require_presence(p).await?;
                return err(if self.pin_hash.is_some() {
                    error::PIN_INVALID
                } else {
                    error::PIN_NOT_SET
                });
            }
        }
        let alg = alg.ok_or(CtapError(error::UNSUPPORTED_ALGORITHM))?;

        let mut flags = FLAG_UP | FLAG_AT;
        match pin_auth {
            Some(pa) => {
                self.verify_token(
                    pa,
                    pin_proto,
                    &[cdh],
                    PERM_MC,
                    Some(&rp_id_hash),
                    p.now_ms(),
                )?;
                flags |= FLAG_UV;
            }
            None if self.pin_hash.is_some() => return err(error::PUAT_REQUIRED),
            None => {}
        }

        for id in &exclude {
            if crypto::unwrap_credential(&self.master, &rp_id_hash, id).is_some() {
                require_presence(p).await?;
                return err(error::CREDENTIAL_EXCLUDED);
            }
        }

        require_presence(p).await?;

        let mut seed: [u8; 32] = random(p);
        let cred_id = crypto::wrap_credential(&self.master, &rp_id_hash, alg, &seed, &random(p));
        let cose_key = crypto::public_key_cose(alg, &seed);
        seed.zeroize();

        if rk {
            let existing = self
                .resident
                .iter()
                .position(|r| r.rp_id_hash == rp_id_hash && r.user_id == user_id);
            let slot = match existing {
                Some(i) => self.resident[i].slot,
                None => (0..MAX_RESIDENT_CREDENTIALS as u16)
                    .find(|s| !self.resident.iter().any(|r| r.slot == *s))
                    .ok_or(CtapError(error::KEY_STORE_FULL))?,
            };
            self.seq += 1;
            let record = Resident {
                slot,
                seq: self.seq,
                rp_id_hash,
                rp_id: truncated(rp_id, MAX_STORED_RP_ID),
                user_id: user_id.to_vec(),
                user_name: user_name
                    .filter(|s| !s.is_empty())
                    .map(|s| truncated(s, MAX_STORED_NAME)),
                display_name: display_name
                    .filter(|s| !s.is_empty())
                    .map(|s| truncated(s, MAX_STORED_NAME)),
                cred_id: cred_id.clone(),
            };
            store(p.save(KEY_RESIDENT_BASE + slot, &record.encode()).await)?;
            match existing {
                Some(i) => self.resident[i] = record,
                None => self.resident.push(record),
            }
        }

        let counter = self.bump_counter(p).await?;
        let mut auth_data = Vec::with_capacity(55 + cred_id.len() + cose_key.len());
        auth_data.extend_from_slice(&rp_id_hash);
        auth_data.push(flags);
        auth_data.extend_from_slice(&counter.to_be_bytes());
        auth_data.extend_from_slice(&self.cfg.aaguid);
        auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&cred_id);
        auth_data.extend_from_slice(&cose_key);

        // Packed attestation, signed with the device attestation key.
        let mut signed = auth_data.clone();
        signed.extend_from_slice(cdh);
        let att_key = crypto::p256_from_seed(&self.att_seed);
        let sig = crypto::p256_sign_der(&att_key, &signed);

        let mut e = Enc::new();
        e.map(3);
        e.uint(1).str("packed");
        e.uint(2).bytes(&auth_data);
        e.uint(3).map(3);
        e.str("alg").int(-7);
        e.str("sig").bytes(&sig);
        e.str("x5c").array(1).bytes(&self.cert);
        Ok(e.finish())
    }

    // authenticatorGetAssertion / authenticatorGetNextAssertion

    fn resident_candidate(&self, r: &Resident) -> Option<Candidate> {
        let (alg, seed) = crypto::unwrap_credential(&self.master, &r.rp_id_hash, &r.cred_id)?;
        Some(Candidate {
            cred_id: r.cred_id.clone(),
            alg,
            seed,
            user: Some((
                r.user_id.clone(),
                r.user_name.clone(),
                r.display_name.clone(),
            )),
        })
    }

    async fn get_assertion<P: Platform>(
        &mut self,
        body: &[u8],
        p: &mut P,
    ) -> Result<Vec<u8>, CtapError> {
        let mut d = Decoder::new(body);
        let mut rp_id: Option<&str> = None;
        let mut cdh: Option<&[u8]> = None;
        let mut allow: Option<Vec<&[u8]>> = None;
        let mut up = true;
        let mut pin_auth: Option<&[u8]> = None;
        let mut pin_proto: Option<u64> = None;

        for _ in 0..cbor::map_len(&mut d)? {
            match d.u32()? {
                1 => rp_id = Some(d.str()?),
                2 => cdh = Some(d.bytes()?),
                3 => allow = Some(cbor::descriptors(&mut d)?),
                5 => {
                    for _ in 0..cbor::map_len(&mut d)? {
                        match d.str()? {
                            "up" => up = d.bool()?,
                            "uv" => {
                                if d.bool()? {
                                    return err(error::UNSUPPORTED_OPTION);
                                }
                            }
                            "rk" => return err(error::UNSUPPORTED_OPTION),
                            _ => d.skip()?,
                        }
                    }
                }
                6 => pin_auth = Some(d.bytes()?),
                7 => pin_proto = Some(d.u64()?),
                _ => d.skip()?,
            }
        }
        let missing = CtapError(error::MISSING_PARAMETER);
        let rp_id = rp_id.ok_or(missing)?;
        let cdh = cdh.ok_or(missing)?;
        if cdh.len() != 32 {
            return err(error::INVALID_LENGTH);
        }
        let rp_id_hash = crypto::sha256(&[rp_id.as_bytes()]);

        if let Some(pa) = pin_auth {
            if pa.is_empty() {
                require_presence(p).await?;
                return err(if self.pin_hash.is_some() {
                    error::PIN_INVALID
                } else {
                    error::PIN_NOT_SET
                });
            }
        }

        let mut flags = 0;
        if let Some(pa) = pin_auth {
            self.verify_token(
                pa,
                pin_proto,
                &[cdh],
                PERM_GA,
                Some(&rp_id_hash),
                p.now_ms(),
            )?;
            flags |= FLAG_UV;
        }

        let from_allow_list = matches!(&allow, Some(l) if !l.is_empty());
        let mut candidates: Vec<Candidate> = Vec::new();
        if let Some(list) = allow.filter(|l| !l.is_empty()) {
            if list.len() > MAX_CREDENTIAL_COUNT_IN_LIST {
                return err(error::INVALID_LENGTH);
            }
            for id in list {
                if let Some((alg, seed)) = crypto::unwrap_credential(&self.master, &rp_id_hash, id)
                {
                    let user = self.resident.iter().find(|r| r.cred_id == id).map(|r| {
                        (
                            r.user_id.clone(),
                            r.user_name.clone(),
                            r.display_name.clone(),
                        )
                    });
                    candidates.push(Candidate {
                        cred_id: id.to_vec(),
                        alg,
                        seed,
                        user,
                    });
                    break; // only one credential is used with an allow list
                }
            }
        } else {
            let mut matching: Vec<&Resident> = self
                .resident
                .iter()
                .filter(|r| r.rp_id_hash == rp_id_hash)
                .collect();
            // Most recently created first.
            matching.sort_by_key(|r| core::cmp::Reverse(r.seq));
            for r in matching {
                if let Some(c) = self.resident_candidate(r) {
                    candidates.push(c);
                }
            }
        }
        if candidates.is_empty() {
            return err(error::NO_CREDENTIALS);
        }

        if up {
            require_presence(p).await?;
            flags |= FLAG_UP;
        }

        let total = candidates.len();
        let first = candidates.remove(0);
        let count = if from_allow_list || total == 1 {
            None
        } else {
            Some(total)
        };
        let out = self
            .assertion(&first, &rp_id_hash, cdh, flags, count, p)
            .await?;
        if !candidates.is_empty() {
            self.next_assertion = Some(NextAssertion {
                rp_id_hash,
                client_data_hash: cdh.to_vec(),
                remaining: candidates,
                flags,
                started_ms: p.now_ms(),
            });
        }
        Ok(out)
    }

    async fn get_next_assertion<P: Platform>(&mut self, p: &mut P) -> Result<Vec<u8>, CtapError> {
        let Some(mut state) = self.next_assertion.take() else {
            return err(error::NOT_ALLOWED);
        };
        if p.now_ms().saturating_sub(state.started_ms) > STATE_LIFETIME_MS
            || state.remaining.is_empty()
        {
            return err(error::NOT_ALLOWED);
        }
        let cand = state.remaining.remove(0);
        let out = self
            .assertion(
                &cand,
                &state.rp_id_hash,
                &state.client_data_hash,
                state.flags,
                None,
                p,
            )
            .await?;
        if !state.remaining.is_empty() {
            state.started_ms = p.now_ms();
            self.next_assertion = Some(state);
        }
        Ok(out)
    }

    async fn assertion<P: Platform>(
        &mut self,
        cand: &Candidate,
        rp_id_hash: &[u8; 32],
        cdh: &[u8],
        flags: u8,
        count: Option<usize>,
        p: &mut P,
    ) -> Result<Vec<u8>, CtapError> {
        let counter = self.bump_counter(p).await?;
        let mut auth_data = [0u8; 37];
        auth_data[..32].copy_from_slice(rp_id_hash);
        auth_data[32] = flags;
        auth_data[33..].copy_from_slice(&counter.to_be_bytes());

        let mut msg = Vec::with_capacity(37 + cdh.len());
        msg.extend_from_slice(&auth_data);
        msg.extend_from_slice(cdh);
        let sig = crypto::sign(cand.alg, &cand.seed, &msg, &random(p));

        let mut e = Enc::new();
        e.map(3 + cand.user.is_some() as u64 + count.is_some() as u64);
        e.uint(1)
            .map(2)
            .str("id")
            .bytes(&cand.cred_id)
            .str("type")
            .str("public-key");
        e.uint(2).bytes(&auth_data);
        e.uint(3).bytes(&sig);
        if let Some((id, name, display)) = &cand.user {
            // User identifiable information is only released after user verification.
            let detailed = flags & FLAG_UV != 0;
            let name = name.as_deref().filter(|_| detailed);
            let display = display.as_deref().filter(|_| detailed);
            e.uint(4)
                .map(1 + name.is_some() as u64 + display.is_some() as u64);
            e.str("id").bytes(id);
            if let Some(n) = name {
                e.str("name").str(n);
            }
            if let Some(n) = display {
                e.str("displayName").str(n);
            }
        }
        if let Some(n) = count {
            e.uint(5).uint(n as u64);
        }
        Ok(e.finish())
    }

    // authenticatorClientPIN

    async fn client_pin<P: Platform>(
        &mut self,
        body: &[u8],
        p: &mut P,
    ) -> Result<Vec<u8>, CtapError> {
        let mut d = Decoder::new(body);
        let mut proto: Option<u64> = None;
        let mut sub: Option<u64> = None;
        let mut peer: Option<(&[u8], &[u8])> = None;
        let mut pin_auth: Option<&[u8]> = None;
        let mut new_pin_enc: Option<&[u8]> = None;
        let mut pin_hash_enc: Option<&[u8]> = None;
        let mut permissions: Option<u64> = None;
        let mut rp_id: Option<&str> = None;

        for _ in 0..cbor::map_len(&mut d)? {
            match d.u32()? {
                1 => proto = Some(d.u64()?),
                2 => sub = Some(d.u64()?),
                3 => {
                    let (mut x, mut y) = (None, None);
                    for _ in 0..cbor::map_len(&mut d)? {
                        match d.i64()? {
                            -2 => x = Some(d.bytes()?),
                            -3 => y = Some(d.bytes()?),
                            _ => d.skip()?,
                        }
                    }
                    peer = x.zip(y);
                }
                4 => pin_auth = Some(d.bytes()?),
                5 => new_pin_enc = Some(d.bytes()?),
                6 => pin_hash_enc = Some(d.bytes()?),
                9 => permissions = Some(d.u64()?),
                10 => rp_id = Some(d.str()?),
                _ => d.skip()?,
            }
        }
        let missing = CtapError(error::MISSING_PARAMETER);
        let sub = sub.ok_or(missing)?;

        // getPINRetries does not need a protocol.
        if sub == 1 {
            let mut e = Enc::new();
            e.map(1).uint(3).uint(self.pin_retries as u64);
            return Ok(e.finish());
        }
        let proto = PinProtocol::from_u64(proto.ok_or(missing)?)
            .ok_or(CtapError(error::INVALID_PARAMETER))?;

        match sub {
            // getKeyAgreement
            2 => {
                let (x, y) = self.key_agreement.public_xy();
                let mut e = Enc::new();
                e.map(1).uint(1).map(5);
                e.uint(1).uint(2);
                e.uint(3).int(-25);
                e.int(-1).uint(1);
                e.int(-2).bytes(&x);
                e.int(-3).bytes(&y);
                Ok(e.finish())
            }
            // setPIN
            3 => {
                let (px, py) = peer.ok_or(missing)?;
                let pin_auth = pin_auth.ok_or(missing)?;
                let new_pin_enc = new_pin_enc.ok_or(missing)?;
                if self.pin_hash.is_some() {
                    return err(error::PIN_AUTH_INVALID);
                }
                let shared = self.shared(proto, px, py)?;
                if !shared.verify(&[new_pin_enc], pin_auth) {
                    return err(error::PIN_AUTH_INVALID);
                }
                self.store_new_pin(&shared, new_pin_enc, p).await?;
                Ok(Vec::new())
            }
            // changePIN
            4 => {
                let (px, py) = peer.ok_or(missing)?;
                let pin_auth = pin_auth.ok_or(missing)?;
                let new_pin_enc = new_pin_enc.ok_or(missing)?;
                let pin_hash_enc = pin_hash_enc.ok_or(missing)?;
                self.pin_usable()?;
                let shared = self.shared(proto, px, py)?;
                if !shared.verify(&[new_pin_enc, pin_hash_enc], pin_auth) {
                    return err(error::PIN_AUTH_INVALID);
                }
                self.check_pin(&shared, pin_hash_enc, p).await?;
                self.store_new_pin(&shared, new_pin_enc, p).await?;
                self.token = None;
                Ok(Vec::new())
            }
            // getPinToken / getPinUvAuthTokenUsingPinWithPermissions
            5 | 9 => {
                let (px, py) = peer.ok_or(missing)?;
                let pin_hash_enc = pin_hash_enc.ok_or(missing)?;
                let perms = if sub == 5 {
                    if permissions.is_some() || rp_id.is_some() {
                        return err(error::INVALID_PARAMETER);
                    }
                    PERM_MC | PERM_GA
                } else {
                    let perms = permissions.ok_or(missing)?;
                    if perms == 0 || perms > 0xFF {
                        return err(error::INVALID_PARAMETER);
                    }
                    let perms = perms as u8;
                    if perms & !PERM_SUPPORTED != 0 {
                        return err(error::UNAUTHORIZED_PERMISSION);
                    }
                    if perms & (PERM_MC | PERM_GA) != 0 && rp_id.is_none() {
                        return err(error::MISSING_PARAMETER);
                    }
                    perms
                };
                self.pin_usable()?;
                let shared = self.shared(proto, px, py)?;
                self.check_pin(&shared, pin_hash_enc, p).await?;
                let token = Token {
                    value: random(p),
                    proto,
                    permissions: perms,
                    rp_id_hash: rp_id.map(|r| crypto::sha256(&[r.as_bytes()])),
                    issued_ms: p.now_ms(),
                };
                let enc = shared.encrypt(&random(p), &token.value);
                self.token = Some(token);
                let mut e = Enc::new();
                e.map(1).uint(2).bytes(&enc);
                Ok(e.finish())
            }
            _ => err(error::INVALID_SUBCOMMAND),
        }
    }

    fn shared(&self, proto: PinProtocol, x: &[u8], y: &[u8]) -> Result<SharedSecret, CtapError> {
        self.key_agreement
            .shared_secret(proto, x, y)
            .ok_or(CtapError(error::INVALID_PARAMETER))
    }

    fn pin_usable(&self) -> Result<(), CtapError> {
        if self.pin_hash.is_none() {
            return err(error::PIN_NOT_SET);
        }
        if self.pin_retries == 0 {
            return err(error::PIN_BLOCKED);
        }
        if self.pin_failures >= 3 {
            return err(error::PIN_AUTH_BLOCKED);
        }
        Ok(())
    }

    /// Compares the encrypted PIN hash sent by the platform with the stored
    /// one, maintaining the retry counters.
    async fn check_pin<P: Platform>(
        &mut self,
        shared: &SharedSecret,
        pin_hash_enc: &[u8],
        p: &mut P,
    ) -> Result<(), CtapError> {
        let expected = self.pin_hash.ok_or(CtapError(error::PIN_NOT_SET))?;
        // Decrement before verifying so a power cut cannot grant free attempts.
        self.pin_retries -= 1;
        self.save_state(p).await?;

        let ok = match shared.decrypt(pin_hash_enc) {
            Some(mut dec) => {
                let ok = dec.len() == 16 && crypto::ct_eq(&dec, &expected);
                dec.zeroize();
                ok
            }
            None => false,
        };
        if !ok {
            self.key_agreement = KeyAgreement::new(&random(p));
            self.pin_failures += 1;
            return err(if self.pin_retries == 0 {
                error::PIN_BLOCKED
            } else if self.pin_failures >= 3 {
                error::PIN_AUTH_BLOCKED
            } else {
                error::PIN_INVALID
            });
        }
        self.pin_retries = MAX_PIN_RETRIES;
        self.pin_failures = 0;
        self.save_state(p).await
    }

    async fn store_new_pin<P: Platform>(
        &mut self,
        shared: &SharedSecret,
        new_pin_enc: &[u8],
        p: &mut P,
    ) -> Result<(), CtapError> {
        let mut padded = shared
            .decrypt(new_pin_enc)
            .ok_or(CtapError(error::INVALID_PARAMETER))?;
        if padded.len() != 64 {
            padded.zeroize();
            return err(error::INVALID_PARAMETER);
        }
        let len = padded.iter().position(|b| *b == 0).unwrap_or(64);
        let pin = &padded[..len];
        let code_points = match core::str::from_utf8(pin) {
            Ok(s) => s.chars().count(),
            Err(_) => 0,
        };
        if len > 63 || code_points < MIN_PIN_LENGTH {
            padded.zeroize();
            return err(error::PIN_POLICY_VIOLATION);
        }
        let digest = crypto::sha256(&[pin]);
        padded.zeroize();
        let mut hash = [0u8; 16];
        hash.copy_from_slice(&digest[..16]);
        self.pin_hash = Some(hash);
        self.pin_retries = MAX_PIN_RETRIES;
        self.pin_failures = 0;
        self.save_state(p).await
    }

    // authenticatorReset

    async fn reset<P: Platform>(&mut self, p: &mut P) -> Result<Vec<u8>, CtapError> {
        if p.now_ms() > RESET_WINDOW_MS {
            return err(error::NOT_ALLOWED);
        }
        require_presence(p).await?;
        for r in core::mem::take(&mut self.resident) {
            store(p.remove(KEY_RESIDENT_BASE + r.slot).await)?;
        }
        // A new master secret invalidates every credential ever issued.
        self.master = random(p);
        self.pin_hash = None;
        self.pin_retries = MAX_PIN_RETRIES;
        self.pin_failures = 0;
        self.token = None;
        self.seq = 0;
        self.key_agreement = KeyAgreement::new(&random(p));
        self.save_state(p).await?;
        Ok(Vec::new())
    }

    // authenticatorCredentialManagement

    async fn credential_management<P: Platform>(
        &mut self,
        body: &[u8],
        p: &mut P,
    ) -> Result<Vec<u8>, CtapError> {
        let mut d = Decoder::new(body);
        let mut sub: Option<u8> = None;
        let mut params: &[u8] = &[];
        let mut pin_proto: Option<u64> = None;
        let mut pin_auth: Option<&[u8]> = None;
        for _ in 0..cbor::map_len(&mut d)? {
            match d.u32()? {
                1 => sub = Some(d.u8()?),
                2 => {
                    let start = d.position();
                    d.skip()?;
                    params = &body[start..d.position()];
                }
                3 => pin_proto = Some(d.u64()?),
                4 => pin_auth = Some(d.bytes()?),
                _ => d.skip()?,
            }
        }
        let missing = CtapError(error::MISSING_PARAMETER);
        let sub = sub.ok_or(missing)?;
        let now = p.now_ms();

        // The "next" subcommands rely on the state of the "begin" ones.
        if sub == 3 || sub == 5 {
            let Some(mut st) = self.enumeration.take() else {
                return err(error::NOT_ALLOWED);
            };
            if st.rps != (sub == 3) || now.saturating_sub(st.started_ms) > STATE_LIFETIME_MS {
                return err(error::NOT_ALLOWED);
            }
            let Some(slot) = st.remaining.pop() else {
                return err(error::NOT_ALLOWED);
            };
            st.started_ms = now;
            let out = if st.rps {
                self.encode_rp(slot, None)
            } else {
                self.encode_credential(slot, None)
            };
            self.enumeration = Some(st);
            return out;
        }
        self.enumeration = None;

        let pin_auth = pin_auth.ok_or(CtapError(error::PUAT_REQUIRED))?;
        self.verify_token(pin_auth, pin_proto, &[&[sub], params], PERM_CM, None, now)?;
        if self.token.as_ref().is_some_and(|t| t.rp_id_hash.is_some()) && sub != 4 && sub != 6 {
            return err(error::PIN_AUTH_INVALID);
        }

        // subCommandParams
        let mut rp_id_hash: Option<[u8; 32]> = None;
        let mut cred_id: Option<&[u8]> = None;
        if !params.is_empty() {
            let mut d = Decoder::new(params);
            for _ in 0..cbor::map_len(&mut d)? {
                match d.u32()? {
                    1 => {
                        rp_id_hash = Some(
                            d.bytes()?
                                .try_into()
                                .map_err(|_| CtapError(error::INVALID_LENGTH))?,
                        )
                    }
                    2 => cred_id = cbor::descriptor(&mut d)?,
                    _ => d.skip()?,
                }
            }
        }

        match sub {
            // getCredsMetadata
            1 => {
                let mut e = Enc::new();
                e.map(2);
                e.uint(1).uint(self.resident.len() as u64);
                e.uint(2)
                    .uint((MAX_RESIDENT_CREDENTIALS - self.resident.len()) as u64);
                Ok(e.finish())
            }
            // enumerateRPsBegin
            2 => {
                let mut slots: Vec<u16> = Vec::new();
                for r in &self.resident {
                    let seen = slots.iter().any(|s| {
                        self.resident
                            .iter()
                            .any(|o| o.slot == *s && o.rp_id_hash == r.rp_id_hash)
                    });
                    if !seen {
                        slots.push(r.slot);
                    }
                }
                let total = slots.len();
                let Some(first) = slots.pop() else {
                    return err(error::NO_CREDENTIALS);
                };
                self.enumeration = Some(Enumeration {
                    remaining: slots,
                    rps: true,
                    started_ms: now,
                });
                self.encode_rp(first, Some(total))
            }
            // enumerateCredentialsBegin
            4 => {
                let rp = rp_id_hash.ok_or(missing)?;
                if let Some(bound) = self.token.as_ref().and_then(|t| t.rp_id_hash) {
                    if bound != rp {
                        return err(error::PIN_AUTH_INVALID);
                    }
                }
                let mut slots: Vec<u16> = self
                    .resident
                    .iter()
                    .filter(|r| r.rp_id_hash == rp)
                    .map(|r| r.slot)
                    .collect();
                let total = slots.len();
                let Some(first) = slots.pop() else {
                    return err(error::NO_CREDENTIALS);
                };
                self.enumeration = Some(Enumeration {
                    remaining: slots,
                    rps: false,
                    started_ms: now,
                });
                self.encode_credential(first, Some(total))
            }
            // deleteCredential
            6 => {
                let id = cred_id.ok_or(missing)?;
                let Some(i) = self.resident.iter().position(|r| r.cred_id == id) else {
                    return err(error::NO_CREDENTIALS);
                };
                if let Some(bound) = self.token.as_ref().and_then(|t| t.rp_id_hash) {
                    if bound != self.resident[i].rp_id_hash {
                        return err(error::PIN_AUTH_INVALID);
                    }
                }
                store(p.remove(KEY_RESIDENT_BASE + self.resident[i].slot).await)?;
                self.resident.remove(i);
                Ok(Vec::new())
            }
            _ => err(error::INVALID_SUBCOMMAND),
        }
    }

    fn encode_rp(&self, slot: u16, total: Option<usize>) -> Result<Vec<u8>, CtapError> {
        let r = self
            .resident
            .iter()
            .find(|r| r.slot == slot)
            .ok_or(CtapError(error::NOT_ALLOWED))?;
        let mut e = Enc::new();
        e.map(2 + total.is_some() as u64);
        e.uint(3).map(1).str("id").str(&r.rp_id);
        e.uint(4).bytes(&r.rp_id_hash);
        if let Some(t) = total {
            e.uint(5).uint(t as u64);
        }
        Ok(e.finish())
    }

    fn encode_credential(&self, slot: u16, total: Option<usize>) -> Result<Vec<u8>, CtapError> {
        let r = self
            .resident
            .iter()
            .find(|r| r.slot == slot)
            .ok_or(CtapError(error::NOT_ALLOWED))?;
        let (alg, mut seed) = crypto::unwrap_credential(&self.master, &r.rp_id_hash, &r.cred_id)
            .ok_or(CtapError(error::OTHER))?;
        let cose = crypto::public_key_cose(alg, &seed);
        seed.zeroize();
        let mut e = Enc::new();
        e.map(4 + total.is_some() as u64);
        e.uint(6)
            .map(1 + r.user_name.is_some() as u64 + r.display_name.is_some() as u64);
        e.str("id").bytes(&r.user_id);
        if let Some(n) = &r.user_name {
            e.str("name").str(n);
        }
        if let Some(n) = &r.display_name {
            e.str("displayName").str(n);
        }
        e.uint(7)
            .map(2)
            .str("id")
            .bytes(&r.cred_id)
            .str("type")
            .str("public-key");
        e.uint(8).raw(&cose);
        if let Some(t) = total {
            e.uint(9).uint(t as u64);
        }
        e.uint(0x0A).uint(1); // credProtect: userVerificationOptional
        Ok(e.finish())
    }
}
