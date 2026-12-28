//! End-to-end tests: a software CTAP2 client talking to the authenticator
//! core through an in-memory platform.

use std::collections::BTreeMap;

use embassy_futures::block_on;
use fido_core::cbor::Enc;
use fido_core::crypto::{self, KeyAgreement, PinProtocol, SharedSecret};
use fido_core::{
    ctaphid, error, AttestationConfig, Authenticator, Platform, StoreError, UserPresence,
};
use minicbor::Decoder;
use p256::ecdsa::signature::Verifier;

const CFG: AttestationConfig = AttestationConfig {
    country: "AR",
    organization: "Test Org",
    common_name: "Test Authenticator",
    not_before: "260101000000Z",
    not_after: "460101000000Z",
    aaguid: [0xAA; 16],
};

struct Mock {
    store: BTreeMap<u16, Vec<u8>>,
    rng: u64,
    now: u64,
    presence: UserPresence,
    presence_checks: u32,
}

impl Mock {
    fn new() -> Self {
        Mock {
            store: BTreeMap::new(),
            rng: 0x1234_5678_9ABC_DEF0,
            now: 0,
            presence: UserPresence::Present,
            presence_checks: 0,
        }
    }
}

impl Platform for Mock {
    fn fill_random(&mut self, buf: &mut [u8]) {
        for b in buf {
            // xorshift64*, good enough for tests
            self.rng ^= self.rng >> 12;
            self.rng ^= self.rng << 25;
            self.rng ^= self.rng >> 27;
            *b = (self.rng.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8;
        }
    }
    fn now_ms(&self) -> u64 {
        self.now
    }
    async fn user_presence(&mut self) -> UserPresence {
        self.presence_checks += 1;
        self.presence
    }
    async fn load(&mut self, key: u16) -> Option<Vec<u8>> {
        self.store.get(&key).cloned()
    }
    async fn save(&mut self, key: u16, data: &[u8]) -> Result<(), StoreError> {
        self.store.insert(key, data.to_vec());
        Ok(())
    }
    async fn remove(&mut self, key: u16) -> Result<(), StoreError> {
        self.store.remove(&key);
        Ok(())
    }
}

fn boot(p: &mut Mock) -> Authenticator {
    block_on(Authenticator::new(CFG, p))
}

/// Sends a CTAP2 command; returns Ok(cbor) or Err(status).
fn ctap(a: &mut Authenticator, p: &mut Mock, cmd: u8, body: &[u8]) -> Result<Vec<u8>, u8> {
    let mut req = vec![cmd];
    req.extend_from_slice(body);
    let resp = block_on(a.ctap2(&req, p));
    match resp[0] {
        0 => Ok(resp[1..].to_vec()),
        e => {
            assert_eq!(resp.len(), 1);
            Err(e)
        }
    }
}

const CDH: [u8; 32] = [0x5A; 32];

struct McOpts<'a> {
    rp: &'a str,
    user: &'a [u8],
    algs: &'a [i64],
    rk: bool,
    exclude: &'a [&'a [u8]],
    pin_auth: Option<(&'a [u8], u64)>,
}

impl Default for McOpts<'_> {
    fn default() -> Self {
        McOpts {
            rp: "example.com",
            user: b"user-1",
            algs: &[-7],
            rk: false,
            exclude: &[],
            pin_auth: None,
        }
    }
}

fn mc_request(o: &McOpts) -> Vec<u8> {
    let mut e = Enc::new();
    e.map(5 + !o.exclude.is_empty() as u64 + if o.pin_auth.is_some() { 2 } else { 0 });
    e.uint(1).bytes(&CDH);
    e.uint(2)
        .map(2)
        .str("id")
        .str(o.rp)
        .str("name")
        .str("Example");
    e.uint(3)
        .map(3)
        .str("id")
        .bytes(o.user)
        .str("name")
        .str("alice")
        .str("displayName")
        .str("Alice A.");
    e.uint(4).array(o.algs.len() as u64);
    for a in o.algs {
        e.map(2).str("alg").int(*a).str("type").str("public-key");
    }
    if !o.exclude.is_empty() {
        e.uint(5).array(o.exclude.len() as u64);
        for id in o.exclude {
            e.map(2).str("id").bytes(id).str("type").str("public-key");
        }
    }
    e.uint(7).map(1).str("rk").bool(o.rk);
    if let Some((pa, proto)) = o.pin_auth {
        e.uint(8).bytes(pa);
        e.uint(9).uint(proto);
    }
    e.finish()
}

struct Credential {
    id: Vec<u8>,
    alg: i64,
    public: Vec<u8>,
    flags: u8,
}

fn der_sig_to_raw(der: &[u8]) -> [u8; 64] {
    assert_eq!(der[0], 0x30);
    assert_eq!(der[1] as usize, der.len() - 2);
    let mut out = [0u8; 64];
    let mut pos = 2;
    for half in 0..2 {
        assert_eq!(der[pos], 0x02);
        let len = der[pos + 1] as usize;
        let mut v = &der[pos + 2..pos + 2 + len];
        while v.len() > 32 {
            assert_eq!(v[0], 0);
            v = &v[1..];
        }
        out[half * 32 + 32 - v.len()..half * 32 + 32].copy_from_slice(v);
        pos += 2 + len;
    }
    assert_eq!(pos, der.len());
    out
}

fn verify_es256(sec1: &[u8], msg: &[u8], der: &[u8]) -> bool {
    let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(sec1).unwrap();
    let sig = p256::ecdsa::Signature::from_slice(&der_sig_to_raw(der)).unwrap();
    vk.verify(msg, &sig).is_ok()
}

fn verify_mldsa<P: ml_dsa::MlDsaParams>(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let vk = ml_dsa::VerifyingKey::<P>::decode(pk.try_into().expect("public key size"));
    let Ok(sig) = ml_dsa::Signature::<P>::try_from(sig) else {
        return false;
    };
    vk.verify_with_context(msg, b"", &sig)
}

fn verify(alg: i64, public: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    match alg {
        -7 => verify_es256(public, msg, sig),
        -48 => verify_mldsa::<ml_dsa::MlDsa44>(public, msg, sig),
        -49 => verify_mldsa::<ml_dsa::MlDsa65>(public, msg, sig),
        -50 => verify_mldsa::<ml_dsa::MlDsa87>(public, msg, sig),
        _ => panic!("unknown alg"),
    }
}

/// Parses a COSE_Key, returning (alg, raw public key, bytes consumed).
fn parse_cose(data: &[u8]) -> (i64, Vec<u8>, usize) {
    let mut d = Decoder::new(data);
    let n = d.map().unwrap().unwrap();
    let (mut kty, mut alg, mut x, mut y, mut pk) = (0, 0, vec![], vec![], vec![]);
    let mut crv = 0;
    for _ in 0..n {
        match d.i64().unwrap() {
            1 => kty = d.i64().unwrap(),
            3 => alg = d.i64().unwrap(),
            -1 if kty == 2 => crv = d.i64().unwrap(),
            -1 => pk = d.bytes().unwrap().to_vec(),
            -2 => x = d.bytes().unwrap().to_vec(),
            -3 => y = d.bytes().unwrap().to_vec(),
            k => panic!("unexpected COSE key {k}"),
        }
    }
    if kty == 2 {
        assert_eq!((alg, crv), (-7, 1));
        pk = [&[4u8][..], &x, &y].concat();
    } else {
        assert_eq!(kty, 7, "ML-DSA keys use the AKP key type");
    }
    (alg, pk, d.position())
}

/// Public key (SEC1) of the attestation certificate.
fn cert_public_key(cert: &[u8]) -> Vec<u8> {
    let marker = [0x03, 0x42, 0x00, 0x04];
    let pos = cert.windows(4).position(|w| w == marker).unwrap();
    cert[pos + 3..pos + 3 + 65].to_vec()
}

fn make_credential(a: &mut Authenticator, p: &mut Mock, o: &McOpts) -> Result<Credential, u8> {
    let resp = ctap(a, p, 0x01, &mc_request(o))?;
    let mut d = Decoder::new(&resp);
    assert_eq!(d.map().unwrap(), Some(3));
    assert_eq!(d.u8().unwrap(), 1);
    assert_eq!(d.str().unwrap(), "packed");
    assert_eq!(d.u8().unwrap(), 2);
    let auth_data = d.bytes().unwrap();
    assert_eq!(d.u8().unwrap(), 3);
    assert_eq!(d.map().unwrap(), Some(3));
    assert_eq!(d.str().unwrap(), "alg");
    assert_eq!(d.i64().unwrap(), -7);
    assert_eq!(d.str().unwrap(), "sig");
    let att_sig = d.bytes().unwrap();
    assert_eq!(d.str().unwrap(), "x5c");
    assert_eq!(d.array().unwrap(), Some(1));
    let cert = d.bytes().unwrap();
    assert_eq!(cert, a.attestation_certificate());

    // authenticatorData
    assert_eq!(&auth_data[..32], &crypto::sha256(&[o.rp.as_bytes()]));
    let flags = auth_data[32];
    assert_eq!(flags & 0x41, 0x41, "UP and AT flags");
    assert_eq!(&auth_data[37..53], &CFG.aaguid);
    let id_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    let id = auth_data[55..55 + id_len].to_vec();
    let (alg, public, used) = parse_cose(&auth_data[55 + id_len..]);
    assert_eq!(55 + id_len + used, auth_data.len());

    // Packed attestation signature over authData || clientDataHash
    let signed = [auth_data, &CDH[..]].concat();
    assert!(
        verify_es256(&cert_public_key(cert), &signed, att_sig),
        "attestation signature"
    );
    Ok(Credential {
        id,
        alg,
        public,
        flags,
    })
}

struct Assertion {
    cred_id: Vec<u8>,
    auth_data: Vec<u8>,
    sig: Vec<u8>,
    user_id: Option<Vec<u8>>,
    user_name: Option<String>,
    count: Option<u64>,
}

fn parse_assertion(resp: &[u8]) -> Assertion {
    let mut d = Decoder::new(resp);
    let mut a = Assertion {
        cred_id: vec![],
        auth_data: vec![],
        sig: vec![],
        user_id: None,
        user_name: None,
        count: None,
    };
    for _ in 0..d.map().unwrap().unwrap() {
        match d.u8().unwrap() {
            1 => {
                for _ in 0..d.map().unwrap().unwrap() {
                    match d.str().unwrap() {
                        "id" => a.cred_id = d.bytes().unwrap().to_vec(),
                        _ => d.skip().unwrap(),
                    }
                }
            }
            2 => a.auth_data = d.bytes().unwrap().to_vec(),
            3 => a.sig = d.bytes().unwrap().to_vec(),
            4 => {
                for _ in 0..d.map().unwrap().unwrap() {
                    match d.str().unwrap() {
                        "id" => a.user_id = Some(d.bytes().unwrap().to_vec()),
                        "name" => a.user_name = Some(d.str().unwrap().into()),
                        _ => d.skip().unwrap(),
                    }
                }
            }
            5 => a.count = Some(d.u64().unwrap()),
            k => panic!("unexpected key {k}"),
        }
    }
    a
}

fn ga_request(rp: &str, allow: &[&[u8]], pin_auth: Option<(&[u8], u64)>) -> Vec<u8> {
    let mut e = Enc::new();
    e.map(2 + !allow.is_empty() as u64 + if pin_auth.is_some() { 2 } else { 0 });
    e.uint(1).str(rp);
    e.uint(2).bytes(&CDH);
    if !allow.is_empty() {
        e.uint(3).array(allow.len() as u64);
        for id in allow {
            e.map(2).str("id").bytes(id).str("type").str("public-key");
        }
    }
    if let Some((pa, proto)) = pin_auth {
        e.uint(6).bytes(pa);
        e.uint(7).uint(proto);
    }
    e.finish()
}

fn assert_valid(a: &Assertion, cred: &Credential, rp: &str) {
    assert_eq!(&a.auth_data[..32], &crypto::sha256(&[rp.as_bytes()]));
    let msg = [&a.auth_data[..], &CDH[..]].concat();
    assert!(
        verify(cred.alg, &cred.public, &msg, &a.sig),
        "assertion signature (alg {})",
        cred.alg
    );
}

// PIN helpers (platform side)

fn platform_shared(
    a: &mut Authenticator,
    p: &mut Mock,
    proto: u64,
) -> (SharedSecret, [u8; 32], [u8; 32]) {
    let mut e = Enc::new();
    e.map(2).uint(1).uint(proto).uint(2).uint(2);
    let resp = ctap(a, p, 0x06, &e.finish()).unwrap();
    let mut d = Decoder::new(&resp);
    assert_eq!(d.map().unwrap(), Some(1));
    assert_eq!(d.u8().unwrap(), 1);
    let (mut x, mut y) = (vec![], vec![]);
    for _ in 0..d.map().unwrap().unwrap() {
        match d.i64().unwrap() {
            -2 => x = d.bytes().unwrap().to_vec(),
            -3 => y = d.bytes().unwrap().to_vec(),
            _ => d.skip().unwrap(),
        }
    }
    let ours = KeyAgreement::new(&[0x77; 32]);
    let shared = ours
        .shared_secret(PinProtocol::from_u64(proto).unwrap(), &x, &y)
        .unwrap();
    let (ox, oy) = ours.public_xy();
    (shared, ox, oy)
}

fn auth(proto: u64, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mac = crypto::hmac_sha256(key, parts);
    if proto == 1 {
        mac[..16].to_vec()
    } else {
        mac.to_vec()
    }
}

fn cose_ka(e: &mut Enc, x: &[u8], y: &[u8]) {
    e.map(5)
        .uint(1)
        .uint(2)
        .uint(3)
        .int(-25)
        .int(-1)
        .uint(1)
        .int(-2)
        .bytes(x)
        .int(-3)
        .bytes(y);
}

fn shared_auth(proto: u64, shared: &SharedSecret, parts: &[&[u8]]) -> Vec<u8> {
    shared.authenticate(parts)[..if proto == 1 { 16 } else { 32 }].to_vec()
}

fn padded_pin(pin: &str) -> [u8; 64] {
    let mut b = [0u8; 64];
    b[..pin.len()].copy_from_slice(pin.as_bytes());
    b
}

fn set_pin(a: &mut Authenticator, p: &mut Mock, proto: u64, pin: &str) -> Result<(), u8> {
    let (shared, x, y) = platform_shared(a, p, proto);
    let new_pin_enc = shared.encrypt(&[0x42; 16], &padded_pin(pin));
    let pin_auth = shared_auth(proto, &shared, &[&new_pin_enc]);
    let mut e = Enc::new();
    e.map(5).uint(1).uint(proto).uint(2).uint(3).uint(3);
    cose_ka(&mut e, &x, &y);
    e.uint(4).bytes(&pin_auth).uint(5).bytes(&new_pin_enc);
    ctap(a, p, 0x06, &e.finish()).map(|_| ())
}

fn get_token(
    a: &mut Authenticator,
    p: &mut Mock,
    proto: u64,
    pin: &str,
    perms: Option<(u8, Option<&str>)>,
) -> Result<Vec<u8>, u8> {
    let (shared, x, y) = platform_shared(a, p, proto);
    let pin_hash = crypto::sha256(&[pin.as_bytes()]);
    let pin_hash_enc = shared.encrypt(&[0x24; 16], &pin_hash[..16]);
    let mut e = Enc::new();
    let extra = match perms {
        Some((_, Some(_))) => 2,
        Some((_, None)) => 1,
        None => 0,
    };
    e.map(4 + extra)
        .uint(1)
        .uint(proto)
        .uint(2)
        .uint(if perms.is_some() { 9 } else { 5 })
        .uint(3);
    cose_ka(&mut e, &x, &y);
    e.uint(6).bytes(&pin_hash_enc);
    if let Some((perm, rp)) = perms {
        e.uint(9).uint(perm as u64);
        if let Some(rp) = rp {
            e.uint(10).str(rp);
        }
    }
    let resp = ctap(a, p, 0x06, &e.finish())?;
    let mut d = Decoder::new(&resp);
    assert_eq!(d.map().unwrap(), Some(1));
    assert_eq!(d.u8().unwrap(), 2);
    let token = shared.decrypt(d.bytes().unwrap()).unwrap();
    assert_eq!(token.len(), 32);
    Ok(token)
}

fn retries(a: &mut Authenticator, p: &mut Mock) -> u64 {
    let mut e = Enc::new();
    e.map(1).uint(2).uint(1);
    let resp = ctap(a, p, 0x06, &e.finish()).unwrap();
    let mut d = Decoder::new(&resp);
    d.map().unwrap();
    assert_eq!(d.u8().unwrap(), 3);
    d.u64().unwrap()
}

// Tests

#[test]
fn get_info_advertises_post_quantum_algorithms() {
    let mut p = Mock::new();
    let mut a = boot(&mut p);
    let info = ctap(&mut a, &mut p, 0x04, &[]).unwrap();
    let mut d = Decoder::new(&info);
    let mut algs = vec![];
    let mut max_msg = 0;
    let mut last_key = 0;
    for _ in 0..d.map().unwrap().unwrap() {
        let k = d.u8().unwrap();
        assert!(k > last_key, "canonical key order");
        last_key = k;
        match k {
            3 => assert_eq!(d.bytes().unwrap(), &CFG.aaguid),
            5 => max_msg = d.u64().unwrap(),
            10 => {
                for _ in 0..d.array().unwrap().unwrap() {
                    assert_eq!(d.map().unwrap(), Some(2));
                    assert_eq!(d.str().unwrap(), "alg");
                    algs.push(d.i64().unwrap());
                    assert_eq!(d.str().unwrap(), "type");
                    assert_eq!(d.str().unwrap(), "public-key");
                }
            }
            _ => d.skip().unwrap(),
        }
    }
    assert_eq!(algs, vec![-49, -48, -50, -7]);
    assert_eq!(max_msg, 7609);
}

#[test]
fn register_and_authenticate_with_every_algorithm() {
    let mut p = Mock::new();
    let mut a = boot(&mut p);
    for (alg, pk_len, sig_len) in [
        (-7, 65, 0),
        (-48, 1312, 2420),
        (-49, 1952, 3309),
        (-50, 2592, 4627),
    ] {
        let cred = make_credential(
            &mut a,
            &mut p,
            &McOpts {
                algs: &[alg],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(cred.alg, alg);
        assert_eq!(cred.public.len(), pk_len);
        let resp = ctap(
            &mut a,
            &mut p,
            0x02,
            &ga_request("example.com", &[&cred.id], None),
        )
        .unwrap();
        let assertion = parse_assertion(&resp);
        assert_eq!(assertion.cred_id, cred.id);
        assert_eq!(assertion.auth_data[32] & 0x01, 0x01);
        if sig_len != 0 {
            assert_eq!(assertion.sig.len(), sig_len);
        }
        assert_valid(&assertion, &cred, "example.com");
        // Tampered message must not verify.
        let mut bad = [&assertion.auth_data[..], &CDH[..]].concat();
        bad[40] ^= 1;
        assert!(!verify(cred.alg, &cred.public, &bad, &assertion.sig));
    }
}

#[test]
fn first_supported_algorithm_wins_and_unknown_is_rejected() {
    let mut p = Mock::new();
    let mut a = boot(&mut p);
    let cred = make_credential(
        &mut a,
        &mut p,
        &McOpts {
            algs: &[-257, -49, -7],
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(cred.alg, -49);
    let r = make_credential(
        &mut a,
        &mut p,
        &McOpts {
            algs: &[-257, -8],
            ..Default::default()
        },
    );
    assert_eq!(r.err(), Some(error::UNSUPPORTED_ALGORITHM));
}

#[test]
fn credential_is_bound_to_relying_party() {
    let mut p = Mock::new();
    let mut a = boot(&mut p);
    let cred = make_credential(
        &mut a,
        &mut p,
        &McOpts {
            algs: &[-48],
            ..Default::default()
        },
    )
    .unwrap();
    let r = ctap(
        &mut a,
        &mut p,
        0x02,
        &ga_request("evil.example", &[&cred.id], None),
    );
    assert_eq!(r.err(), Some(error::NO_CREDENTIALS));
    let mut forged = cred.id.clone();
    forged[20] ^= 0x80;
    let r = ctap(
        &mut a,
        &mut p,
        0x02,
        &ga_request("example.com", &[&forged], None),
    );
    assert_eq!(r.err(), Some(error::NO_CREDENTIALS));
}

#[test]
fn sign_counter_increases() {
    let mut p = Mock::new();
    let mut a = boot(&mut p);
    let cred = make_credential(&mut a, &mut p, &McOpts::default()).unwrap();
    let mut last = 0;
    for _ in 0..3 {
        let r = parse_assertion(
            &ctap(
                &mut a,
                &mut p,
                0x02,
                &ga_request("example.com", &[&cred.id], None),
            )
            .unwrap(),
        );
        let c = u32::from_be_bytes(r.auth_data[33..37].try_into().unwrap());
        assert!(c > last);
        last = c;
    }
}

#[test]
fn exclude_list_blocks_duplicates() {
    let mut p = Mock::new();
    let mut a = boot(&mut p);
    let cred = make_credential(&mut a, &mut p, &McOpts::default()).unwrap();
    let r = make_credential(
        &mut a,
        &mut p,
        &McOpts {
            exclude: &[&cred.id],
            ..Default::default()
        },
    );
    assert_eq!(r.err(), Some(error::CREDENTIAL_EXCLUDED));
    // A credential of another RP in the list is not a match.
    let r = make_credential(
        &mut a,
        &mut p,
        &McOpts {
            rp: "other.example",
            exclude: &[&cred.id],
            ..Default::default()
        },
    );
    assert!(r.is_ok());
}

#[test]
fn user_presence_is_required() {
    let mut p = Mock::new();
    let mut a = boot(&mut p);
    let cred = make_credential(&mut a, &mut p, &McOpts::default()).unwrap();
    p.presence = UserPresence::Timeout;
    let r = make_credential(&mut a, &mut p, &McOpts::default());
    assert_eq!(r.err(), Some(error::USER_ACTION_TIMEOUT));
    p.presence = UserPresence::Cancelled;
    let r = ctap(
        &mut a,
        &mut p,
        0x02,
        &ga_request("example.com", &[&cred.id], None),
    );
    assert_eq!(r.err(), Some(error::KEEPALIVE_CANCEL));
    assert_eq!(
        ctap(&mut a, &mut p, 0x0B, &[]).err(),
        Some(error::KEEPALIVE_CANCEL)
    );
}

#[test]
fn discoverable_credentials_and_get_next_assertion() {
    let mut p = Mock::new();
    let mut a = boot(&mut p);
    let c1 = make_credential(
        &mut a,
        &mut p,
        &McOpts {
            user: b"u1",
            algs: &[-49],
            rk: true,
            ..Default::default()
        },
    )
    .unwrap();
    let c2 = make_credential(
        &mut a,
        &mut p,
        &McOpts {
            user: b"u2",
            algs: &[-7],
            rk: true,
            ..Default::default()
        },
    )
    .unwrap();
    make_credential(
        &mut a,
        &mut p,
        &McOpts {
            rp: "other.example",
            user: b"u3",
            rk: true,
            ..Default::default()
        },
    )
    .unwrap();

    let first = parse_assertion(
        &ctap(&mut a, &mut p, 0x02, &ga_request("example.com", &[], None)).unwrap(),
    );
    assert_eq!(first.count, Some(2));
    assert_eq!(first.cred_id, c2.id, "most recent credential first");
    assert_eq!(first.user_id.as_deref(), Some(&b"u2"[..]));
    assert_eq!(first.user_name, None, "no user details without UV");
    assert_valid(&first, &c2, "example.com");

    let second = parse_assertion(&ctap(&mut a, &mut p, 0x08, &[]).unwrap());
    assert_eq!(second.cred_id, c1.id);
    assert_eq!(second.user_id.as_deref(), Some(&b"u1"[..]));
    assert_valid(&second, &c1, "example.com");
    assert_eq!(
        ctap(&mut a, &mut p, 0x08, &[]).err(),
        Some(error::NOT_ALLOWED)
    );

    // Re-registering the same user replaces the credential.
    let c1b = make_credential(
        &mut a,
        &mut p,
        &McOpts {
            user: b"u1",
            algs: &[-48],
            rk: true,
            ..Default::default()
        },
    )
    .unwrap();
    let again = parse_assertion(
        &ctap(&mut a, &mut p, 0x02, &ga_request("example.com", &[], None)).unwrap(),
    );
    assert_eq!(again.count, Some(2));
    assert_eq!(again.cred_id, c1b.id);
}

#[test]
fn state_survives_power_cycle() {
    let mut p = Mock::new();
    let mut a = boot(&mut p);
    let cert = a.attestation_certificate().to_vec();
    let plain = make_credential(
        &mut a,
        &mut p,
        &McOpts {
            algs: &[-49],
            ..Default::default()
        },
    )
    .unwrap();
    let rk = make_credential(
        &mut a,
        &mut p,
        &McOpts {
            user: b"rk",
            algs: &[-48],
            rk: true,
            ..Default::default()
        },
    )
    .unwrap();
    set_pin(&mut a, &mut p, 2, "123456").unwrap();
    let before = parse_assertion(
        &ctap(
            &mut a,
            &mut p,
            0x02,
            &ga_request("example.com", &[&plain.id], None),
        )
        .unwrap(),
    );
    drop(a);

    let mut a = boot(&mut p);
    assert_eq!(a.attestation_certificate(), &cert[..]);
    let after = parse_assertion(
        &ctap(
            &mut a,
            &mut p,
            0x02,
            &ga_request("example.com", &[&plain.id], None),
        )
        .unwrap(),
    );
    assert_valid(&after, &plain, "example.com");
    assert!(
        after.auth_data[33..37] > before.auth_data[33..37],
        "counter persisted"
    );
    let r = parse_assertion(
        &ctap(&mut a, &mut p, 0x02, &ga_request("example.com", &[], None)).unwrap(),
    );
    assert_valid(&r, &rk, "example.com");
    // PIN still set
    assert!(get_token(&mut a, &mut p, 2, "123456", None).is_ok());
}

#[test]
fn pin_protocols_and_user_verification() {
    for proto in [1u64, 2] {
        let mut p = Mock::new();
        let mut a = boot(&mut p);
        assert_eq!(
            get_token(&mut a, &mut p, proto, "123456", None).err(),
            Some(error::PIN_NOT_SET)
        );
        assert_eq!(
            set_pin(&mut a, &mut p, proto, "123").err(),
            Some(error::PIN_POLICY_VIOLATION)
        );
        set_pin(&mut a, &mut p, proto, "123456").unwrap();
        assert_eq!(
            set_pin(&mut a, &mut p, proto, "654321").err(),
            Some(error::PIN_AUTH_INVALID)
        );

        // Once a PIN is set, makeCredential needs a pinUvAuthParam.
        assert_eq!(
            make_credential(&mut a, &mut p, &McOpts::default()).err(),
            Some(error::PUAT_REQUIRED)
        );

        let token = get_token(&mut a, &mut p, proto, "123456", None).unwrap();
        let pa = auth(proto, &token, &[&CDH]);
        let cred = make_credential(
            &mut a,
            &mut p,
            &McOpts {
                algs: &[-49],
                rk: true,
                pin_auth: Some((&pa, proto)),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(cred.flags & 0x04, 0x04, "UV flag");

        let r = parse_assertion(
            &ctap(
                &mut a,
                &mut p,
                0x02,
                &ga_request("example.com", &[], Some((&pa, proto))),
            )
            .unwrap(),
        );
        assert_eq!(r.auth_data[32] & 0x05, 0x05);
        assert_eq!(
            r.user_name.as_deref(),
            Some("alice"),
            "user details released with UV"
        );
        assert_valid(&r, &cred, "example.com");

        // Bad pinUvAuthParam
        let mut bad = pa.clone();
        bad[0] ^= 1;
        let r = make_credential(
            &mut a,
            &mut p,
            &McOpts {
                pin_auth: Some((&bad, proto)),
                ..Default::default()
            },
        );
        assert_eq!(r.err(), Some(error::PIN_AUTH_INVALID));
        // Token bound to example.com cannot be used elsewhere.
        let r = make_credential(
            &mut a,
            &mut p,
            &McOpts {
                rp: "other.example",
                pin_auth: Some((&pa, proto)),
                ..Default::default()
            },
        );
        assert_eq!(r.err(), Some(error::PIN_AUTH_INVALID));
        // Token of the other protocol is rejected.
        let other = 3 - proto;
        let pa_other = auth(other, &token, &[&CDH]);
        let r = make_credential(
            &mut a,
            &mut p,
            &McOpts {
                pin_auth: Some((&pa_other, other)),
                ..Default::default()
            },
        );
        assert_eq!(r.err(), Some(error::PIN_AUTH_INVALID));
    }
}

#[test]
fn wrong_pin_consumes_retries_and_blocks() {
    let mut p = Mock::new();
    let mut a = boot(&mut p);
    set_pin(&mut a, &mut p, 2, "123456").unwrap();
    assert_eq!(retries(&mut a, &mut p), 8);
    assert_eq!(
        get_token(&mut a, &mut p, 2, "000000", None).err(),
        Some(error::PIN_INVALID)
    );
    assert_eq!(
        get_token(&mut a, &mut p, 2, "000000", None).err(),
        Some(error::PIN_INVALID)
    );
    assert_eq!(retries(&mut a, &mut p), 6);
    assert_eq!(
        get_token(&mut a, &mut p, 2, "000000", None).err(),
        Some(error::PIN_AUTH_BLOCKED)
    );
    // Blocked until power cycle, even with the right PIN.
    assert_eq!(
        get_token(&mut a, &mut p, 2, "123456", None).err(),
        Some(error::PIN_AUTH_BLOCKED)
    );
    assert_eq!(retries(&mut a, &mut p), 5);

    let mut a = boot(&mut p);
    assert_eq!(retries(&mut a, &mut p), 5, "retries persisted");
    get_token(&mut a, &mut p, 2, "123456", None).unwrap();
    assert_eq!(retries(&mut a, &mut p), 8, "correct PIN restores retries");

    // Exhaust everything.
    for _ in 0..3 {
        for _ in 0..3 {
            let _ = get_token(&mut a, &mut p, 2, "000000", None);
        }
        a = boot(&mut p);
    }
    assert_eq!(retries(&mut a, &mut p), 0);
    assert_eq!(
        get_token(&mut a, &mut p, 2, "123456", None).err(),
        Some(error::PIN_BLOCKED)
    );
}

#[test]
fn reset_wipes_credentials_and_pin() {
    let mut p = Mock::new();
    let mut a = boot(&mut p);
    let cert = a.attestation_certificate().to_vec();
    let cred = make_credential(
        &mut a,
        &mut p,
        &McOpts {
            rk: true,
            ..Default::default()
        },
    )
    .unwrap();
    set_pin(&mut a, &mut p, 2, "123456").unwrap();

    p.now = 11_000;
    assert_eq!(
        ctap(&mut a, &mut p, 0x07, &[]).err(),
        Some(error::NOT_ALLOWED)
    );
    p.now = 2_000;
    ctap(&mut a, &mut p, 0x07, &[]).unwrap();

    assert_eq!(
        ctap(
            &mut a,
            &mut p,
            0x02,
            &ga_request("example.com", &[&cred.id], None)
        )
        .err(),
        Some(error::NO_CREDENTIALS)
    );
    assert_eq!(
        ctap(&mut a, &mut p, 0x02, &ga_request("example.com", &[], None)).err(),
        Some(error::NO_CREDENTIALS)
    );
    assert_eq!(
        get_token(&mut a, &mut p, 2, "123456", None).err(),
        Some(error::PIN_NOT_SET)
    );
    let mut a = boot(&mut p);
    assert_eq!(
        ctap(
            &mut a,
            &mut p,
            0x02,
            &ga_request("example.com", &[&cred.id], None)
        )
        .err(),
        Some(error::NO_CREDENTIALS)
    );
    assert_eq!(
        a.attestation_certificate(),
        &cert[..],
        "device identity survives reset"
    );
}

fn cm(
    a: &mut Authenticator,
    p: &mut Mock,
    token: &[u8],
    sub: u8,
    params: Option<&[u8]>,
) -> Result<Vec<u8>, u8> {
    let pa = auth(2, token, &[&[sub], params.unwrap_or(&[])]);
    let mut e = Enc::new();
    e.map(3 + params.is_some() as u64).uint(1).uint(sub as u64);
    if let Some(prm) = params {
        e.uint(2).raw(prm);
    }
    e.uint(3).uint(2).uint(4).bytes(&pa);
    ctap(a, p, 0x0A, &e.finish())
}

#[test]
fn credential_management_lists_and_deletes() {
    let mut p = Mock::new();
    let mut a = boot(&mut p);
    let c1 = make_credential(
        &mut a,
        &mut p,
        &McOpts {
            user: b"u1",
            algs: &[-49],
            rk: true,
            ..Default::default()
        },
    )
    .unwrap();
    make_credential(
        &mut a,
        &mut p,
        &McOpts {
            user: b"u2",
            rk: true,
            ..Default::default()
        },
    )
    .unwrap();
    make_credential(
        &mut a,
        &mut p,
        &McOpts {
            rp: "other.example",
            user: b"u3",
            rk: true,
            ..Default::default()
        },
    )
    .unwrap();
    set_pin(&mut a, &mut p, 2, "123456").unwrap();

    // Needs a token with the cm permission.
    let weak = get_token(
        &mut a,
        &mut p,
        2,
        "123456",
        Some((0x02, Some("example.com"))),
    )
    .unwrap();
    assert_eq!(
        cm(&mut a, &mut p, &weak, 1, None).err(),
        Some(error::PIN_AUTH_INVALID)
    );
    let token = get_token(&mut a, &mut p, 2, "123456", Some((0x04, None))).unwrap();

    let meta = cm(&mut a, &mut p, &token, 1, None).unwrap();
    let mut d = Decoder::new(&meta);
    d.map().unwrap();
    assert_eq!((d.u8().unwrap(), d.u64().unwrap()), (1, 3));

    // Relying parties
    let mut rps = vec![];
    let first = cm(&mut a, &mut p, &token, 2, None).unwrap();
    let parse_rp = |resp: &[u8]| {
        let mut d = Decoder::new(resp);
        let (mut id, mut total) = (String::new(), None);
        for _ in 0..d.map().unwrap().unwrap() {
            match d.u8().unwrap() {
                3 => {
                    d.map().unwrap();
                    assert_eq!(d.str().unwrap(), "id");
                    id = d.str().unwrap().into();
                }
                5 => total = Some(d.u64().unwrap()),
                _ => d.skip().unwrap(),
            }
        }
        (id, total)
    };
    let (id, total) = parse_rp(&first);
    assert_eq!(total, Some(2));
    rps.push(id);
    let mut e = Enc::new();
    e.map(1).uint(1).uint(3);
    rps.push(parse_rp(&ctap(&mut a, &mut p, 0x0A, &e.finish()).unwrap()).0);
    rps.sort();
    assert_eq!(rps, ["example.com", "other.example"]);

    // Credentials of example.com
    let mut prm = Enc::new();
    prm.map(1).uint(1).bytes(&crypto::sha256(&[b"example.com"]));
    let resp = cm(&mut a, &mut p, &token, 4, Some(&prm.finish())).unwrap();
    let mut d = Decoder::new(&resp);
    let mut total = 0;
    let mut saw_key = false;
    for _ in 0..d.map().unwrap().unwrap() {
        match d.u8().unwrap() {
            8 => {
                let start = d.position();
                d.skip().unwrap();
                let (alg, _, _) = parse_cose(&resp[start..d.position()]);
                assert!(alg == -49 || alg == -7);
                saw_key = true;
            }
            9 => total = d.u64().unwrap(),
            _ => d.skip().unwrap(),
        }
    }
    assert!(saw_key);
    assert_eq!(total, 2);

    // Delete c1
    let mut prm = Enc::new();
    prm.map(1)
        .uint(2)
        .map(2)
        .str("id")
        .bytes(&c1.id)
        .str("type")
        .str("public-key");
    let prm = prm.finish();
    cm(&mut a, &mut p, &token, 6, Some(&prm)).unwrap();
    assert_eq!(
        cm(&mut a, &mut p, &token, 6, Some(&prm)).err(),
        Some(error::NO_CREDENTIALS)
    );
    let mut a = boot(&mut p);
    let r = parse_assertion(
        &ctap(&mut a, &mut p, 0x02, &ga_request("example.com", &[], None)).unwrap(),
    );
    assert_eq!(r.count, None);
    assert_eq!(r.user_id.as_deref(), Some(&b"u2"[..]));
}

#[test]
fn ctaphid_end_to_end_with_large_post_quantum_response() {
    let mut p = Mock::new();
    let mut a = boot(&mut p);

    // INIT on the broadcast channel allocates a channel.
    let nonce = [1, 2, 3, 4, 5, 6, 7, 8];
    let (cmd, resp) =
        block_on(a.handle_hid(ctaphid::BROADCAST_CID, ctaphid::CMD_INIT, &nonce, &mut p)).unwrap();
    assert_eq!(cmd, ctaphid::CMD_INIT);
    assert_eq!(resp.len(), 17);
    assert_eq!(&resp[..8], &nonce);
    let cid = u32::from_be_bytes(resp[8..12].try_into().unwrap());
    assert!(cid != 0 && cid != ctaphid::BROADCAST_CID);
    assert_eq!(resp[16] & ctaphid::CAP_CBOR, ctaphid::CAP_CBOR);

    // makeCredential (ML-DSA-87) sent as fragmented HID reports.
    let mut req = vec![0x01];
    req.extend_from_slice(&mc_request(&McOpts {
        algs: &[-50],
        ..Default::default()
    }));
    let mut asm = ctaphid::Assembler::new();
    let mut rx = ctaphid::Rx::Pending;
    for pkt in ctaphid::fragments(cid, ctaphid::CMD_CBOR, &req) {
        rx = asm.feed(&pkt, 0);
    }
    let ctaphid::Rx::Message {
        cid: rcid,
        cmd,
        data,
    } = rx
    else {
        panic!("message expected")
    };
    let (cmd, resp) = block_on(a.handle_hid(rcid, cmd, &data, &mut p)).unwrap();
    assert_eq!(cmd, ctaphid::CMD_CBOR);
    assert_eq!(resp[0], 0);
    assert!(
        resp.len() > 2592 && resp.len() <= ctaphid::MAX_MSG_SIZE,
        "len {}",
        resp.len()
    );

    // The response survives fragmentation.
    let mut client = ctaphid::Assembler::new();
    let mut rx = ctaphid::Rx::Pending;
    for pkt in ctaphid::fragments(cid, cmd, &resp) {
        rx = client.feed(&pkt, 0);
    }
    assert_eq!(
        rx,
        ctaphid::Rx::Message {
            cid,
            cmd: ctaphid::CMD_CBOR,
            data: resp
        }
    );

    // Unsupported transport command (U2F) and PING.
    let (cmd, resp) = block_on(a.handle_hid(cid, ctaphid::CMD_MSG, &[0, 3, 0, 0], &mut p)).unwrap();
    assert_eq!(
        (cmd, resp),
        (ctaphid::CMD_ERROR, vec![ctaphid::ERR_INVALID_CMD])
    );
    let (cmd, resp) = block_on(a.handle_hid(cid, ctaphid::CMD_PING, b"hello", &mut p)).unwrap();
    assert_eq!((cmd, &resp[..]), (ctaphid::CMD_PING, &b"hello"[..]));
}

/// Sends an SSH vendor request; returns Ok(data) or Err(status).
fn ssh_cmd(a: &mut Authenticator, p: &mut Mock, sub: u8, data: &[u8]) -> Result<Vec<u8>, u8> {
    let mut req = vec![sub];
    req.extend_from_slice(data);
    let (cmd, resp) = block_on(a.handle_hid(1, ctaphid::CMD_VENDOR_SSH, &req, p)).unwrap();
    assert_eq!(cmd, ctaphid::CMD_VENDOR_SSH);
    match resp[0] {
        0 => Ok(resp[1..].to_vec()),
        code => {
            assert_eq!(resp.len(), 1);
            Err(code)
        }
    }
}

/// Verifies an `ssh-mldsa44-ed25519` composite signature with independent
/// implementations of both algorithms.
fn verify_ssh_composite(public: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    use sha2::Digest;
    if public.len() != 1312 + 32 || sig.len() != 2420 + 64 {
        return false;
    }
    let label = b"COMPSIG-MLDSA44-Ed25519-SHA512";
    let mut m = b"CompositeAlgorithmSignatures2025".to_vec();
    m.extend_from_slice(label);
    m.push(0);
    m.extend_from_slice(&sha2::Sha512::digest(msg));

    let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa44>::decode(public[..1312].try_into().unwrap());
    let Ok(mldsa_sig) = ml_dsa::Signature::<ml_dsa::MlDsa44>::try_from(&sig[..2420]) else {
        return false;
    };
    let ed_vk = ed25519_dalek::VerifyingKey::from_bytes(public[1312..].try_into().unwrap()).unwrap();
    let ed_sig = ed25519_dalek::Signature::from_bytes(sig[2420..].try_into().unwrap());
    vk.verify_with_context(&m, label, &mldsa_sig) && ed_vk.verify_strict(&m, &ed_sig).is_ok()
}

#[test]
fn ssh_key_generate_sign_delete() {
    use fido_core::ssh::{SUB_DELETE, SUB_GENERATE, SUB_INFO, SUB_PUBLIC, SUB_SIGN};
    let mut p = Mock::new();
    let mut a = boot(&mut p);

    assert_eq!(ssh_cmd(&mut a, &mut p, SUB_INFO, &[]).unwrap(), b"PQSSH\x01");

    // No key yet.
    assert_eq!(ssh_cmd(&mut a, &mut p, SUB_PUBLIC, &[]).err(), Some(error::NO_CREDENTIALS));
    assert_eq!(ssh_cmd(&mut a, &mut p, SUB_SIGN, b"m").err(), Some(error::NO_CREDENTIALS));
    assert_eq!(ssh_cmd(&mut a, &mut p, SUB_DELETE, &[]).err(), Some(error::NO_CREDENTIALS));

    // Generating needs the button.
    p.presence = UserPresence::Timeout;
    assert_eq!(
        ssh_cmd(&mut a, &mut p, SUB_GENERATE, &[]).err(),
        Some(error::USER_ACTION_TIMEOUT)
    );
    assert_eq!(ssh_cmd(&mut a, &mut p, SUB_PUBLIC, &[]).err(), Some(error::NO_CREDENTIALS));
    p.presence = UserPresence::Present;
    let public = ssh_cmd(&mut a, &mut p, SUB_GENERATE, &[]).unwrap();
    assert_eq!(public.len(), crypto::SSH_PUBLIC_KEY_LEN);

    // An existing key is never replaced.
    assert_eq!(ssh_cmd(&mut a, &mut p, SUB_GENERATE, &[]).err(), Some(error::NOT_ALLOWED));

    // Reading the public key does not need the button; signing does.
    let checks = p.presence_checks;
    assert_eq!(ssh_cmd(&mut a, &mut p, SUB_PUBLIC, &[]).unwrap(), public);
    assert_eq!(p.presence_checks, checks);
    for msg in [&b""[..], b"hello", &[0x5A; 7000]] {
        let sig = ssh_cmd(&mut a, &mut p, SUB_SIGN, msg).unwrap();
        assert_eq!(sig.len(), crypto::SSH_SIGNATURE_LEN);
        assert!(verify_ssh_composite(&public, msg, &sig));
        assert!(!verify_ssh_composite(&public, b"other", &sig));
    }
    assert_eq!(p.presence_checks, checks + 3);
    p.presence = UserPresence::Timeout;
    assert_eq!(
        ssh_cmd(&mut a, &mut p, SUB_SIGN, b"hello").err(),
        Some(error::USER_ACTION_TIMEOUT)
    );
    p.presence = UserPresence::Cancelled;
    assert_eq!(
        ssh_cmd(&mut a, &mut p, SUB_DELETE, &[]).err(),
        Some(error::KEEPALIVE_CANCEL)
    );
    p.presence = UserPresence::Present;

    // The key survives a FIDO reset and a power cycle.
    p.now = 2_000;
    ctap(&mut a, &mut p, 0x07, &[]).unwrap();
    let mut a = boot(&mut p);
    assert_eq!(ssh_cmd(&mut a, &mut p, SUB_PUBLIC, &[]).unwrap(), public);
    let sig = ssh_cmd(&mut a, &mut p, SUB_SIGN, b"after reset").unwrap();
    assert!(verify_ssh_composite(&public, b"after reset", &sig));

    // Malformed requests.
    assert_eq!(ssh_cmd(&mut a, &mut p, SUB_PUBLIC, &[1]).err(), Some(error::INVALID_LENGTH));
    assert_eq!(ssh_cmd(&mut a, &mut p, 0x7F, &[]).err(), Some(error::INVALID_SUBCOMMAND));
    assert_eq!(
        block_on(a.handle_hid(1, ctaphid::CMD_VENDOR_SSH, &[], &mut p)),
        Some((ctaphid::CMD_ERROR, vec![ctaphid::ERR_INVALID_LEN]))
    );

    // Deleting removes it for good; a new key is different.
    ssh_cmd(&mut a, &mut p, SUB_DELETE, &[]).unwrap();
    assert_eq!(ssh_cmd(&mut a, &mut p, SUB_PUBLIC, &[]).err(), Some(error::NO_CREDENTIALS));
    let other = ssh_cmd(&mut a, &mut p, SUB_GENERATE, &[]).unwrap();
    assert_ne!(other, public);
}

#[test]
fn malformed_requests_do_not_panic() {
    let mut p = Mock::new();
    let mut a = boot(&mut p);
    let good = mc_request(&McOpts::default());
    for cmd in [0x01u8, 0x02, 0x06, 0x0A] {
        for cut in 0..good.len() {
            let _ = ctap(&mut a, &mut p, cmd, &good[..cut]);
        }
        for i in 0..good.len() {
            let mut m = good.clone();
            m[i] ^= 0xFF;
            let _ = ctap(&mut a, &mut p, cmd, &m);
        }
    }
    assert_eq!(
        ctap(&mut a, &mut p, 0x55, &[]).err(),
        Some(error::INVALID_COMMAND)
    );
    // Missing mandatory parameter
    let mut e = Enc::new();
    e.map(1).uint(1).bytes(&CDH);
    assert_eq!(
        ctap(&mut a, &mut p, 0x01, &e.finish()).err(),
        Some(error::MISSING_PARAMETER)
    );
}

#[test]
fn stored_records_stay_small() {
    let mut p = Mock::new();
    let mut a = boot(&mut p);
    let long_rp = format!("{}.example", "a".repeat(300));
    // Multi-byte characters: truncation must not split one.
    let long_name = "ñ".repeat(200);
    let mut e = Enc::new();
    e.map(5);
    e.uint(1).bytes(&CDH);
    e.uint(2).map(1).str("id").str(&long_rp);
    e.uint(3)
        .map(3)
        .str("id")
        .bytes(&[7u8; 64])
        .str("name")
        .str(&long_name)
        .str("displayName")
        .str(&long_name);
    e.uint(4)
        .array(1)
        .map(2)
        .str("alg")
        .int(-50)
        .str("type")
        .str("public-key");
    e.uint(7).map(1).str("rk").bool(true);
    ctap(&mut a, &mut p, 0x01, &e.finish()).unwrap();
    for (key, value) in &p.store {
        // Resident credential records are bounded by the name truncation; the
        // firmware record buffer (1024 bytes) must fit every record.
        let limit = if *key >= 0x100 { 512 } else { 768 };
        assert!(
            value.len() <= limit,
            "record {key:#x} is {} bytes",
            value.len()
        );
    }
    // Still usable after a power cycle, with the full RP ID.
    let mut a = boot(&mut p);
    let r = parse_assertion(&ctap(&mut a, &mut p, 0x02, &ga_request(&long_rp, &[], None)).unwrap());
    assert_eq!(r.user_id.as_deref(), Some(&[7u8; 64][..]));
}

#[test]
fn dump_attestation_certificate() {
    let mut p = Mock::new();
    let a = boot(&mut p);
    if let Ok(path) = std::env::var("DUMP_CERT") {
        std::fs::write(path, a.attestation_certificate()).unwrap();
    }
}
