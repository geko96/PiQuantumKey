//! SSH key held by the device: a composite ML-DSA-44 + Ed25519 key
//! (`ssh-mldsa44-ed25519`) that signs for an ssh-agent on the host.
//!
//! This is not FIDO: OpenSSH has no post-quantum security key type, so the
//! host agent reaches the key through the vendor CTAPHID command
//! [`ctaphid::CMD_VENDOR_SSH`](crate::ctaphid::CMD_VENDOR_SSH).
//!
//! Request: `subcommand(1) || data`. Response: `status(1) || data`, where
//! `status` is 0 or a CTAP2 status code.
//!
//! | Subcommand | Request data | Response data          | Button |
//! |------------|--------------|------------------------|--------|
//! | `INFO`     | -            | `"PQSSH"`, version(1)  | no     |
//! | `GENERATE` | -            | public key (1344)      | yes    |
//! | `PUBLIC`   | -            | public key (1344)      | no     |
//! | `SIGN`     | message      | signature (2484)       | yes    |
//! | `DELETE`   | -            | -                      | yes    |
//!
//! The key is independent of the FIDO state: authenticatorReset keeps it.

use alloc::vec;
use alloc::vec::Vec;

use zeroize::Zeroize;

use crate::crypto::{self, SSH_SEED_LEN};
use crate::error;
use crate::platform::{Platform, UserPresence};

pub const SUB_INFO: u8 = 0x00;
pub const SUB_GENERATE: u8 = 0x01;
pub const SUB_PUBLIC: u8 = 0x02;
pub const SUB_SIGN: u8 = 0x03;
pub const SUB_DELETE: u8 = 0x04;

pub const MAGIC: &[u8] = b"PQSSH";
pub const VERSION: u8 = 1;

/// Persistent record holding the key seed.
pub const KEY_SSH: u16 = 4;

async fn load_seed<P: Platform>(p: &mut P) -> Result<[u8; SSH_SEED_LEN], u8> {
    let mut data = p.load(KEY_SSH).await.ok_or(error::NO_CREDENTIALS)?;
    let seed = <[u8; SSH_SEED_LEN]>::try_from(data.as_slice()).map_err(|_| error::OTHER);
    data.zeroize();
    seed
}

async fn presence<P: Platform>(p: &mut P) -> Result<(), u8> {
    match p.user_presence().await {
        UserPresence::Present => Ok(()),
        UserPresence::Timeout => Err(error::USER_ACTION_TIMEOUT),
        UserPresence::Cancelled => Err(error::KEEPALIVE_CANCEL),
    }
}

async fn run<P: Platform>(sub: u8, data: &[u8], p: &mut P) -> Result<Vec<u8>, u8> {
    if sub != SUB_SIGN && !data.is_empty() {
        return Err(error::INVALID_LENGTH);
    }
    match sub {
        SUB_INFO => {
            let mut out = MAGIC.to_vec();
            out.push(VERSION);
            Ok(out)
        }
        SUB_GENERATE => {
            // Replacing a key locks the user out of every server that trusts
            // it, so it has to be deleted explicitly first.
            if p.load(KEY_SSH).await.is_some() {
                return Err(error::NOT_ALLOWED);
            }
            presence(p).await?;
            let mut seed = [0u8; SSH_SEED_LEN];
            p.fill_random(&mut seed);
            let saved = p.save(KEY_SSH, &seed).await;
            let public = crypto::ssh_public_key(&seed);
            seed.zeroize();
            saved.map_err(|_| error::OTHER)?;
            Ok(public)
        }
        SUB_PUBLIC => {
            let mut seed = load_seed(p).await?;
            let public = crypto::ssh_public_key(&seed);
            seed.zeroize();
            Ok(public)
        }
        SUB_SIGN => {
            let mut seed = load_seed(p).await?;
            if let Err(e) = presence(p).await {
                seed.zeroize();
                return Err(e);
            }
            let mut rnd = [0u8; 32];
            p.fill_random(&mut rnd);
            let sig = crypto::ssh_sign(&seed, data, &rnd);
            seed.zeroize();
            if sig.is_empty() {
                return Err(error::OTHER);
            }
            Ok(sig)
        }
        SUB_DELETE => {
            if p.load(KEY_SSH).await.is_none() {
                return Err(error::NO_CREDENTIALS);
            }
            presence(p).await?;
            p.remove(KEY_SSH).await.map_err(|_| error::OTHER)?;
            Ok(Vec::new())
        }
        _ => Err(error::INVALID_SUBCOMMAND),
    }
}

/// Processes one vendor request (`subcommand || data`, not empty).
pub async fn handle<P: Platform>(req: &[u8], p: &mut P) -> Vec<u8> {
    let Some((&sub, data)) = req.split_first() else {
        return vec![error::INVALID_LENGTH];
    };
    match run(sub, data, p).await {
        Ok(body) => {
            let mut out = Vec::with_capacity(body.len() + 1);
            out.push(0);
            out.extend_from_slice(&body);
            out
        }
        Err(code) => vec![code],
    }
}
