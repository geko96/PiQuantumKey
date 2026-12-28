//! The ssh-agent protocol (draft-ietf-sshm-ssh-agent), reduced to what a
//! single hardware key needs: list the identity and sign with it.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::Mutex;

use crate::device::{Device, Error, Source, STATUS_NO_KEY};
use crate::wire::{key_blob, put_string, signature_blob, Reader};

const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

/// Largest request accepted from a client.
const MAX_REQUEST: usize = 256 * 1024;

pub struct Agent {
    source: Source,
    key_type: String,
    comment: String,
    /// The open key. It is shared by every client and reopened after errors,
    /// so unplugging and replugging the key just works.
    device: Mutex<Option<Device>>,
}

impl Agent {
    pub fn new(source: Source, key_type: String, comment: String) -> Agent {
        Agent { source, key_type, comment, device: Mutex::new(None) }
    }

    /// Runs `f` on the key, (re)connecting as needed.
    pub fn with_device<T>(
        &self,
        mut f: impl FnMut(&mut Device) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let mut slot = self.device.lock().unwrap_or_else(|e| e.into_inner());
        let mut reopened = false;
        loop {
            if slot.is_none() {
                *slot = Some(Device::open(&self.source)?);
                reopened = true;
            }
            match f(slot.as_mut().expect("device is open")) {
                Err(e) if e.is_connection() => {
                    *slot = None;
                    // A connection opened earlier may be stale (key replugged).
                    if reopened || !matches!(e, Error::Io(_)) {
                        return Err(e);
                    }
                }
                result => return result,
            }
        }
    }

    fn identities(&self) -> Vec<u8> {
        let mut out = vec![SSH_AGENT_IDENTITIES_ANSWER];
        match self.with_device(|d| d.public_key()) {
            Ok(public_key) => {
                out.extend_from_slice(&1u32.to_be_bytes());
                put_string(&mut out, &key_blob(&self.key_type, &public_key));
                put_string(&mut out, self.comment.as_bytes());
            }
            Err(e) => {
                // No key (or no device) is an empty list, not a failure.
                if !matches!(e, Error::Status(STATUS_NO_KEY) | Error::NoDevice(_)) {
                    eprintln!("pqkey-agent: {e}");
                }
                out.extend_from_slice(&0u32.to_be_bytes());
            }
        }
        out
    }

    fn sign(&self, body: &[u8]) -> Option<Vec<u8>> {
        let mut r = Reader(body);
        let wanted = r.string()?;
        let data = r.string()?;
        let _flags = r.u32()?;
        let result = self.with_device(|d| {
            let public_key = d.public_key()?;
            if key_blob(&self.key_type, &public_key) != wanted {
                return Ok(None);
            }
            d.sign(data, &mut || {
                eprintln!("pqkey-agent: signature requested, press the button on the key")
            })
            .map(Some)
        });
        match result {
            Ok(Some(signature)) => {
                let mut out = vec![SSH_AGENT_SIGN_RESPONSE];
                put_string(&mut out, &signature_blob(&self.key_type, &signature));
                Some(out)
            }
            Ok(None) => None,
            Err(e) => {
                eprintln!("pqkey-agent: {e}");
                None
            }
        }
    }

    /// Answers one request (`type || contents`).
    pub fn handle(&self, request: &[u8]) -> Vec<u8> {
        let response = match request.split_first() {
            Some((&SSH_AGENTC_REQUEST_IDENTITIES, _)) => Some(self.identities()),
            Some((&SSH_AGENTC_SIGN_REQUEST, body)) => self.sign(body),
            // Adding, removing or locking keys, and extensions.
            _ => None,
        };
        response.unwrap_or_else(|| vec![SSH_AGENT_FAILURE])
    }

    /// Serves one client until it disconnects.
    pub fn serve(&self, mut stream: UnixStream) -> io::Result<()> {
        loop {
            let mut len = [0u8; 4];
            match stream.read_exact(&mut len) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => return Err(e),
            }
            let len = u32::from_be_bytes(len) as usize;
            if len == 0 || len > MAX_REQUEST {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad request length"));
            }
            let mut request = vec![0u8; len];
            stream.read_exact(&mut request)?;
            let response = self.handle(&request);
            let mut out = Vec::with_capacity(response.len() + 4);
            put_string(&mut out, &response);
            stream.write_all(&out)?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn no_key_agent() -> Agent {
        let source = Source::Hidraw(PathBuf::from("/nonexistent/hidraw"));
        Agent::new(source, "ssh-mldsa44-ed25519".into(), "c".into())
    }

    #[test]
    fn without_a_key_the_identity_list_is_empty() {
        assert_eq!(
            no_key_agent().handle(&[SSH_AGENTC_REQUEST_IDENTITIES]),
            [SSH_AGENT_IDENTITIES_ANSWER, 0, 0, 0, 0]
        );
    }

    #[test]
    fn unsupported_and_malformed_requests_fail() {
        let agent = no_key_agent();
        for request in [
            &[][..],
            &[17],                                   // add identity
            &[27, 0, 0, 0, 1, b'x'],                 // extension
            &[SSH_AGENTC_SIGN_REQUEST],              // truncated
            &[SSH_AGENTC_SIGN_REQUEST, 0, 0, 0, 9],  // truncated string
        ] {
            assert_eq!(agent.handle(request), [SSH_AGENT_FAILURE]);
        }
    }

    #[test]
    fn serve_frames_responses_and_rejects_oversized_requests() {
        let agent = no_key_agent();
        let (mut client, server) = UnixStream::pair().unwrap();
        std::thread::scope(|s| {
            let served = s.spawn(|| agent.serve(server));
            client.write_all(&[0, 0, 0, 1, SSH_AGENTC_REQUEST_IDENTITIES]).unwrap();
            let mut answer = [0u8; 9];
            client.read_exact(&mut answer).unwrap();
            assert_eq!(answer, [0, 0, 0, 5, SSH_AGENT_IDENTITIES_ANSWER, 0, 0, 0, 0]);
            client.write_all(&[0xFF, 0xFF, 0xFF, 0xFF]).unwrap();
            assert!(served.join().unwrap().is_err());
        });
    }
}
