//! Runs the authenticator core on the host. 64-byte CTAPHID reports are read
//! from stdin and written to stdout, so any FIDO2 client library can drive it
//! (see `tools/interop_test.py`). State is kept in memory; user presence is
//! always granted unless `--deny-presence` is passed.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
use std::time::Instant;

use embassy_futures::block_on;
use fido_core::ctaphid::{self, Assembler, Rx, PACKET_SIZE};
use fido_core::{AttestationConfig, Authenticator, Platform, StoreError, UserPresence};

const CONFIG: AttestationConfig = AttestationConfig {
    country: "AR",
    organization: "PiQuantumKey",
    common_name: "PiQuantumKey Simulator",
    not_before: "260101000000Z",
    not_after: "460101000000Z",
    aaguid: [
        0x8f, 0x1d, 0x2c, 0x64, 0x5b, 0x7a, 0x4e, 0x39, 0xa0, 0xc6, 0x3d, 0x9e, 0x71, 0xb2, 0xf4,
        0x50,
    ],
};

struct Host {
    store: BTreeMap<u16, Vec<u8>>,
    urandom: File,
    start: Instant,
    presence: UserPresence,
}

impl Platform for Host {
    fn fill_random(&mut self, buf: &mut [u8]) {
        self.urandom.read_exact(buf).expect("read /dev/urandom");
    }
    fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }
    async fn user_presence(&mut self) -> UserPresence {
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

fn main() {
    let deny = std::env::args().any(|a| a == "--deny-presence");
    let mut host = Host {
        store: BTreeMap::new(),
        urandom: File::open("/dev/urandom").expect("open /dev/urandom"),
        start: Instant::now(),
        presence: if deny {
            UserPresence::Timeout
        } else {
            UserPresence::Present
        },
    };
    let mut authenticator = block_on(Authenticator::new(CONFIG, &mut host));
    let mut assembler = Assembler::new();
    let mut stdin = std::io::stdin().lock();
    let mut stdout = std::io::stdout().lock();
    let mut send = |cid: u32, cmd: u8, data: &[u8]| {
        for pkt in ctaphid::fragments(cid, cmd, data) {
            stdout.write_all(&pkt).expect("write");
        }
        stdout.flush().expect("flush");
    };

    let mut pkt = [0u8; PACKET_SIZE];
    while stdin.read_exact(&mut pkt).is_ok() {
        match assembler.feed(&pkt, host.now_ms()) {
            Rx::Pending => {}
            Rx::Error { cid, code } => send(cid, ctaphid::CMD_ERROR, &[code]),
            Rx::Message { cid, cmd, data } => {
                if let Some((cmd, resp)) =
                    block_on(authenticator.handle_hid(cid, cmd, &data, &mut host))
                {
                    send(cid, cmd, &resp);
                }
            }
        }
    }
}
