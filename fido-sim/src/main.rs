//! Runs the authenticator core on the host. 64-byte CTAPHID reports are read
//! from stdin and written to stdout, so any FIDO2 client library can drive it
//! (see `tools/interop_test.py`). State is kept in memory, or in a file with
//! `--state FILE`; user presence is always granted unless `--deny-presence` is
//! passed.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
use std::path::PathBuf;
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
    /// File the store is written to after every change.
    state: Option<PathBuf>,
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
        self.persist()
    }
    async fn remove(&mut self, key: u16) -> Result<(), StoreError> {
        self.store.remove(&key);
        self.persist()
    }
}

impl Host {
    /// Writes the store as `key(2) || length(4) || data` records.
    fn persist(&self) -> Result<(), StoreError> {
        let Some(path) = &self.state else {
            return Ok(());
        };
        let mut out = Vec::new();
        for (key, data) in &self.store {
            out.extend_from_slice(&key.to_be_bytes());
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(data);
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, out).and_then(|_| std::fs::rename(&tmp, path)).map_err(|_| StoreError)
    }

    fn restore(data: &[u8]) -> Option<BTreeMap<u16, Vec<u8>>> {
        let mut store = BTreeMap::new();
        let mut rest = data;
        while !rest.is_empty() {
            let (head, tail) = rest.split_first_chunk::<6>()?;
            let key = u16::from_be_bytes([head[0], head[1]]);
            let len = u32::from_be_bytes([head[2], head[3], head[4], head[5]]) as usize;
            if len > tail.len() {
                return None;
            }
            store.insert(key, tail[..len].to_vec());
            rest = &tail[len..];
        }
        Some(store)
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let deny = args.iter().any(|a| a == "--deny-presence");
    let state = args.iter().position(|a| a == "--state").map(|i| {
        PathBuf::from(args.get(i + 1).expect("--state needs a file name"))
    });
    let store = match &state {
        Some(path) if path.exists() => {
            let data = std::fs::read(path).expect("read state file");
            Host::restore(&data).expect("corrupt state file")
        }
        _ => BTreeMap::new(),
    };
    let mut host = Host {
        store,
        state,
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
