//! Talks to the key: CTAPHID over Linux hidraw (or over the stdin/stdout of
//! the host simulator) and the vendor SSH command on top of it.
//!
//! The command set is documented in `fido-core/src/ssh.rs`.

use std::ffi::{c_int, c_short, c_ulong};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const PACKET: usize = 64;
/// Largest CTAPHID message: 57 bytes in the first report, 59 in 128 more.
const MAX_MSG: usize = 7609;
/// Largest message the key can sign (one byte is taken by the subcommand).
pub const MAX_SIGN_LEN: usize = MAX_MSG - 1;

const BROADCAST: u32 = 0xFFFF_FFFF;
const CMD_INIT: u8 = 0x06;
const CMD_CANCEL: u8 = 0x11;
const CMD_KEEPALIVE: u8 = 0x3B;
const CMD_ERROR: u8 = 0x3F;
const CMD_VENDOR_SSH: u8 = 0x41;
const ERR_CHANNEL_BUSY: u8 = 0x06;
const KEEPALIVE_UPNEEDED: u8 = 2;

const SUB_INFO: u8 = 0x00;
const SUB_GENERATE: u8 = 0x01;
const SUB_PUBLIC: u8 = 0x02;
const SUB_SIGN: u8 = 0x03;
const SUB_DELETE: u8 = 0x04;
const MAGIC: &[u8] = b"PQSSH";

pub const STATUS_CANCELLED: u8 = 0x2D;
pub const STATUS_NO_KEY: u8 = 0x2E;
pub const STATUS_TIMEOUT: u8 = 0x2F;
pub const STATUS_KEY_EXISTS: u8 = 0x30;

/// ML-DSA-44 public key followed by the Ed25519 public key.
pub const PUBLIC_KEY_LEN: usize = 1312 + 32;
/// ML-DSA-44 signature followed by the Ed25519 signature.
pub const SIGNATURE_LEN: usize = 2420 + 64;

/// The key answers (or keeps the request alive) well within this time.
const IDLE_TIMEOUT: Duration = Duration::from_secs(3);
/// Upper bound for one request, button wait (30 s on the key) included.
const TOTAL_TIMEOUT: Duration = Duration::from_secs(45);

#[derive(Debug)]
pub enum Error {
    /// No key with SSH support is connected.
    NoDevice(String),
    Io(io::Error),
    /// The key did not answer in time.
    Timeout,
    /// The key answered something unexpected.
    Protocol(String),
    /// CTAPHID transport error code.
    Hid(u8),
    /// Status code of the SSH command.
    Status(u8),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NoDevice(why) => write!(f, "no PiQuantumKey with SSH support found{why}"),
            Error::Io(e) => write!(f, "I/O error talking to the key: {e}"),
            Error::Timeout => write!(f, "the key did not answer"),
            Error::Protocol(what) => write!(f, "unexpected answer from the key: {what}"),
            Error::Hid(code) => write!(f, "the key rejected the request (CTAPHID error {code:#04x})"),
            Error::Status(STATUS_NO_KEY) => write!(f, "there is no SSH key on the device"),
            Error::Status(STATUS_KEY_EXISTS) => {
                write!(f, "the device already has an SSH key (delete it first)")
            }
            Error::Status(STATUS_TIMEOUT) => write!(f, "the button was not pressed in time"),
            Error::Status(STATUS_CANCELLED) => write!(f, "the request was cancelled"),
            Error::Status(code) => write!(f, "the key reported status {code:#04x}"),
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

impl Error {
    /// True if the connection is unusable and should be reopened.
    pub fn is_connection(&self) -> bool {
        matches!(self, Error::Io(_) | Error::Timeout | Error::Protocol(_))
    }
}

/// Where the key is.
#[derive(Clone, Debug)]
pub enum Source {
    /// The first connected key that supports the SSH command.
    Auto,
    /// A specific hidraw node, e.g. `/dev/hidraw3`.
    Hidraw(PathBuf),
    /// The host simulator (`fido-sim`), for testing without hardware.
    Sim { binary: PathBuf, state: Option<PathBuf> },
}

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: c_short,
    revents: c_short,
}
const POLLIN: c_short = 0x001;

extern "C" {
    fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
}

/// Waits until `fd` is readable (or closed). Returns false on timeout.
fn wait_readable(fd: c_int, timeout: Duration) -> io::Result<bool> {
    let deadline = Instant::now() + timeout;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let mut pfd = PollFd { fd, events: POLLIN, revents: 0 };
        // SAFETY: `pfd` is a valid pollfd array of length 1 for the whole call.
        let n = unsafe { poll(&mut pfd, 1, left.as_millis().min(c_int::MAX as u128) as c_int) };
        if n > 0 {
            return Ok(true);
        }
        if n == 0 {
            return Ok(false);
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

trait Input: Read + AsRawFd + Send {}
impl<T: Read + AsRawFd + Send> Input for T {}

/// An open CTAPHID channel to a key.
pub struct Device {
    input: Box<dyn Input>,
    output: Box<dyn Write + Send>,
    /// hidraw wants the report ID (0) in front of every output report.
    report_id: bool,
    cid: u32,
    child: Option<Child>,
}

impl Drop for Device {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            // Closing its stdin makes the simulator exit.
            self.output = Box::new(io::sink());
            let _ = child.wait();
        }
    }
}

fn fragments(cid: u32, cmd: u8, data: &[u8]) -> Vec<[u8; PACKET]> {
    let mut out = Vec::new();
    let mut pkt = [0u8; PACKET];
    pkt[..4].copy_from_slice(&cid.to_be_bytes());
    pkt[4] = 0x80 | cmd;
    pkt[5..7].copy_from_slice(&(data.len() as u16).to_be_bytes());
    let first = data.len().min(PACKET - 7);
    pkt[7..7 + first].copy_from_slice(&data[..first]);
    out.push(pkt);
    for (seq, chunk) in data[first..].chunks(PACKET - 5).enumerate() {
        let mut pkt = [0u8; PACKET];
        pkt[..4].copy_from_slice(&cid.to_be_bytes());
        pkt[4] = seq as u8;
        pkt[5..5 + chunk.len()].copy_from_slice(chunk);
        out.push(pkt);
    }
    out
}

impl Device {
    /// Opens the key described by `source` and checks that it supports the
    /// SSH command.
    pub fn open(source: &Source) -> Result<Device, Error> {
        match source {
            Source::Sim { binary, state } => {
                let mut cmd = Command::new(binary);
                if let Some(state) = state {
                    cmd.arg("--state").arg(state);
                }
                let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
                let input = child.stdout.take().expect("piped stdout");
                let output = child.stdin.take().expect("piped stdin");
                let mut dev = Device {
                    input: Box::new(input),
                    output: Box::new(output),
                    report_id: false,
                    cid: BROADCAST,
                    child: Some(child),
                };
                dev.handshake()?;
                Ok(dev)
            }
            Source::Hidraw(path) => Device::open_hidraw(path),
            Source::Auto => {
                let mut why = String::new();
                for path in fido_hidraw_nodes() {
                    match Device::open_hidraw(&path) {
                        Ok(dev) => return Ok(dev),
                        Err(Error::Io(e)) if e.kind() == io::ErrorKind::PermissionDenied => {
                            why = format!(" (no permission to open {})", path.display());
                        }
                        // Some other security key, or one that is busy.
                        Err(_) => {}
                    }
                }
                Err(Error::NoDevice(why))
            }
        }
    }

    fn open_hidraw(path: &Path) -> Result<Device, Error> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let mut dev = Device {
            input: Box::new(file.try_clone()?),
            output: Box::new(file),
            report_id: true,
            cid: BROADCAST,
            child: None,
        };
        dev.handshake()?;
        Ok(dev)
    }

    /// Allocates a channel and probes the SSH command.
    fn handshake(&mut self) -> Result<(), Error> {
        let mut nonce = [0u8; 8];
        File::open("/dev/urandom")?.read_exact(&mut nonce)?;
        self.send(CMD_INIT, &nonce)?;
        let deadline = Instant::now() + IDLE_TIMEOUT;
        loop {
            // Answers to other programs' INIT requests also arrive on the
            // broadcast channel; ours echoes our nonce.
            let (cmd, data) = self.receive(deadline, deadline, &mut |_| {})?;
            if cmd == CMD_INIT && data.len() >= 12 && data[..8] == nonce {
                self.cid = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
                break;
            }
        }
        let info = self.ssh(SUB_INFO, &[], &mut |_| {}).map_err(|e| match e {
            Error::Hid(_) | Error::Status(_) => {
                Error::NoDevice(" (the security key has no SSH support)".into())
            }
            e => e,
        })?;
        if !info.starts_with(MAGIC) {
            return Err(Error::NoDevice(" (the security key has no SSH support)".into()));
        }
        Ok(())
    }

    fn write_packet(&mut self, pkt: &[u8; PACKET]) -> io::Result<()> {
        if self.report_id {
            let mut report = [0u8; PACKET + 1];
            report[1..].copy_from_slice(pkt);
            self.output.write_all(&report)?;
        } else {
            self.output.write_all(pkt)?;
        }
        self.output.flush()
    }

    fn send(&mut self, cmd: u8, data: &[u8]) -> Result<(), Error> {
        if data.len() > MAX_MSG {
            return Err(Error::Protocol("request too long".into()));
        }
        for pkt in fragments(self.cid, cmd, data) {
            self.write_packet(&pkt)?;
        }
        Ok(())
    }

    fn read_packet(&mut self, deadline: Instant) -> Result<[u8; PACKET], Error> {
        let left = deadline.saturating_duration_since(Instant::now());
        if !wait_readable(self.input.as_raw_fd(), left)? {
            return Err(Error::Timeout);
        }
        let mut pkt = [0u8; PACKET];
        self.input.read_exact(&mut pkt)?;
        Ok(pkt)
    }

    /// Receives one message on our channel. `idle` is extended by every
    /// keep-alive, `total` is not.
    fn receive(
        &mut self,
        mut idle: Instant,
        total: Instant,
        keepalive: &mut dyn FnMut(u8),
    ) -> Result<(u8, Vec<u8>), Error> {
        loop {
            let pkt = self.read_packet(idle.min(total))?;
            let cid = u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
            // Traffic of other programs using the key, or a stray
            // continuation packet.
            if cid != self.cid || pkt[4] & 0x80 == 0 {
                continue;
            }
            let cmd = pkt[4] & 0x7F;
            let len = u16::from_be_bytes([pkt[5], pkt[6]]) as usize;
            if len > MAX_MSG {
                return Err(Error::Protocol("oversized message".into()));
            }
            let mut data = pkt[7..7 + len.min(PACKET - 7)].to_vec();
            let mut seq = 0u8;
            while data.len() < len {
                let pkt = self.read_packet(idle.min(total))?;
                if pkt[..4] != cid.to_be_bytes() {
                    continue;
                }
                if pkt[4] != seq {
                    return Err(Error::Protocol("packet out of sequence".into()));
                }
                seq += 1;
                let take = (len - data.len()).min(PACKET - 5);
                data.extend_from_slice(&pkt[5..5 + take]);
            }
            if cmd == CMD_KEEPALIVE {
                idle = Instant::now() + IDLE_TIMEOUT;
                keepalive(data.first().copied().unwrap_or(0));
                continue;
            }
            return Ok((cmd, data));
        }
    }

    /// Runs one SSH subcommand and returns its response data.
    fn ssh(&mut self, sub: u8, data: &[u8], keepalive: &mut dyn FnMut(u8)) -> Result<Vec<u8>, Error> {
        let mut req = Vec::with_capacity(data.len() + 1);
        req.push(sub);
        req.extend_from_slice(data);
        let mut busy_retries = 10;
        loop {
            self.send(CMD_VENDOR_SSH, &req)?;
            let now = Instant::now();
            let (cmd, resp) = match self.receive(now + IDLE_TIMEOUT, now + TOTAL_TIMEOUT, keepalive) {
                Ok(r) => r,
                Err(Error::Timeout) => {
                    let _ = self.send(CMD_CANCEL, &[]);
                    return Err(Error::Timeout);
                }
                Err(e) => return Err(e),
            };
            match cmd {
                CMD_VENDOR_SSH => {
                    return match resp.split_first() {
                        Some((0, body)) => Ok(body.to_vec()),
                        Some((&status, _)) => Err(Error::Status(status)),
                        None => Err(Error::Protocol("empty response".into())),
                    };
                }
                CMD_ERROR => {
                    let code = resp.first().copied().unwrap_or(0);
                    // Another program is in the middle of a request.
                    if code == ERR_CHANNEL_BUSY && busy_retries > 0 {
                        busy_retries -= 1;
                        thread::sleep(Duration::from_millis(200));
                        continue;
                    }
                    return Err(Error::Hid(code));
                }
                other => return Err(Error::Protocol(format!("command {other:#04x}"))),
            }
        }
    }

    fn sized(data: Vec<u8>, len: usize, what: &str) -> Result<Vec<u8>, Error> {
        if data.len() == len {
            Ok(data)
        } else {
            Err(Error::Protocol(format!("{what} of {} bytes", data.len())))
        }
    }

    /// Creates the SSH key on the device (button press) and returns the
    /// composite public key.
    pub fn generate(&mut self, on_button: &mut dyn FnMut()) -> Result<Vec<u8>, Error> {
        let pk = self.ssh(SUB_GENERATE, &[], &mut button(on_button))?;
        Device::sized(pk, PUBLIC_KEY_LEN, "public key")
    }

    /// Returns the composite public key.
    pub fn public_key(&mut self) -> Result<Vec<u8>, Error> {
        let pk = self.ssh(SUB_PUBLIC, &[], &mut |_| {})?;
        Device::sized(pk, PUBLIC_KEY_LEN, "public key")
    }

    /// Signs `msg` (button press) and returns the composite signature.
    pub fn sign(&mut self, msg: &[u8], on_button: &mut dyn FnMut()) -> Result<Vec<u8>, Error> {
        if msg.len() > MAX_SIGN_LEN {
            return Err(Error::Protocol(format!(
                "message of {} bytes is too long to sign (maximum {MAX_SIGN_LEN})",
                msg.len()
            )));
        }
        let sig = self.ssh(SUB_SIGN, msg, &mut button(on_button))?;
        Device::sized(sig, SIGNATURE_LEN, "signature")
    }

    /// Deletes the SSH key (button press).
    pub fn delete(&mut self, on_button: &mut dyn FnMut()) -> Result<(), Error> {
        self.ssh(SUB_DELETE, &[], &mut button(on_button)).map(|_| ())
    }
}

/// Calls `on_button` once, when the key starts waiting for the button.
fn button<'a>(on_button: &'a mut dyn FnMut()) -> impl FnMut(u8) + 'a {
    let mut told = false;
    move |status| {
        if status == KEEPALIVE_UPNEEDED && !told {
            told = true;
            on_button();
        }
    }
}

/// hidraw nodes whose report descriptor starts with the FIDO usage page.
fn fido_hidraw_nodes() -> Vec<PathBuf> {
    let mut nodes = Vec::new();
    let Ok(dir) = fs::read_dir("/sys/class/hidraw") else {
        return nodes;
    };
    for entry in dir.flatten() {
        let descriptor = entry.path().join("device/report_descriptor");
        match fs::read(descriptor) {
            // Usage Page (0xF1D0, FIDO Alliance)
            Ok(d) if d.starts_with(&[0x06, 0xD0, 0xF1]) => {
                nodes.push(Path::new("/dev").join(entry.file_name()));
            }
            _ => {}
        }
    }
    nodes.sort();
    nodes
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[test]
    fn fragments_split_and_pad() {
        let one = fragments(7, 0x41, &[1, 2, 3]);
        assert_eq!(one.len(), 1);
        assert_eq!(&one[0][..10], &[0, 0, 0, 7, 0xC1, 0, 3, 1, 2, 3]);

        let data: Vec<u8> = (0..200u8).collect();
        let pkts = fragments(0x0102_0304, 0x41, &data);
        assert_eq!(pkts.len(), 1 + 3);
        assert_eq!(&pkts[0][..7], &[1, 2, 3, 4, 0xC1, 0, 200]);
        assert_eq!(pkts[1][4], 0);
        assert_eq!(pkts[3][4], 2);
        let mut joined = pkts[0][7..].to_vec();
        for p in &pkts[1..] {
            joined.extend_from_slice(&p[5..]);
        }
        assert_eq!(&joined[..200], &data[..]);

        assert_eq!(fragments(1, 0x41, &[0; MAX_MSG]).len(), 129);
    }

    /// A fake key on the other end of a socket pair.
    fn fake(script: impl FnOnce(UnixStream) + Send + 'static) -> Device {
        let (ours, theirs) = UnixStream::pair().unwrap();
        thread::spawn(move || script(theirs));
        Device {
            input: Box::new(ours.try_clone().unwrap()),
            output: Box::new(ours),
            report_id: false,
            cid: 0x11,
            child: None,
        }
    }

    fn read_request(s: &mut UnixStream) -> Vec<u8> {
        let mut pkt = [0u8; PACKET];
        s.read_exact(&mut pkt).unwrap();
        let len = u16::from_be_bytes([pkt[5], pkt[6]]) as usize;
        let mut data = pkt[7..].to_vec();
        while data.len() < len {
            s.read_exact(&mut pkt).unwrap();
            data.extend_from_slice(&pkt[5..]);
        }
        data.truncate(len);
        data
    }

    fn reply(s: &mut UnixStream, cid: u32, cmd: u8, data: &[u8]) {
        for pkt in fragments(cid, cmd, data) {
            s.write_all(&pkt).unwrap();
        }
    }

    #[test]
    fn sign_skips_foreign_traffic_and_reports_the_button_once() {
        let mut dev = fake(|mut s| {
            let req = read_request(&mut s);
            assert_eq!(req[0], SUB_SIGN);
            assert_eq!(&req[1..], &[9u8; 300][..]);
            // Another program's answer, then keep-alives, then ours.
            reply(&mut s, 0x22, CMD_VENDOR_SSH, &[0x7F]);
            reply(&mut s, 0x11, CMD_KEEPALIVE, &[1]);
            reply(&mut s, 0x11, CMD_KEEPALIVE, &[KEEPALIVE_UPNEEDED]);
            reply(&mut s, 0x11, CMD_KEEPALIVE, &[KEEPALIVE_UPNEEDED]);
            let mut resp = vec![0u8];
            resp.extend_from_slice(&[0xAB; SIGNATURE_LEN]);
            reply(&mut s, 0x11, CMD_VENDOR_SSH, &resp);
        });
        let mut prompts = 0;
        let sig = dev.sign(&[9u8; 300], &mut || prompts += 1).unwrap();
        assert_eq!(sig, vec![0xAB; SIGNATURE_LEN]);
        assert_eq!(prompts, 1);
    }

    #[test]
    fn status_and_transport_errors_are_reported() {
        let mut dev = fake(|mut s| {
            read_request(&mut s);
            reply(&mut s, 0x11, CMD_VENDOR_SSH, &[STATUS_NO_KEY]);
            read_request(&mut s);
            reply(&mut s, 0x11, CMD_ERROR, &[0x01]);
            read_request(&mut s);
            reply(&mut s, 0x11, CMD_VENDOR_SSH, &[0, 1, 2, 3]);
        });
        assert!(matches!(dev.public_key(), Err(Error::Status(STATUS_NO_KEY))));
        assert!(matches!(dev.public_key(), Err(Error::Hid(0x01))));
        assert!(matches!(dev.public_key(), Err(Error::Protocol(_))));
    }

    #[test]
    fn busy_channel_is_retried_and_a_closed_key_is_an_io_error() {
        let mut dev = fake(|mut s| {
            read_request(&mut s);
            reply(&mut s, 0x11, CMD_ERROR, &[ERR_CHANNEL_BUSY]);
            read_request(&mut s);
            reply(&mut s, 0x11, CMD_VENDOR_SSH, &[0]);
        });
        dev.delete(&mut || {}).unwrap();
        let e = dev.public_key().unwrap_err();
        assert!(matches!(e, Error::Io(_)), "{e:?}");
        assert!(e.is_connection());
    }

    #[test]
    fn oversized_message_is_refused_locally() {
        let mut dev = fake(|_s| {});
        assert!(matches!(
            dev.sign(&vec![0; MAX_SIGN_LEN + 1], &mut || {}),
            Err(Error::Protocol(_))
        ));
    }
}
