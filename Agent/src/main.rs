//! ssh-agent for the post-quantum SSH key stored on a PiQuantumKey.
//!
//! OpenSSH has no post-quantum security key type, so the key cannot be used
//! through FIDO. Instead the device holds a regular `ssh-mldsa44-ed25519`
//! key (ML-DSA-44 + Ed25519 composite signatures, OpenSSH 10.4 or newer) and
//! this agent forwards signature requests to it. The private key is generated
//! on the device and never leaves it; every signature needs a button press.

mod agent;
mod device;
mod wire;

use std::env;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;

use agent::Agent;
use device::{Device, Source};

/// Name of the key type since OpenSSH 10.6.
const DEFAULT_KEY_TYPE: &str = "ssh-mldsa44-ed25519";

const USAGE: &str = "\
Usage: pqkey-agent [OPTIONS] <COMMAND>

Commands:
  agent     Run the ssh-agent in the foreground
  generate  Create the SSH key on the device and print its public key
  public    Print the public key as an authorized_keys line
  delete    Delete the SSH key from the device

Options:
  -a, --socket PATH    Agent socket [default: $XDG_RUNTIME_DIR/pqkey-agent.sock]
  -C, --comment TEXT   Comment of the public key [default: PiQuantumKey]
      --device PATH    hidraw node of the key [default: detect it]
      --key-type NAME  SSH key type name [default: ssh-mldsa44-ed25519]
                       (OpenSSH 10.4 calls it ssh-mldsa44-ed25519@openssh.com)
      --sim PATH       Use the fido-sim simulator instead of a real key
      --sim-state FILE State file of the simulator
  -h, --help           Show this help

Point ssh at the agent with `IdentityAgent <socket>` in ~/.ssh/config, or
export SSH_AUTH_SOCK=<socket>.";

struct Options {
    command: String,
    socket: Option<PathBuf>,
    comment: String,
    key_type: String,
    source: Source,
}

fn parse_args() -> Result<Option<Options>, String> {
    let mut command = None;
    let mut socket = None;
    let mut comment = String::from("PiQuantumKey");
    let mut key_type = String::from(DEFAULT_KEY_TYPE);
    let mut device = None;
    let mut sim = None;
    let mut sim_state = None;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = |name: &str| args.next().ok_or(format!("{name} needs a value"));
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "-a" | "--socket" => socket = Some(PathBuf::from(value("--socket")?)),
            "-C" | "--comment" => comment = value("--comment")?,
            "--device" => device = Some(PathBuf::from(value("--device")?)),
            "--key-type" => key_type = value("--key-type")?,
            "--sim" => sim = Some(PathBuf::from(value("--sim")?)),
            "--sim-state" => sim_state = Some(PathBuf::from(value("--sim-state")?)),
            "agent" | "generate" | "public" | "delete" if command.is_none() => command = Some(arg),
            other => return Err(format!("unexpected argument `{other}`")),
        }
    }
    if comment.contains(['\n', '\r']) {
        return Err("the comment must be a single line".into());
    }
    if key_type.is_empty() || key_type.contains(|c: char| c.is_whitespace() || c.is_control()) {
        return Err("invalid key type name".into());
    }
    let source = match (sim, device) {
        (Some(_), Some(_)) => return Err("--sim and --device are mutually exclusive".into()),
        (Some(binary), None) => Source::Sim { binary, state: sim_state },
        (None, _) if sim_state.is_some() => return Err("--sim-state needs --sim".into()),
        (None, Some(path)) => Source::Hidraw(path),
        (None, None) => Source::Auto,
    };
    let command = command.ok_or("missing command")?;
    Ok(Some(Options { command, socket, comment, key_type, source }))
}

fn default_socket() -> Result<PathBuf, String> {
    // A per-user directory that other users cannot enter.
    match env::var_os("XDG_RUNTIME_DIR") {
        Some(dir) if !dir.is_empty() => Ok(PathBuf::from(dir).join("pqkey-agent.sock")),
        _ => Err("XDG_RUNTIME_DIR is not set; pass --socket PATH".into()),
    }
}

fn run_agent(opts: Options) -> Result<(), String> {
    let path = match opts.socket {
        Some(path) => path,
        None => default_socket()?,
    };
    // A socket file nobody listens on is left over from a previous run.
    if fs::symlink_metadata(&path).is_ok() {
        if UnixStream::connect(&path).is_ok() {
            return Err(format!("another agent is already listening on {}", path.display()));
        }
        fs::remove_file(&path).map_err(|e| format!("cannot remove {}: {e}", path.display()))?;
    }
    let listener =
        UnixListener::bind(&path).map_err(|e| format!("cannot bind {}: {e}", path.display()))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("cannot protect {}: {e}", path.display()))?;

    eprintln!("pqkey-agent: listening on {}", path.display());
    println!("SSH_AUTH_SOCK={}; export SSH_AUTH_SOCK;", path.display());

    let agent = Arc::new(Agent::new(opts.source, opts.key_type, opts.comment));
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let agent = Arc::clone(&agent);
                thread::spawn(move || {
                    if let Err(e) = agent.serve(stream) {
                        eprintln!("pqkey-agent: client error: {e}");
                    }
                });
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("accept failed: {e}")),
        }
    }
    Ok(())
}

fn run(opts: Options) -> Result<(), String> {
    if opts.command == "agent" {
        return run_agent(opts);
    }
    let mut device = Device::open(&opts.source).map_err(|e| e.to_string())?;
    let print = |public_key: Vec<u8>| {
        println!("{}", wire::authorized_key(&opts.key_type, &public_key, &opts.comment));
    };
    match opts.command.as_str() {
        "generate" => {
            let mut prompt = || eprintln!("Press the button on the key to create the SSH key...");
            print(device.generate(&mut prompt).map_err(|e| e.to_string())?);
        }
        "public" => print(device.public_key().map_err(|e| e.to_string())?),
        "delete" => {
            let mut prompt = || {
                eprintln!(
                    "Press the button on the key to DELETE the SSH key for good \
                     (Ctrl-C or wait to keep it)..."
                )
            };
            device.delete(&mut prompt).map_err(|e| e.to_string())?;
            eprintln!("SSH key deleted.");
        }
        _ => unreachable!("commands are validated by parse_args"),
    }
    Ok(())
}

fn main() -> ExitCode {
    let opts = match parse_args() {
        Ok(Some(opts)) => opts,
        Ok(None) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("pqkey-agent: {e}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(opts) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pqkey-agent: {e}");
            ExitCode::FAILURE
        }
    }
}
