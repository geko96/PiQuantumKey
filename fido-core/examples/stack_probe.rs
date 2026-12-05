//! Runs key generation and signing for one algorithm on a thread with a
//! fixed stack size. Used to estimate the stack the firmware needs:
//!
//!     cargo run --release --example stack_probe -- <cose alg> <stack bytes>
//!
//! The process crashes (stack overflow) when the stack is too small.

use fido_core::crypto::{self, Alg};

fn main() {
    let mut args = std::env::args().skip(1);
    let alg = Alg::from_cose(args.next().unwrap().parse().unwrap()).unwrap();
    let stack: usize = args.next().unwrap().parse().unwrap();
    std::thread::Builder::new()
        .stack_size(stack)
        .spawn(move || {
            let seed = [7u8; 32];
            let pk = crypto::public_key_cose(alg, &seed);
            let sig = crypto::sign(alg, &seed, b"stack probe", &[9u8; 32]);
            println!("ok pk={} sig={}", pk.len(), sig.len());
        })
        .unwrap()
        .join()
        .unwrap();
}
