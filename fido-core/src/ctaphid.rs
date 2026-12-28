//! CTAPHID transport framing (FIDO CTAP 2.1, section 11.2).

use alloc::vec::Vec;

pub const PACKET_SIZE: usize = 64;
pub const MAX_MSG_SIZE: usize = 7609;
pub const BROADCAST_CID: u32 = 0xFFFF_FFFF;

pub const CMD_PING: u8 = 0x01;
pub const CMD_MSG: u8 = 0x03;
pub const CMD_LOCK: u8 = 0x04;
pub const CMD_INIT: u8 = 0x06;
pub const CMD_WINK: u8 = 0x08;
pub const CMD_CBOR: u8 = 0x10;
pub const CMD_CANCEL: u8 = 0x11;
/// Vendor command: SSH key stored on the device (see `ssh`).
pub const CMD_VENDOR_SSH: u8 = 0x41;
pub const CMD_KEEPALIVE: u8 = 0x3B;
pub const CMD_ERROR: u8 = 0x3F;

pub const ERR_INVALID_CMD: u8 = 0x01;
pub const ERR_INVALID_PAR: u8 = 0x02;
pub const ERR_INVALID_LEN: u8 = 0x03;
pub const ERR_INVALID_SEQ: u8 = 0x04;
pub const ERR_MSG_TIMEOUT: u8 = 0x05;
pub const ERR_CHANNEL_BUSY: u8 = 0x06;
pub const ERR_INVALID_CHANNEL: u8 = 0x0B;

pub const KEEPALIVE_PROCESSING: u8 = 1;
pub const KEEPALIVE_UPNEEDED: u8 = 2;

pub const CAP_WINK: u8 = 0x01;
pub const CAP_CBOR: u8 = 0x04;
pub const CAP_NMSG: u8 = 0x08;

/// Transaction timeout between packets of the same message.
const TRANSACTION_TIMEOUT_MS: u64 = 3000;

/// Result of feeding one HID report into the [`Assembler`].
#[derive(Debug, PartialEq, Eq)]
pub enum Rx {
    /// More packets are needed.
    Pending,
    /// A complete request message.
    Message { cid: u32, cmd: u8, data: Vec<u8> },
    /// A transport error that must be reported on `cid`.
    Error { cid: u32, code: u8 },
}

struct Partial {
    cid: u32,
    cmd: u8,
    total: usize,
    seq: u8,
    data: Vec<u8>,
    last_ms: u64,
}

/// Reassembles CTAPHID messages from 64-byte reports.
#[derive(Default)]
pub struct Assembler {
    partial: Option<Partial>,
}

impl Assembler {
    pub const fn new() -> Self {
        Self { partial: None }
    }

    pub fn feed(&mut self, pkt: &[u8; PACKET_SIZE], now_ms: u64) -> Rx {
        let cid = u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
        if let Some(p) = &self.partial {
            if now_ms.saturating_sub(p.last_ms) > TRANSACTION_TIMEOUT_MS {
                self.partial = None;
            }
        }
        if cid == 0 {
            return Rx::Error { cid, code: ERR_INVALID_CHANNEL };
        }
        if pkt[4] & 0x80 != 0 {
            // Initialization packet
            let cmd = pkt[4] & 0x7F;
            let total = u16::from_be_bytes([pkt[5], pkt[6]]) as usize;
            if let Some(p) = &self.partial {
                if p.cid != cid {
                    return Rx::Error { cid, code: ERR_CHANNEL_BUSY };
                }
                if cmd != CMD_INIT {
                    self.partial = None;
                    return Rx::Error { cid, code: ERR_INVALID_SEQ };
                }
                // INIT on the busy channel aborts the pending transaction.
                self.partial = None;
            }
            if cid == BROADCAST_CID && cmd != CMD_INIT {
                return Rx::Error { cid, code: ERR_INVALID_CHANNEL };
            }
            if total > MAX_MSG_SIZE {
                return Rx::Error { cid, code: ERR_INVALID_LEN };
            }
            let take = total.min(PACKET_SIZE - 7);
            let mut data = Vec::with_capacity(total);
            data.extend_from_slice(&pkt[7..7 + take]);
            if data.len() == total {
                return Rx::Message { cid, cmd, data };
            }
            self.partial = Some(Partial { cid, cmd, total, seq: 0, data, last_ms: now_ms });
            Rx::Pending
        } else {
            // Continuation packet
            let Some(p) = &mut self.partial else {
                return Rx::Pending; // spurious continuation: ignore
            };
            if p.cid != cid {
                return Rx::Error { cid, code: ERR_CHANNEL_BUSY };
            }
            if pkt[4] != p.seq {
                self.partial = None;
                return Rx::Error { cid, code: ERR_INVALID_SEQ };
            }
            p.seq += 1;
            p.last_ms = now_ms;
            let take = (p.total - p.data.len()).min(PACKET_SIZE - 5);
            p.data.extend_from_slice(&pkt[5..5 + take]);
            if p.data.len() == p.total {
                let p = self.partial.take().unwrap();
                return Rx::Message { cid: p.cid, cmd: p.cmd, data: p.data };
            }
            Rx::Pending
        }
    }
}

/// Splits a response message into 64-byte HID reports.
pub struct Fragments<'a> {
    cid: u32,
    cmd: u8,
    data: &'a [u8],
    offset: usize,
    seq: u8,
    started: bool,
}

pub fn fragments(cid: u32, cmd: u8, data: &[u8]) -> Fragments<'_> {
    Fragments { cid, cmd, data, offset: 0, seq: 0, started: false }
}

impl Iterator for Fragments<'_> {
    type Item = [u8; PACKET_SIZE];

    fn next(&mut self) -> Option<Self::Item> {
        let mut pkt = [0u8; PACKET_SIZE];
        pkt[..4].copy_from_slice(&self.cid.to_be_bytes());
        let header = if !self.started {
            self.started = true;
            pkt[4] = self.cmd | 0x80;
            pkt[5..7].copy_from_slice(&(self.data.len() as u16).to_be_bytes());
            7
        } else {
            if self.offset >= self.data.len() {
                return None;
            }
            pkt[4] = self.seq;
            self.seq += 1;
            5
        };
        let take = (self.data.len() - self.offset).min(PACKET_SIZE - header);
        pkt[header..header + take].copy_from_slice(&self.data[self.offset..self.offset + take]);
        self.offset += take;
        Some(pkt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_large_message() {
        let msg: Vec<u8> = (0..5000u32).map(|i| i as u8).collect();
        let mut asm = Assembler::new();
        let mut out = Rx::Pending;
        for pkt in fragments(0x1122_3344, CMD_CBOR, &msg) {
            assert_eq!(out, Rx::Pending);
            out = asm.feed(&pkt, 0);
        }
        assert_eq!(out, Rx::Message { cid: 0x1122_3344, cmd: CMD_CBOR, data: msg });
    }

    #[test]
    fn empty_message_is_one_packet() {
        assert_eq!(fragments(1, CMD_WINK, &[]).count(), 1);
    }

    #[test]
    fn other_channel_is_busy_during_transaction() {
        let msg = [0u8; 200];
        let mut asm = Assembler::new();
        let mut it = fragments(7, CMD_CBOR, &msg);
        assert_eq!(asm.feed(&it.next().unwrap(), 0), Rx::Pending);
        let other = fragments(9, CMD_PING, &[1, 2, 3]).next().unwrap();
        assert_eq!(asm.feed(&other, 1), Rx::Error { cid: 9, code: ERR_CHANNEL_BUSY });
    }

    #[test]
    fn bad_sequence_aborts() {
        let msg = [0u8; 200];
        let mut asm = Assembler::new();
        let pkts: Vec<_> = fragments(7, CMD_CBOR, &msg).collect();
        assert_eq!(asm.feed(&pkts[0], 0), Rx::Pending);
        assert_eq!(asm.feed(&pkts[2], 1), Rx::Error { cid: 7, code: ERR_INVALID_SEQ });
    }

    #[test]
    fn oversized_message_rejected() {
        let mut pkt = [0u8; PACKET_SIZE];
        pkt[..4].copy_from_slice(&5u32.to_be_bytes());
        pkt[4] = 0x80 | CMD_CBOR;
        pkt[5..7].copy_from_slice(&7610u16.to_be_bytes());
        assert_eq!(Assembler::new().feed(&pkt, 0), Rx::Error { cid: 5, code: ERR_INVALID_LEN });
    }
}
