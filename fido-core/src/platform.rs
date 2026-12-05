//! Hardware abstraction required by the authenticator core.

use alloc::vec::Vec;

/// Outcome of a user presence check.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UserPresence {
    Present,
    Timeout,
    Cancelled,
}

/// Storage failure.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StoreError;

/// Services the hardware has to provide.
#[allow(async_fn_in_trait)]
pub trait Platform {
    /// Fills `buf` with cryptographically secure random bytes.
    fn fill_random(&mut self, buf: &mut [u8]);
    /// Milliseconds since power up.
    fn now_ms(&self) -> u64;
    /// Waits for the user to confirm presence (button press).
    async fn user_presence(&mut self) -> UserPresence;
    /// Reads a persistent record.
    async fn load(&mut self, key: u16) -> Option<Vec<u8>>;
    /// Writes (or replaces) a persistent record.
    async fn save(&mut self, key: u16, data: &[u8]) -> Result<(), StoreError>;
    /// Deletes a persistent record. Deleting a missing record is not an error.
    async fn remove(&mut self, key: u16) -> Result<(), StoreError>;
}
