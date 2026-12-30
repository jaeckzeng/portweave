//! Windows service adapters shared with native integration tests.
#[cfg(windows)]
pub mod dpapi;

#[cfg(windows)]
pub mod vault;

#[cfg(windows)]
pub mod signing;

#[cfg(windows)]
pub mod import;
#[cfg(windows)]
pub mod ipc;
#[cfg(windows)]
pub mod network;
#[cfg(windows)]
pub mod process;
