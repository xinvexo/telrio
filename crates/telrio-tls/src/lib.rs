//! TLS for the workspace, on the RustCrypto crates the rest of it already uses.
//!
//! - `verify`: the signature algorithms certificates are signed with, as `rustls-webpki` and
//!   `rustls` ask for them.
//! - `provider`: a `rustls` crypto provider for TLS 1.3 clients.
//! - `client`: connections made with it, to servers the web's certificate authorities vouch
//!   for.
//! - `https`: the releases of the workspace's programs, read over such connections.

#![forbid(unsafe_code)]

mod client;
pub mod https;
mod provider;
pub mod verify;

pub use client::{connector, trust_also, MaybeTls};
pub use provider::provider;
