//! TLS for the workspace, on the RustCrypto crates the rest of it already uses.
//!
//! - `verify`: the signature algorithms certificates are signed with, as `rustls-webpki` and
//!   `rustls` ask for them.
//! - `provider`: a `rustls` crypto provider for TLS 1.3 clients, plus reusable SHA-256 hash/HMAC
//!   handles.
//! - `client`: TLS 1.3 connections to WebPKI servers, plus SOCKS5 stream dialing.
//! - `https`: HTTP/1.1 over TLS framing and release manifest/package downloads.

#![forbid(unsafe_code)]

mod client;
pub mod https;
mod provider;
pub mod verify;

pub use client::{connector, extra_roots, socks5_connect, trust_also, MaybeTls};
pub use provider::{provider, Sha256Hash, Sha256Hmac, SHA256_HASH, SHA256_HMAC};
