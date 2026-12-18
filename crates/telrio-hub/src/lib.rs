pub mod apns;
pub mod attest;
mod demo;
pub mod hub;
mod peer;
pub mod relay;
pub mod store;

/// The version of this `telrio-hub` build.
pub const VERSION: telrio_proto::SemVer = telrio_proto::SemVer::must_parse(env!("CARGO_PKG_VERSION"));
