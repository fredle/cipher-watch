//! Cipher Watch detection engine: passively reads the cleartext parts of
//! TLS, QUIC and SSH handshakes and rates each connection by whether its
//! encryption would survive a break of RSA and elliptic-curve cryptography.
//!
//! Portable Rust with no platform APIs, no UI and no dependency on the app,
//! so other front ends (a macOS staticlib, Linux sensors) can link it.
//!
//! Entry points:
//! - [`flow::Tracker`]: feed raw IP packets ([`flow::Tracker::on_packet`])
//!   or per-flow bytes ([`flow::Tracker::on_flow_data`]) and receive
//!   [`model::FindingUpdate`]s.
//! - [`probe::Prober`] / [`probe::probe_cert`]: learn the certificate key of
//!   a TLS 1.3 server, then fold it in with [`classify::apply_auth`].
//! - [`store::Store`]: aggregate findings per app and per endpoint, and
//!   persist history.
//! - [`model::Finding`]: the stable JSON record ([`SCHEMA_VERSION`]).

pub mod classify;
pub mod flow;
pub mod model;
pub mod probe;
pub mod quic;
mod reader;
pub mod ssh;
pub mod store;
pub mod suites;
pub mod tls;
pub mod x509;

pub use model::SCHEMA_VERSION;
