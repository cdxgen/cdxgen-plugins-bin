use rustls::crypto::ring::kx_group::*;
use rustls::version::{TLS12, TLS13};

/// Named outside any configuration: a use, linked to none.
pub static VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&TLS13, &TLS12];

pub fn server() {
    let _ = tokio_rustls::rustls::server::ServerConfig::builder_with_protocol_versions(&[
        &tokio_rustls::rustls::version::TLS13,
    ]);
}

pub fn groups() -> Vec<&'static dyn rustls::crypto::SupportedKxGroup> {
    vec![SECP256R1, SECP384R1]
}

/// One version list in two configurations belongs to neither.
pub fn shared() {
    let versions = &[&TLS13];
    let _ = rustls::ClientConfig::builder_with_protocol_versions(versions);
    let _ = rustls::ServerConfig::builder_with_protocol_versions(versions);
}
