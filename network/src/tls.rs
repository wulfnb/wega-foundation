//! The TLS settings of every connection: Mozilla's root certificates with `aws-lc-rs`, HTTP/1.1.
//! Set here so that the sites Wega trusts do not depend on the operating system or on the
//! defaults of the HTTP client.
use std::sync::{Arc, LazyLock};

static CONFIG: LazyLock<Result<rustls::ClientConfig, String>> = LazyLock::new(|| {
    let roots: rustls::RootCertStore = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| error.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
});

pub(crate) fn config() -> Result<rustls::ClientConfig, String> {
    CONFIG.clone()
}
