//! Engine-agnostic networking: the boxed async-stream type both engines pass
//! around, and the rustls client connector implementing agent-shieldr's sslmode
//! semantics (require/prefer encrypt without verification; verify-ca and
//! verify-full verify chain + hostname — stricter than libpq, see DECISIONS.md).

use crate::config::SslMode;
use crate::errors::AgentShieldrError;
use anyhow::{bail, Context, Result};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}
pub type BoxedStream = Box<dyn AsyncStream>;

/// TLS-wraps an established TCP stream. The caller has already completed any
/// protocol-level TLS negotiation (Postgres SSLRequest, MySQL SSLRequest
/// packet); this performs only the TLS handshake itself.
pub async fn wrap_tls(tcp: TcpStream, host: &str, mode: SslMode) -> Result<BoxedStream> {
    let connector = tls_connector(mode)?;
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| AgentShieldrError::InvalidUrl(format!("bad TLS host {host:?}")))?;
    let tls = connector
        .connect(server_name, tcp)
        .await
        .context("TLS handshake with upstream")?;
    Ok(Box::new(tls))
}

fn tls_connector(mode: SslMode) -> Result<tokio_rustls::TlsConnector> {
    let config = match mode {
        SslMode::VerifyCa | SslMode::VerifyFull => {
            let mut roots = rustls::RootCertStore::empty();
            let native = rustls_native_certs::load_native_certs();
            for cert in native.certs {
                let _ = roots.add(cert);
            }
            if roots.is_empty() {
                bail!("no native root certificates available for sslmode=verify-*");
            }
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth()
        }
        // require/prefer: encrypt but do not verify the certificate —
        // matches libpq semantics for sslmode=require.
        _ => rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify::new()))
            .with_no_client_auth(),
    };
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

#[derive(Debug)]
struct NoVerify(rustls::crypto::CryptoProvider);

impl NoVerify {
    fn new() -> NoVerify {
        NoVerify(
            rustls::crypto::CryptoProvider::get_default()
                .cloned()
                .map(|p| (*p).clone())
                .unwrap_or_else(rustls::crypto::aws_lc_rs::default_provider),
        )
    }
}

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
