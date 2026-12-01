// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The one TLS client setup behind `https` (ureq) and `nbds` (rustls).
//!
//! Spec: `doc/spec/rustyrbd/migration-source-http-s3-nbd.md`, "TLS
//! (`https`)" and "URI forms" (the `tls-*` query parameters).
//!
//! One crypto provider (aws-lc-rs), one protocol version pair (TLS 1.2 and
//! 1.3 only, lead decision 4) and one platform trust-store loader. ureq
//! builds its own rustls `ClientConfig` from the pieces it is given; the
//! `nbd` client needs one directly, so [`client_config`] builds it from the
//! same pieces. There is no second rustls setup.
//!
//! [`AcceptAnyServerCert`] is the `tls-verify-peer=false` verifier: it
//! accepts every certificate but still checks the handshake signature, and
//! only an explicit `tls-verify-peer=false` in an `nbds` URI selects it.

use std::sync::Arc;

use diag::diag;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme, SupportedProtocolVersion,
};

use crate::journal_backend::{EINVAL, EIO};

/// The crypto provider of every TLS client.
pub(crate) fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// TLS 1.2 and 1.3; a server that only speaks 1.0/1.1 is refused (lead
/// decision 4, accepted divergence from stock).
pub(crate) const VERSIONS: &[&SupportedProtocolVersion] =
    &[&rustls::version::TLS12, &rustls::version::TLS13];

/// A client certificate chain and its key, from `tls-certificates=<dir>`.
#[derive(Debug)]
pub(crate) struct ClientAuth {
    /// The chain, leaf first.
    pub(crate) chain: Vec<CertificateDer<'static>>,
    /// The matching private key.
    pub(crate) key: PrivateKeyDer<'static>,
}

/// The platform trust store (the `SSL_CERT_FILE` / `SSL_CERT_DIR` paths and
/// the system bundle), like stock's OpenSSL default verify paths.
pub(crate) fn platform_roots() -> Result<Vec<CertificateDer<'static>>, i32> {
    let loaded = rustls_native_certs::load_native_certs();
    if loaded.certs.is_empty() {
        diag!(
            "WARNING migration source TLS: no platform trust anchors loaded ({} errors)",
            loaded.errors.len()
        );
        return Err(EIO);
    }
    Ok(loaded.certs)
}

/// Where the trust anchors come from. The platform bundle is best effort (one
/// unparsable certificate must not fail the connection, like `https`); an
/// explicit `ca-cert.pem` is strict (a bad certificate is a config error).
#[derive(Debug)]
pub(crate) enum Roots {
    /// The platform trust store, as loaded by [`platform_roots`].
    Platform(Vec<CertificateDer<'static>>),
    /// `tls-certificates=<dir>`: `ca-cert.pem`.
    Explicit(Vec<CertificateDer<'static>>),
}

impl Roots {
    /// The rustls trust store. The platform path skips unparsable anchors and
    /// fails `-EIO` only when none was usable; the explicit path fails
    /// `-EINVAL` on the first bad certificate.
    pub(crate) fn store(self) -> Result<RootCertStore, i32> {
        let mut store = RootCertStore::empty();
        match self {
            Self::Platform(certificates) => {
                let (added, ignored) = store.add_parsable_certificates(certificates);
                if added == 0 {
                    diag!(
                        "WARNING migration source TLS: no platform trust anchors loaded ({} errors)",
                        ignored
                    );
                    return Err(EIO);
                }
            }
            Self::Explicit(certificates) => {
                for certificate in certificates {
                    store.add(certificate).map_err(|_| EINVAL)?;
                }
            }
        }
        Ok(store)
    }
}

/// How the peer certificate is checked.
#[derive(Debug)]
pub(crate) enum PeerCheck {
    /// Against these trust anchors.
    Verify(Roots),
    /// `tls-verify-peer=false`: any certificate, handshake signature still
    /// checked.
    Any,
}

/// One rustls client config: TLS 1.2+, the peer check and optional client
/// authentication.
pub(crate) fn client_config(
    peer: PeerCheck,
    client_auth: Option<ClientAuth>,
) -> Result<Arc<ClientConfig>, i32> {
    let provider = provider();
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(VERSIONS)
        .map_err(|_| EINVAL)?;
    let builder = match peer {
        PeerCheck::Verify(roots) => builder.with_root_certificates(roots.store()?),
        PeerCheck::Any => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert { provider })),
    };
    let config = match client_auth {
        Some(auth) => builder
            .with_client_auth_cert(auth.chain, auth.key)
            .map_err(|_| EINVAL)?,
        None => builder.with_no_client_auth(),
    };
    Ok(Arc::new(config))
}

/// The `tls-verify-peer=false` verifier: any certificate is accepted, but the
/// handshake signature is still verified against it (proof of possession
/// stays checked, like libnbd's verify-peer off).
#[derive(Debug)]
struct AcceptAnyServerCert {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The provider and the version pair are what both clients configure.
    #[test]
    fn the_shared_setup_is_tls_12_and_13() {
        assert_eq!(VERSIONS.len(), 2);
        assert!(std::ptr::eq(VERSIONS[0], &rustls::version::TLS12));
        assert!(std::ptr::eq(VERSIONS[1], &rustls::version::TLS13));
        assert!(provider().cipher_suites.len() > 1);
    }

    /// A no-verify config builds without trust anchors. The verifier's scheme
    /// list is the provider's.
    #[test]
    fn the_no_verify_config_needs_no_roots() {
        let config = client_config(PeerCheck::Any, None).expect("config");
        assert!(config.alpn_protocols.is_empty());
        let verifier = AcceptAnyServerCert {
            provider: provider(),
        };
        assert_eq!(
            verifier.supported_verify_schemes(),
            provider()
                .signature_verification_algorithms
                .supported_schemes()
        );
    }

    #[test]
    fn a_verifying_config_builds() {
        assert!(
            client_config(
                PeerCheck::Verify(Roots::Explicit(vec![test_certificate()])),
                None
            )
            .is_ok()
        );
    }

    /// One unparsable certificate in the platform bundle is skipped, like
    /// `https` (ureq) does; only zero usable anchors is an error.
    #[test]
    fn a_platform_store_skips_unparsable_anchors() {
        let store = Roots::Platform(vec![garbage(), test_certificate()])
            .store()
            .expect("one usable anchor");
        assert_eq!(store.len(), 1);
        assert_eq!(
            Roots::Platform(vec![garbage()]).store().err(),
            Some(EIO),
            "no usable anchor is -EIO"
        );
    }

    /// An explicit `ca-cert.pem` stays strict: a bad certificate is a config
    /// error, not a silently empty store.
    #[test]
    fn an_explicit_ca_is_strict() {
        assert_eq!(Roots::Explicit(vec![garbage()]).store().err(), Some(EINVAL));
        assert!(Roots::Explicit(vec![test_certificate()]).store().is_ok());
    }

    /// A certificate that is not DER at all.
    fn garbage() -> CertificateDer<'static> {
        CertificateDer::from(vec![0u8; 8])
    }

    /// One real, self-signed certificate for the store tests.
    fn test_certificate() -> CertificateDer<'static> {
        let key = rcgen::KeyPair::generate().expect("key");
        let params =
            rcgen::CertificateParams::new(vec!["test.example".to_owned()]).expect("params");
        params.self_signed(&key).expect("certificate").der().clone()
    }
}
