use std::sync::{Arc, RwLock};

use anyhow::{Context, Result, anyhow, ensure};
use quinn::{ClientConfig, Endpoint, TransportConfig, crypto::rustls::QuicClientConfig};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer},
};
use tokio::time::Duration;

const CRYPTO_BUFFER_SIZE: usize = 65_536;
const INITIAL_WINDOW: u64 = 32_000;
/// How long a connection stays idle before crusher asks the peer for a sign of
/// life.
pub(crate) const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(5);
/// How long a silent peer is tolerated before the connection is lost: quinn's
/// default, set explicitly because [`PEER_LOSS_TIMEOUT`] depends on it. A peer
/// that announces a shorter one shortens it.
pub(crate) const MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long QUIC takes to report a peer that sends nothing more: the first
/// keep-alive the peer leaves unanswered restarts the idle timeout. On a path
/// whose probe timeout exceeds a third of [`MAX_IDLE_TIMEOUT`] it takes longer.
pub(crate) const PEER_LOSS_TIMEOUT: Duration = KEEP_ALIVE_INTERVAL.saturating_add(MAX_IDLE_TIMEOUT);
pub(crate) const SERVER_RETRY_INTERVAL: u64 = 3;

/// Raw PEM-encoded TLS material used by the manager/control reconnect
/// path to build fresh session TLS configuration on every reconnect attempt.
///
/// The manager/control path keeps the bytes so that a later reload can
/// atomically swap in rotated material without tearing down the active connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TlsBytes {
    pub(crate) cert: Vec<u8>,
    pub(crate) key: Vec<u8>,
    pub(crate) ca_certs: Vec<Vec<u8>>,
}

impl TlsBytes {
    pub(crate) fn new(cert: Vec<u8>, key: Vec<u8>, ca_certs: Vec<Vec<u8>>) -> Self {
        Self {
            cert,
            key,
            ca_certs,
        }
    }
}

/// Shared, interior-mutable handle to the current manager/control TLS
/// bytes. Readers (reconnect attempts) snapshot the bytes under a brief
/// read lock; writers (reload) stage new bytes and swap under a write
/// lock.
#[derive(Clone)]
pub(crate) struct SharedTlsBytes {
    inner: Arc<RwLock<TlsBytes>>,
}

impl SharedTlsBytes {
    pub(crate) fn new(bytes: TlsBytes) -> Self {
        Self {
            inner: Arc::new(RwLock::new(bytes)),
        }
    }

    /// Returns a clone of the currently stored TLS bytes.
    ///
    /// Recovers from a poisoned lock by reading through the poison
    /// wrapper, because the locked sections only clone or replace the
    /// whole [`TlsBytes`] value. A poisoned lock therefore still holds
    /// coherent bytes, and panicking here would turn a stale worker
    /// failure into a whole-daemon outage.
    pub(crate) fn snapshot(&self) -> TlsBytes {
        match self.inner.read() {
            Ok(bytes) => bytes.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Atomically replaces the shared bytes with `bytes`. Callers must
    /// only invoke this after successfully validating `bytes`, so that
    /// the store never holds material known to be invalid.
    ///
    /// Recovers from a poisoned lock in the same way as
    /// [`Self::snapshot`]: the whole value is overwritten, so a prior
    /// panic during a read or write cannot leave the store in a
    /// partially updated state.
    pub(crate) fn replace(&self, bytes: TlsBytes) {
        match self.inner.write() {
            Ok(mut current) => *current = bytes,
            Err(poisoned) => *poisoned.into_inner() = bytes,
        }
    }
}

#[allow(clippy::struct_field_names)]
pub(crate) struct Certs {
    pub(crate) certs: Vec<CertificateDer<'static>>,
    pub(crate) key: PrivateKeyDer<'static>,
    pub(crate) ca_certs: RootCertStore,
}

impl Certs {
    pub(crate) fn try_new(cert_pem: &[u8], key_pem: &[u8], ca_certs_pem: &[&[u8]]) -> Result<Self> {
        let certs = Self::to_cert_chain(cert_pem).context("cannot read certificate chain")?;
        let key = Self::to_private_key(key_pem).context("cannot read private key")?;
        let ca_certs = Self::to_ca_certs(ca_certs_pem).context("failed to read CA certificates")?;
        Ok(Self {
            certs,
            key,
            ca_certs,
        })
    }

    pub(crate) fn to_cert_chain(raw: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
        let certs = rustls_pemfile::certs(&mut &*raw)
            .collect::<Result<Vec<_>, _>>()
            .context("cannot parse certificate chain")?;
        ensure!(!certs.is_empty(), "empty certificate chain");
        Ok(certs)
    }

    pub(crate) fn to_private_key(raw: &[u8]) -> Result<PrivateKeyDer<'static>> {
        match rustls_pemfile::read_one(&mut &*raw)
            .context("cannot parse private key")?
            .ok_or_else(|| anyhow!("empty private key"))?
        {
            rustls_pemfile::Item::Pkcs1Key(key) => Ok(key.into()),
            rustls_pemfile::Item::Pkcs8Key(key) => Ok(key.into()),
            _ => Err(anyhow!("unknown private key format")),
        }
    }

    pub(crate) fn to_ca_certs(pem_bundles: &[&[u8]]) -> Result<rustls::RootCertStore> {
        let mut root_store = rustls::RootCertStore::empty();
        for &pem in pem_bundles {
            ensure!(!pem.is_empty(), "empty PEM-encoded certificate");
            let certs: Vec<CertificateDer> = rustls_pemfile::certs(&mut &*pem)
                .collect::<Result<_, _>>()
                .context("invalid PEM-encoded certificate")?;
            ensure!(!certs.is_empty(), "invalid PEM-encoded certificate");

            for cert in certs {
                root_store
                    .add(cert)
                    .context("failed to add CA certificate")?;
            }
        }
        ensure!(!root_store.is_empty(), "empty CA certificate store");
        Ok(root_store)
    }
}

pub(crate) fn config(certs: &Certs) -> Result<Endpoint> {
    let config = client_config(certs)?;

    let mut endpoint = quinn::Endpoint::client((std::net::Ipv6Addr::UNSPECIFIED, 0).into())
        .context("failed to create client endpoint")?;
    endpoint.set_default_client_config(config);

    Ok(endpoint)
}

/// Builds the default TLS crypto profile for connections to our components.
fn default_profile_provider() -> rustls::crypto::CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    provider
        .cipher_suites
        .retain(|suite| suite.version() == &rustls::version::TLS13);
    provider
}

fn tls_client_config(certs: &Certs) -> Result<rustls::ClientConfig> {
    rustls::ClientConfig::builder_with_provider(Arc::new(default_profile_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(certs.ca_certs.clone())
        .with_client_auth_cert(certs.certs.clone(), certs.key.clone_key())
        .context("building Giganto TLS client configuration")
}

fn transport_config() -> TransportConfig {
    let mut congestion = quinn::congestion::CubicConfig::default();
    congestion.initial_window(INITIAL_WINDOW);

    // Allow the larger ML-DSA-87 TLS flights to be reassembled and sent initially.
    let mut transport = TransportConfig::default();
    transport.crypto_buffer_size(CRYPTO_BUFFER_SIZE);
    transport.congestion_controller_factory(Arc::new(congestion));
    transport.keep_alive_interval(Some(KEEP_ALIVE_INTERVAL));
    transport.max_idle_timeout(Some(
        MAX_IDLE_TIMEOUT
            .try_into()
            .expect("the constant is far below the largest idle timeout"),
    ));
    transport
}

/// Builds the QUIC `ClientConfig` from the given certificates without
/// binding a UDP socket. This is useful for validating candidate TLS
/// material (including cert/key match-up) outside of an async runtime.
pub(crate) fn client_config(certs: &Certs) -> Result<ClientConfig> {
    let tls_config = tls_client_config(certs)?;

    let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls_config)?));
    config.transport_config(Arc::new(transport_config()));

    Ok(config)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

    use anyhow::{Context, Result};
    use giganto_client::connection::{client_handshake, server_handshake};
    use quinn::{Endpoint, ServerConfig, crypto::rustls::QuicServerConfig};
    use rcgen::{
        BasicConstraints, Certificate, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose,
        SanType, string::Ia5String,
    };
    use rstest::*;
    use rustls::server::WebPkiClientVerifier;
    use tokio::sync::oneshot;
    use tokio::task::JoinHandle;

    use super::*;
    use crate::subscribe::REQUIRED_GIGANTO_VERSION;

    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    /// Clones a `KeyPair`.
    /// The cloning is intentionally blocked by rcgen, so we implement it for test purpose.
    fn clone_key_pair(key_pair: &KeyPair) -> KeyPair {
        KeyPair::from_pem(&key_pair.serialize_pem()).expect("Assumed to succeed to parse key pair")
    }

    /// A bundle of PEM-encoded TLS certificates and private keys for testing purposes.
    #[derive(Debug)]
    struct TlsBundle {
        fullchain_cert_pem: Vec<u8>,
        key_pem: Vec<u8>,
        ca_cert_pems: Vec<Vec<u8>>,
    }

    impl TlsBundle {
        fn fullchain_cert(&self) -> &[u8] {
            self.fullchain_cert_pem.as_slice()
        }

        fn key(&self) -> &[u8] {
            self.key_pem.as_slice()
        }

        /// Returns the CA certificates as a list of slices.
        ///
        /// Since the underlying storage is `Vec<Vec<u8>>`, the memory layout is not
        /// compatible with `&[&[u8]]` directly. This method constructs a temporary
        /// `Vec<&[u8]>` to bridge that gap.
        ///
        /// **How to use**: Simply borrow it using `&bundle.ca_certs()` when passing to a function
        /// that expects `&[&[u8]]`.
        fn ca_certs(&self) -> Vec<&[u8]> {
            self.ca_cert_pems
                .iter()
                .map(std::vec::Vec::as_slice)
                .collect()
        }
    }

    /// Setup parameters used for generating the Server's endpoint and certificates.
    #[derive(Debug)]
    struct ServerCertsSetup {
        /// The Root CA used to verify client certificates (mTLS).
        /// This creates the trust anchor for the server.
        client_trust_root: Certificate,

        /// The CA certificate used to sign the server's leaf certificate.
        server_issuer_cert: Certificate,

        /// The Private Key of the CA used to sign the server's leaf certificate.
        server_issuer_key: KeyPair,
    }

    fn generate_params(is_ca: bool, cn: &str, sans: &[&str], days_valid: i64) -> CertificateParams {
        let mut params = CertificateParams::default();
        if is_ca {
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        } else {
            params.is_ca = IsCa::NoCa;
            params.key_usages = vec![
                KeyUsagePurpose::DigitalSignature,
                KeyUsagePurpose::KeyEncipherment,
            ];
        }
        params
            .distinguished_name
            .push(DnType::CommonName, cn.to_string());
        params.subject_alt_names = sans
            .iter()
            .map(|san| {
                if let Ok(ip) = san.parse::<IpAddr>() {
                    SanType::IpAddress(ip)
                } else {
                    let dns = Ia5String::try_from(*san)
                        .expect("DNS name must be valid ASCII (Ia5String)");
                    SanType::DnsName(dns)
                }
            })
            .collect();

        if days_valid < 0 {
            let past_end = time::OffsetDateTime::now_utc() - time::Duration::days(1);
            let past_start = past_end - time::Duration::days(-days_valid);
            params.not_before = past_start;
            params.not_after = past_end;
        } else {
            let now = time::OffsetDateTime::now_utc();
            params.not_before = now;
            params.not_after = now + time::Duration::days(days_valid);
        }

        params
    }

    /// Generates key pair and a self-signed CA certificate.
    ///
    /// # Arguments
    /// * `cn` - Common Name
    /// * `sans` - List of Subject Alternative Names (supports both DNS names and IP addresses)
    /// * `days_valid` - Validity period in days. If negative, generates an already expired certificate.
    fn generate_key_pair_and_self_signed_cert(
        cn: &str,
        sans: &[&str],
        days_valid: i64,
    ) -> (Certificate, KeyPair) {
        let key_pair = KeyPair::generate().expect("Failed to generate CA key pair");
        let params = generate_params(true, cn, sans, days_valid);

        let cert = params
            .self_signed(&key_pair)
            .expect("Assumed to succeed to generate self-signed CA certificate");

        (cert, key_pair)
    }

    /// Generates a leaf key pair and a certificate signed by the given issuer certificate and key pair
    fn generate_leaf_key_pair_and_signed_cert_by_issuer(
        cn: &str,
        sans: &[&str],
        days_valid: i64,
        issuer_cert: &Certificate,
        issuer_key: &KeyPair,
    ) -> (Certificate, KeyPair) {
        let key_pair = KeyPair::generate().expect("Failed to generate leaf key pair");
        let params = generate_params(false, cn, sans, days_valid);

        let issuer = rcgen::Issuer::from_ca_cert_pem(&issuer_cert.pem(), issuer_key)
            .expect("Assumed to succeed to create certificate issuer");
        let cert = params
            .signed_by(&key_pair, &issuer)
            .expect("Assumed to succeed to sign leaf certificate");

        (cert, key_pair)
    }

    /// Generates a intermediate key pair and a certificate signed by the given isser certificate and key pair.
    /// The generated certificate is CA, which can sign other certificates.
    fn generate_intermediate_key_pair_and_signed_cert_by_issuer(
        cn: &str,
        sans: &[&str],
        days_valid: i64,
        issuer_cert: &Certificate,
        issuer_key: &KeyPair,
    ) -> (Certificate, KeyPair) {
        let key_pair = KeyPair::generate().expect("Failed to generate leaf key pair");
        let params = generate_params(true, cn, sans, days_valid);

        let issuer = rcgen::Issuer::from_ca_cert_pem(&issuer_cert.pem(), issuer_key)
            .expect("Assumed to succeed to create certificate issuer");
        let cert = params
            .signed_by(&key_pair, &issuer)
            .expect("Assumed to succeed to sign leaf certificate");

        (cert, key_pair)
    }

    fn bundle_pem(pems: &[Vec<u8>]) -> Vec<u8> {
        pems.concat()
    }

    fn bundle<'a>(
        certs_for_fullchain: impl IntoIterator<Item = &'a Certificate>,
        leaf_key_pair: &KeyPair,
        ca_certs: impl IntoIterator<Item = &'a Certificate>,
    ) -> TlsBundle {
        let fullchain_cert_pem = certs_for_fullchain
            .into_iter()
            .flat_map(|cert| cert.pem().into_bytes())
            .collect::<Vec<_>>();
        let key_pem = leaf_key_pair.serialize_pem().into_bytes();
        let ca_cert_pems = ca_certs
            .into_iter()
            .map(|cert| cert.pem().into_bytes())
            .collect::<Vec<_>>();

        TlsBundle {
            fullchain_cert_pem,
            key_pem,
            ca_cert_pems,
        }
    }

    /// Generates a valid server TLS bundle and server address.
    /// The server address is a random port on the local machine.
    /// The server address is matched with the client certificate SANs.
    fn generate_valid_server_tls_bundle_and_server_address(
        cn: &str,
        sans: &[&str],
        days_valid: i64,
        cert_setup: &ServerCertsSetup,
    ) -> (TlsBundle, SocketAddr) {
        let client_trust_root = &cert_setup.client_trust_root;
        let issuer_cert = &cert_setup.server_issuer_cert;
        let issuer_key_pair = &cert_setup.server_issuer_key;

        let (cert, key_pair) = generate_leaf_key_pair_and_signed_cert_by_issuer(
            cn,
            sans,
            days_valid,
            issuer_cert,
            issuer_key_pair,
        );

        let server_bundle = bundle([&cert, issuer_cert], &key_pair, [client_trust_root]);
        let server_addr = format!("{}:0", sans.first().expect("SANs should not be empty"))
            .to_socket_addrs()
            .expect("Assumed to succeed to parse server address")
            .next()
            .expect("First server address");

        (server_bundle, server_addr)
    }

    fn create_client_endpoint(bundle: &TlsBundle) -> Result<Endpoint> {
        let certs = Certs::try_new(bundle.fullchain_cert(), bundle.key(), &bundle.ca_certs())
            .context("Failed to create client certs")?;

        config(&certs).context("Failed to create client endpoint")
    }

    fn create_server_endpoint(cert_setup: &ServerCertsSetup) -> Result<Endpoint> {
        create_server_endpoint_with_provider(
            cert_setup,
            rustls::crypto::aws_lc_rs::default_provider(),
        )
    }

    fn create_server_endpoint_with_provider(
        cert_setup: &ServerCertsSetup,
        provider: rustls::crypto::CryptoProvider,
    ) -> Result<Endpoint> {
        let (server_bundle, server_addr) = generate_valid_server_tls_bundle_and_server_address(
            "localhost",
            &["localhost"],
            365,
            cert_setup,
        );

        let server_ca_certs = Certs::to_ca_certs(&server_bundle.ca_certs())
            .context("Failed to create server CA store")?;
        let server_chain = Certs::to_cert_chain(server_bundle.fullchain_cert())
            .context("Failed to parse server cert chain")?;
        let server_key =
            Certs::to_private_key(server_bundle.key()).context("Failed to parse server key")?;

        let provider = Arc::new(provider);
        let client_cert_verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(server_ca_certs.clone()),
            Arc::clone(&provider),
        )
        .build()
        .context("Failed to build client certificate verifier")?;
        let server_crypto_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(client_cert_verifier)
            .with_single_cert(server_chain, server_key)
            .context("Failed to create server TLS config")?;
        let server_config = ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(server_crypto_config)
                .context("Failed to generate QUIC server config")?,
        ));

        Endpoint::server(server_config, server_addr).context("Failed to create server endpoint")
    }

    async fn handshake(client_bundle: TlsBundle, cert_setup: ServerCertsSetup) -> Result<()> {
        let client_endpoint =
            create_client_endpoint(&client_bundle).context("Failed to create client endpoint")?;
        let server_endpoint =
            create_server_endpoint(&cert_setup).context("Failed to create server endpoint")?;
        let server_local_addr = server_endpoint
            .local_addr()
            .context("Failed to get server local address")?;

        tokio::time::timeout(TEST_TIMEOUT, async move {
            let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
            let server_task: JoinHandle<Result<()>> = tokio::spawn(async move {
                let incoming = server_endpoint
                    .accept()
                    .await
                    .context("Server failed to accept a connection")?;
                let connection = incoming
                    .await
                    .context("Server failed to complete connection")?;
                server_handshake(&connection, REQUIRED_GIGANTO_VERSION)
                    .await
                    .context("Server failed to complete handshake")?;
                let _ = shutdown_rx.await;

                Ok(())
            });

            let connection = client_endpoint
                .connect(server_local_addr, "localhost")
                .context("Failed to create client connection")?
                .await
                .context("Failed to complete client connection")?;

            client_handshake(&connection, REQUIRED_GIGANTO_VERSION)
                .await
                .context("Failed to complete client handshake")?;

            let _ = shutdown_tx.send(());
            server_task
                .await
                .context("Failed to join server task")?
                .context("Server task logic failed")?;
            client_endpoint.close(0u32.into(), &[]);

            Ok::<(), anyhow::Error>(())
        })
        .await
        .context(format!(
            "[TIMEOUT] Test case timed out TEST_TIMEOUT ({TEST_TIMEOUT:?})"
        ))?
        .context("Handshake failed")
    }

    // =========================================================================
    // Test Fixtures: Raw PEMs
    // =========================================================================

    #[fixture]
    fn valid_pem() -> Vec<u8> {
        let (cert, _) = generate_key_pair_and_self_signed_cert("localhost", &["localhost"], 365);
        cert.pem().into_bytes()
    }

    /// An empty PEM file.
    #[fixture]
    fn empty_pem() -> Vec<u8> {
        b"".to_vec()
    }

    /// A PEM file with the wrong format.
    #[fixture]
    fn wrong_format_pem() -> Vec<u8> {
        b"this is not a PEM file at all".to_vec()
    }

    /// An invalid certificate PEM file.
    #[fixture]
    fn invalid_cert_pem() -> Vec<u8> {
        b"-----BEGIN CERTIFICATE-----\nINVALID_BASE64_CERTIFICATE_DATA!!!\n-----END CERTIFICATE-----\n".to_vec()
    }

    /// An invalid private key PEM file.
    #[fixture]
    fn invalid_key_pem() -> Vec<u8> {
        b"-----BEGIN PRIVATE KEY-----\nINVALID_BASE64_PRIVATE_KEY_DATA!!!\n-----END PRIVATE KEY-----\n".to_vec()
    }

    // =========================================================================
    // Test Fixtures: Scenario-based TLS Certificate Bundles
    // =========================================================================

    /// Most-commonly-used valid fullchain certificate bundle.
    #[fixture]
    fn tls_bundle_valid_fullchain() -> (TlsBundle, ServerCertsSetup) {
        let (ca_cert, ca_key_pair) =
            generate_key_pair_and_self_signed_cert("localhost", &["localhost"], 365);
        let (leaf_cert, leaf_key_pair) = generate_leaf_key_pair_and_signed_cert_by_issuer(
            "crusher@localhost",
            &["localhost"],
            365,
            &ca_cert,
            &ca_key_pair,
        );
        let client_bundle = bundle([&leaf_cert, &ca_cert], &leaf_key_pair, [&ca_cert]);
        let cert_setup = ServerCertsSetup {
            client_trust_root: ca_cert.clone(),
            server_issuer_cert: ca_cert.clone(),
            server_issuer_key: ca_key_pair,
        };

        (client_bundle, cert_setup)
    }

    /// A certificate bundle with multiple intermediate certificates.
    ///
    /// ```text
    ///     issues                   issues                   issues
    /// CA --------> Intermediate 2 --------> Intermediate 1 --------> Leaf
    /// ```
    ///
    #[fixture]
    fn tls_bundle_valid_fullchain_multiple_intermediates() -> (TlsBundle, ServerCertsSetup) {
        let (ca_cert, ca_key_pair) = generate_key_pair_and_self_signed_cert("ca", &["ca"], 365);
        let (intermediate_2_cert, intermediate_2_key_pair) =
            generate_intermediate_key_pair_and_signed_cert_by_issuer(
                "intermediate-2",
                &["intermediate-2"],
                365,
                &ca_cert,
                &ca_key_pair,
            );
        let (intermediate_1_cert, intermediate_1_key_pair) =
            generate_intermediate_key_pair_and_signed_cert_by_issuer(
                "intermediate-1",
                &["intermediate-1"],
                365,
                &intermediate_2_cert,
                &intermediate_2_key_pair,
            );
        let (leaf_cert, leaf_key_pair) = generate_leaf_key_pair_and_signed_cert_by_issuer(
            "crusher@localhost",
            &["localhost"],
            365,
            &intermediate_1_cert,
            &intermediate_1_key_pair,
        );
        let client_bundle = bundle(
            [
                &leaf_cert,
                &intermediate_1_cert,
                &intermediate_2_cert,
                &ca_cert,
            ],
            &leaf_key_pair,
            [&ca_cert],
        );
        let cert_setup = ServerCertsSetup {
            client_trust_root: ca_cert.clone(),
            server_issuer_cert: ca_cert.clone(),
            server_issuer_key: ca_key_pair,
        };

        (client_bundle, cert_setup)
    }

    #[fixture]
    fn tls_bundle_valid_fullchain_multiple_leaf_san() -> (TlsBundle, ServerCertsSetup) {
        let (ca_cert, ca_key_pair) =
            generate_key_pair_and_self_signed_cert("localhost", &["localhost"], 365);
        let (leaf_cert, leaf_key_pair) = generate_leaf_key_pair_and_signed_cert_by_issuer(
            "crusher@localhost",
            &["localhost", "127.0.0.1", "::1"],
            365,
            &ca_cert,
            &ca_key_pair,
        );
        let client_bundle = bundle([&leaf_cert, &ca_cert], &leaf_key_pair, [&ca_cert]);
        let cert_setup = ServerCertsSetup {
            client_trust_root: ca_cert.clone(),
            server_issuer_cert: ca_cert.clone(),
            server_issuer_key: ca_key_pair,
        };

        (client_bundle, cert_setup)
    }

    /// A certificate bundle with various leaf Subject Alternative Names.
    ///
    /// Includes:
    /// - DNS name with different case
    /// - Wildcard DNS name
    /// - IPv4 address
    /// - IPv6 address
    /// - Extremely long subdomain name
    #[fixture]
    fn tls_bundle_valid_fullchain_various_leaf_san() -> (TlsBundle, ServerCertsSetup) {
        let (ca_cert, ca_key_pair) =
            generate_key_pair_and_self_signed_cert("example.com", &["example.com"], 365);
        let (leaf_cert, leaf_key_pair) = generate_leaf_key_pair_and_signed_cert_by_issuer(
            "crusher@test.example.com",
            &[
                "ExAmPlE.cOm",
                "*.example.com",
                "10.0.0.1",
                "FE80::1",
                "extremely-long-subdomain-name-for-testing-purpose-abcdef1234567890.example.com",
            ],
            365,
            &ca_cert,
            &ca_key_pair,
        );
        let client_bundle = bundle([&leaf_cert, &ca_cert], &leaf_key_pair, [&ca_cert]);
        let cert_setup = ServerCertsSetup {
            client_trust_root: ca_cert.clone(),
            server_issuer_cert: ca_cert.clone(),
            server_issuer_key: ca_key_pair,
        };

        (client_bundle, cert_setup)
    }

    /// A Bootroot-style certificate bundle with a 3-tier chain:
    /// `leaf <- intermediate <- root`.
    ///
    /// The CA bundle is a **single file** containing both intermediate + root
    /// PEM blocks, matching the Bootroot CA bundle format.
    ///
    /// This fixture is the primary acceptance test for Bootroot path coverage.
    #[fixture]
    fn tls_bundle_bootroot_ca_bundle() -> (TlsBundle, ServerCertsSetup) {
        let (root_cert, root_key_pair) =
            generate_key_pair_and_self_signed_cert("root-ca", &["root-ca"], 365);
        let (intermediate_cert, intermediate_key_pair) =
            generate_intermediate_key_pair_and_signed_cert_by_issuer(
                "intermediate-ca",
                &["intermediate-ca"],
                365,
                &root_cert,
                &root_key_pair,
            );
        let (leaf_cert, leaf_key_pair) = generate_leaf_key_pair_and_signed_cert_by_issuer(
            "crusher@localhost",
            &["localhost"],
            365,
            &intermediate_cert,
            &intermediate_key_pair,
        );

        // CA bundle: intermediate + root in a single PEM file (Bootroot style)
        let ca_bundle_pem = bundle_pem(&[
            intermediate_cert.pem().into_bytes(),
            root_cert.pem().into_bytes(),
        ]);

        let client_bundle = TlsBundle {
            fullchain_cert_pem: bundle_pem(&[
                leaf_cert.pem().into_bytes(),
                intermediate_cert.pem().into_bytes(),
            ]),
            key_pem: leaf_key_pair.serialize_pem().into_bytes(),
            ca_cert_pems: vec![ca_bundle_pem],
        };
        let cert_setup = ServerCertsSetup {
            client_trust_root: root_cert,
            server_issuer_cert: intermediate_cert,
            server_issuer_key: intermediate_key_pair,
        };

        (client_bundle, cert_setup)
    }

    /// A Bootroot-style 3-tier chain with CA certs provided as **separate files**
    /// (split-file format): one file for intermediate, one for root.
    ///
    /// This is a backward-compatibility test, distinct from the Bootroot bundle
    /// acceptance test above.
    #[fixture]
    fn tls_bundle_bootroot_split_ca_files() -> (TlsBundle, ServerCertsSetup) {
        let (root_cert, root_key_pair) =
            generate_key_pair_and_self_signed_cert("root-ca", &["root-ca"], 365);
        let (intermediate_cert, intermediate_key_pair) =
            generate_intermediate_key_pair_and_signed_cert_by_issuer(
                "intermediate-ca",
                &["intermediate-ca"],
                365,
                &root_cert,
                &root_key_pair,
            );
        let (leaf_cert, leaf_key_pair) = generate_leaf_key_pair_and_signed_cert_by_issuer(
            "crusher@localhost",
            &["localhost"],
            365,
            &intermediate_cert,
            &intermediate_key_pair,
        );

        // CA certs as separate files (split-file compatibility)
        let client_bundle = bundle(
            [&leaf_cert, &intermediate_cert],
            &leaf_key_pair,
            [&intermediate_cert, &root_cert],
        );
        let cert_setup = ServerCertsSetup {
            client_trust_root: root_cert,
            server_issuer_cert: intermediate_cert,
            server_issuer_key: intermediate_key_pair,
        };

        (client_bundle, cert_setup)
    }

    /// A Bootroot-style 3-tier chain where the client sends **only the leaf**
    /// in its fullchain (no intermediate) and the CA bundle has only root.
    ///
    /// The server cannot build the full trust chain from leaf to root because
    /// the intermediate is missing from both the client's fullchain and the
    /// server's verification path.
    #[fixture]
    fn tls_bundle_bootroot_missing_intermediate_in_ca() -> (TlsBundle, ServerCertsSetup) {
        let (root_cert, root_key_pair) =
            generate_key_pair_and_self_signed_cert("root-ca", &["root-ca"], 365);
        let (intermediate_cert, intermediate_key_pair) =
            generate_intermediate_key_pair_and_signed_cert_by_issuer(
                "intermediate-ca",
                &["intermediate-ca"],
                365,
                &root_cert,
                &root_key_pair,
            );
        let (leaf_cert, leaf_key_pair) = generate_leaf_key_pair_and_signed_cert_by_issuer(
            "crusher@localhost",
            &["localhost"],
            365,
            &intermediate_cert,
            &intermediate_key_pair,
        );

        // Fullchain: leaf only (no intermediate), CA bundle: root only
        let client_bundle = TlsBundle {
            fullchain_cert_pem: leaf_cert.pem().into_bytes(),
            key_pem: leaf_key_pair.serialize_pem().into_bytes(),
            ca_cert_pems: vec![root_cert.pem().into_bytes()],
        };
        let cert_setup = ServerCertsSetup {
            client_trust_root: root_cert,
            server_issuer_cert: intermediate_cert,
            server_issuer_key: intermediate_key_pair,
        };

        (client_bundle, cert_setup)
    }

    #[fixture]
    fn tls_bundle_valid_fullchain_different_ca_certs() -> (TlsBundle, ServerCertsSetup) {
        let (ca_cert, ca_key_pair) =
            generate_key_pair_and_self_signed_cert("localhost", &["localhost"], 365);
        let (leaf_cert, leaf_key_pair) = generate_leaf_key_pair_and_signed_cert_by_issuer(
            "crusher@localhost",
            &["localhost"],
            365,
            &ca_cert,
            &ca_key_pair,
        );

        let (other_ca_cert_1, other_ca_key_pair_1) =
            generate_key_pair_and_self_signed_cert("test1", &["127.0.0.1"], 365);
        let (other_ca_cert_2, _) = generate_key_pair_and_self_signed_cert("test2", &["::1"], 365);
        let (other_ca_cert_3, _) =
            generate_key_pair_and_self_signed_cert("test3", &["localhost"], 365);
        let client_bundle = bundle(
            [&leaf_cert, &ca_cert],
            &leaf_key_pair,
            [&other_ca_cert_1, &other_ca_cert_2, &other_ca_cert_3],
        );
        let cert_setup = ServerCertsSetup {
            client_trust_root: ca_cert.clone(),
            server_issuer_cert: other_ca_cert_1.clone(),
            server_issuer_key: other_ca_key_pair_1,
        };

        (client_bundle, cert_setup)
    }

    #[fixture]
    fn tls_bundle_valid_fullchain_short_valid_days() -> (TlsBundle, ServerCertsSetup) {
        let (ca_cert, ca_key_pair) =
            generate_key_pair_and_self_signed_cert("localhost", &["localhost"], 1);
        let (leaf_cert, leaf_key_pair) = generate_leaf_key_pair_and_signed_cert_by_issuer(
            "crusher@localhost",
            &["localhost"],
            1,
            &ca_cert,
            &ca_key_pair,
        );
        let client_bundle = bundle([&leaf_cert, &ca_cert], &leaf_key_pair, [&ca_cert]);
        let cert_setup = ServerCertsSetup {
            client_trust_root: ca_cert.clone(),
            server_issuer_cert: ca_cert.clone(),
            server_issuer_key: ca_key_pair,
        };

        (client_bundle, cert_setup)
    }

    #[fixture]
    fn tls_bundle_expired_leaf_cert() -> (TlsBundle, ServerCertsSetup) {
        let (ca_cert, ca_key_pair) =
            generate_key_pair_and_self_signed_cert("localhost", &["localhost"], 365);
        let (leaf_cert, leaf_key_pair) = generate_leaf_key_pair_and_signed_cert_by_issuer(
            "crusher@localhost",
            &["localhost"],
            -20,
            &ca_cert,
            &ca_key_pair,
        );
        let client_bundle = bundle([&leaf_cert, &ca_cert], &leaf_key_pair, [&ca_cert]);
        let cert_setup = ServerCertsSetup {
            client_trust_root: ca_cert.clone(),
            server_issuer_cert: ca_cert.clone(),
            server_issuer_key: ca_key_pair,
        };

        (client_bundle, cert_setup)
    }

    #[fixture]
    fn tls_bundle_invalid_leaf_cert() -> (TlsBundle, ServerCertsSetup) {
        let (ca_cert, ca_key_pair) =
            generate_key_pair_and_self_signed_cert("localhost", &["localhost"], 365);
        let (_, leaf_key_pair) = generate_leaf_key_pair_and_signed_cert_by_issuer(
            "crusher@localhost",
            &["localhost"],
            365,
            &ca_cert,
            &ca_key_pair,
        );
        let first_ca_key_pair = clone_key_pair(&ca_key_pair);
        let client_bundle = TlsBundle {
            fullchain_cert_pem: invalid_cert_pem(),
            key_pem: leaf_key_pair.serialize_pem().into_bytes(),
            ca_cert_pems: vec![ca_cert.pem().into_bytes()],
        };
        let cert_setup = ServerCertsSetup {
            client_trust_root: ca_cert.clone(),
            server_issuer_cert: ca_cert.clone(),
            server_issuer_key: first_ca_key_pair,
        };

        (client_bundle, cert_setup)
    }

    #[fixture]
    fn tls_bundle_empty_ca_certs() -> (TlsBundle, ServerCertsSetup) {
        let (ca_cert, ca_key_pair) =
            generate_key_pair_and_self_signed_cert("localhost", &["localhost"], 365);
        let (leaf_cert, leaf_key_pair) = generate_leaf_key_pair_and_signed_cert_by_issuer(
            "crusher@localhost",
            &["localhost"],
            365,
            &ca_cert,
            &ca_key_pair,
        );
        let client_bundle = bundle([&leaf_cert, &ca_cert], &leaf_key_pair, []);
        let cert_setup = ServerCertsSetup {
            client_trust_root: ca_cert.clone(),
            server_issuer_cert: ca_cert.clone(),
            server_issuer_key: ca_key_pair,
        };

        (client_bundle, cert_setup)
    }

    #[fixture]
    fn tls_bundle_wrong_chain_order() -> (TlsBundle, ServerCertsSetup) {
        let (ca_cert, ca_key_pair) = generate_key_pair_and_self_signed_cert("ca", &["ca"], 365);
        let (leaf_cert, leaf_key_pair) = generate_leaf_key_pair_and_signed_cert_by_issuer(
            "crusher@localhost",
            &["localhost"],
            365,
            &ca_cert,
            &ca_key_pair,
        );
        let client_bundle = bundle([&ca_cert, &leaf_cert], &leaf_key_pair, [&ca_cert]);
        let cert_setup = ServerCertsSetup {
            client_trust_root: ca_cert.clone(),
            server_issuer_cert: ca_cert.clone(),
            server_issuer_key: ca_key_pair,
        };

        (client_bundle, cert_setup)
    }

    #[fixture]
    fn tls_bundle_leaf_key_not_matching_cert() -> (TlsBundle, ServerCertsSetup) {
        let (ca_cert, ca_key_pair) = generate_key_pair_and_self_signed_cert("ca", &["ca"], 365);
        let (leaf_cert, _) = generate_leaf_key_pair_and_signed_cert_by_issuer(
            "crusher@localhost",
            &["localhost"],
            365,
            &ca_cert,
            &ca_key_pair,
        );
        let unrelated_leaf_key_pair =
            KeyPair::generate().expect("Assumed to succeed to generate key pair");
        let client_bundle = bundle([&leaf_cert, &ca_cert], &unrelated_leaf_key_pair, [&ca_cert]);
        let cert_setup = ServerCertsSetup {
            client_trust_root: ca_cert.clone(),
            server_issuer_cert: ca_cert.clone(),
            server_issuer_key: ca_key_pair,
        };

        (client_bundle, cert_setup)
    }

    // =========================================================================
    // Certificate Chain Parsing Tests
    // =========================================================================

    #[rstest]
    #[case::basic(tls_bundle_valid_fullchain().0.fullchain_cert_pem, 2)]
    #[case::intermediates(tls_bundle_valid_fullchain_multiple_intermediates().0.fullchain_cert_pem, 4)]
    #[case::multi_san(tls_bundle_valid_fullchain_multiple_leaf_san().0.fullchain_cert_pem, 2)]
    #[case::various_san(tls_bundle_valid_fullchain_various_leaf_san().0.fullchain_cert_pem, 2)]
    #[case::diff_ca(tls_bundle_valid_fullchain_different_ca_certs().0.fullchain_cert_pem, 2)]
    #[case::short_days(tls_bundle_valid_fullchain_short_valid_days().0.fullchain_cert_pem, 2)]
    #[case::bootroot_bundle(tls_bundle_bootroot_ca_bundle().0.fullchain_cert_pem, 2)]
    #[case::bootroot_split(tls_bundle_bootroot_split_ca_files().0.fullchain_cert_pem, 2)]
    fn to_cert_chain_success(#[case] fullchain_cert_pem: Vec<u8>, #[case] expected_len: usize) {
        let certs =
            Certs::to_cert_chain(&fullchain_cert_pem).expect("Should parse test certificate");

        assert_eq!(certs.len(), expected_len);
    }

    #[rstest]
    #[case::bad_cert(invalid_cert_pem(), "cannot parse certificate chain")]
    #[case::bad_leaf(tls_bundle_invalid_leaf_cert().0.fullchain_cert_pem, "cannot parse certificate chain")]
    #[case::empty(empty_pem(), "empty certificate chain")]
    #[case::wrong_pem(wrong_format_pem(), "empty certificate chain")]
    fn to_cert_chain_failure(
        #[case] invalid_cert_pem: Vec<u8>,
        #[case] part_of_error_message: &str,
    ) {
        let result = Certs::to_cert_chain(&invalid_cert_pem);
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains(part_of_error_message),
            "Error message should contain '{part_of_error_message}': {err_msg}"
        );
    }

    // =========================================================================
    // Private Key Parsing Tests
    // =========================================================================

    #[rstest]
    #[case::basic(tls_bundle_valid_fullchain().0.key_pem)]
    #[case::intermediates(tls_bundle_valid_fullchain_multiple_intermediates().0.key_pem)]
    #[case::multi_san(tls_bundle_valid_fullchain_multiple_leaf_san().0.key_pem)]
    #[case::various_san(tls_bundle_valid_fullchain_various_leaf_san().0.key_pem)]
    #[case::diff_ca(tls_bundle_valid_fullchain_different_ca_certs().0.key_pem)]
    #[case::short_days(tls_bundle_valid_fullchain_short_valid_days().0.key_pem)]
    #[case::bootroot_bundle(tls_bundle_bootroot_ca_bundle().0.key_pem)]
    #[case::bootroot_split(tls_bundle_bootroot_split_ca_files().0.key_pem)]
    fn to_private_key_success(#[case] key_pem: Vec<u8>) {
        let key = Certs::to_private_key(&key_pem).expect("Should parse test private key");
        assert!(
            matches!(key, PrivateKeyDer::Pkcs1(_) | PrivateKeyDer::Pkcs8(_)),
            "Key should be PKCS1 or PKCS8 format"
        );
    }

    #[rstest]
    #[case::empty(empty_pem(), "empty private key")]
    #[case::bad_key(invalid_key_pem(), "cannot parse private key")]
    fn to_private_key_failure(#[case] invalid_pem: Vec<u8>, #[case] part_of_error_message: &str) {
        let result = Certs::to_private_key(&invalid_pem);
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains(part_of_error_message),
            "Error message should contain '{part_of_error_message}': {err_msg}"
        );
    }

    // =========================================================================
    // CA Certificate Parsing Tests
    // =========================================================================
    #[rstest]
    #[case::single_valid_pem(vec![valid_pem()], 1)]
    #[case::single_pem_bundle_with_two_valid_certs(vec![bundle_pem(&[valid_pem(), valid_pem()])], 2)]
    #[case::single_pem_bundle_ignores_invalid_part(vec![bundle_pem(&[valid_pem(), wrong_format_pem(), valid_pem()])], 1)]
    #[case::basic(tls_bundle_valid_fullchain().0.ca_cert_pems, 1)]
    #[case::intermediates(tls_bundle_valid_fullchain_multiple_intermediates().0.ca_cert_pems, 1)]
    #[case::multi_san(tls_bundle_valid_fullchain_multiple_leaf_san().0.ca_cert_pems, 1)]
    #[case::various_san(tls_bundle_valid_fullchain_various_leaf_san().0.ca_cert_pems, 1)]
    #[case::diff_ca(tls_bundle_valid_fullchain_different_ca_certs().0.ca_cert_pems, 3)]
    #[case::short_days(tls_bundle_valid_fullchain_short_valid_days().0.ca_cert_pems, 1)]
    #[case::bootroot_bundle(tls_bundle_bootroot_ca_bundle().0.ca_cert_pems, 2)]
    #[case::bootroot_split(tls_bundle_bootroot_split_ca_files().0.ca_cert_pems, 2)]
    fn to_ca_certs_success(#[case] ca_certs_pem: Vec<Vec<u8>>, #[case] expected_len: usize) {
        let root_store = Certs::to_ca_certs(
            &ca_certs_pem
                .iter()
                .map(std::vec::Vec::as_slice)
                .collect::<Vec<_>>(),
        )
        .expect("Should parse CA certificate");

        assert_eq!(root_store.len(), expected_len);
    }

    #[rstest]
    #[case::empty_list(vec![], "empty")]
    #[case::empty_pem(vec![empty_pem()], "empty")]
    #[case::wrong_pem(vec![wrong_format_pem()], "invalid")]
    #[case::bad_cert(vec![invalid_cert_pem()], "invalid")]
    #[case::multiple_pems_contain_empty({
        let mut multiple_pems = tls_bundle_valid_fullchain().0.ca_cert_pems;
        multiple_pems.push(empty_pem());
        multiple_pems
    },"empty")]
    #[case::multiple_pems_contain_wrong_format({
        let mut multiple_pems = tls_bundle_valid_fullchain().0.ca_cert_pems;
        multiple_pems.push(wrong_format_pem());
        multiple_pems
    }, "invalid")]
    fn to_ca_certs_failure(
        #[case] ca_certs_pem: Vec<Vec<u8>>,
        #[case] part_of_error_message: &str,
    ) {
        let result = Certs::to_ca_certs(
            &ca_certs_pem
                .iter()
                .map(std::vec::Vec::as_slice)
                .collect::<Vec<_>>(),
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains(part_of_error_message),
            "Error message should contain '{part_of_error_message}': {err_msg}"
        );
    }

    // =========================================================================
    // Certs::try_new Error Path Tests
    // =========================================================================

    #[rstest]
    #[case::basic(tls_bundle_valid_fullchain(), 2, 1)]
    #[case::intermediates(tls_bundle_valid_fullchain_multiple_intermediates(), 4, 1)]
    #[case::multi_san(tls_bundle_valid_fullchain_multiple_leaf_san(), 2, 1)]
    #[case::various_san(tls_bundle_valid_fullchain_various_leaf_san(), 2, 1)]
    #[case::diff_ca(tls_bundle_valid_fullchain_different_ca_certs(), 2, 3)]
    #[case::short_days(tls_bundle_valid_fullchain_short_valid_days(), 2, 1)]
    #[case::bootroot_bundle(tls_bundle_bootroot_ca_bundle(), 2, 2)]
    #[case::bootroot_split(tls_bundle_bootroot_split_ca_files(), 2, 2)]
    fn try_new_success(
        #[case] (tls_bundle, _): (TlsBundle, ServerCertsSetup),
        #[case] expected_certs_len: usize,
        #[case] expected_ca_certs_len: usize,
    ) {
        let certs = Certs::try_new(
            tls_bundle.fullchain_cert(),
            tls_bundle.key(),
            &tls_bundle.ca_certs(),
        )
        .expect("Should succeed for this case");

        assert_eq!(certs.certs.len(), expected_certs_len);
        assert_eq!(certs.ca_certs.len(), expected_ca_certs_len);
    }

    #[rstest]
    #[case::bad_leaf(tls_bundle_invalid_leaf_cert())]
    fn try_new_failure(#[case] (tls_bundle, _): (TlsBundle, ServerCertsSetup)) {
        let result = Certs::try_new(
            tls_bundle.fullchain_cert(),
            tls_bundle.key(),
            &tls_bundle.ca_certs(),
        );
        assert!(result.is_err());
    }

    // =========================================================================
    // QUIC Endpoint Configuration Tests
    // =========================================================================

    #[tokio::test]
    #[rstest]
    #[case::basic(tls_bundle_valid_fullchain())]
    #[case::intermediates(tls_bundle_valid_fullchain_multiple_intermediates())]
    #[case::multi_san(tls_bundle_valid_fullchain_multiple_leaf_san())]
    #[case::various_san(tls_bundle_valid_fullchain_various_leaf_san())]
    #[case::diff_ca(tls_bundle_valid_fullchain_different_ca_certs())]
    #[case::short_days(tls_bundle_valid_fullchain_short_valid_days())]
    #[case::bootroot_bundle(tls_bundle_bootroot_ca_bundle())]
    #[case::bootroot_split(tls_bundle_bootroot_split_ca_files())]
    async fn config_creates_endpoint_success(
        #[case] (tls_bundle, _): (TlsBundle, ServerCertsSetup),
    ) {
        let certs = Certs::try_new(
            tls_bundle.fullchain_cert(),
            tls_bundle.key(),
            &tls_bundle.ca_certs(),
        )
        .expect("Should succeed for this case");
        let endpoint = config(&certs).expect("Endpoint should be created successfully");
        let local_addr = endpoint
            .local_addr()
            .expect("Endpoint should have local address");
        assert!(local_addr.port() > 0, "Endpoint should be bound to a port");
    }

    #[test]
    fn giganto_tls_config_uses_default_profile() {
        const SUPPORTED_VERSIONS: u16 = 43;

        let (bundle, _) = tls_bundle_valid_fullchain();
        let certs =
            Certs::try_new(bundle.fullchain_cert(), bundle.key(), &bundle.ca_certs()).unwrap();
        let config = tls_client_config(&certs).unwrap();
        let provider = config.crypto_provider();
        assert_eq!(
            provider
                .kx_groups
                .iter()
                .map(|group| group.name())
                .collect::<Vec<_>>(),
            [rustls::NamedGroup::X25519MLKEM768]
        );
        let stock = rustls::crypto::aws_lc_rs::default_provider();
        let expected_suites = stock
            .cipher_suites
            .iter()
            .filter(|suite| suite.version() == &rustls::version::TLS13)
            .map(rustls::SupportedCipherSuite::suite)
            .collect::<Vec<_>>();
        assert!(expected_suites.contains(&rustls::CipherSuite::TLS13_AES_128_GCM_SHA256));
        assert!(
            provider
                .cipher_suites
                .iter()
                .all(|suite| suite.version() == &rustls::version::TLS13)
        );
        assert_eq!(
            provider
                .cipher_suites
                .iter()
                .map(rustls::SupportedCipherSuite::suite)
                .collect::<Vec<_>>(),
            expected_suites
        );

        // Inspect the configured versions over TLS: QUIC independently forbids TLS 1.2.
        let mut connection =
            rustls::ClientConnection::new(Arc::new(config), "localhost".try_into().unwrap())
                .unwrap();
        let mut hello = Vec::new();
        connection.write_tls(&mut hello).unwrap();
        // Skip the TLS record header, handshake header, legacy version, and random.
        let mut payload = hello.get(5 + 4 + 2 + 32..).unwrap();
        take_tls_vector(&mut payload, 1); // legacy_session_id
        take_tls_vector(&mut payload, 2); // cipher_suites
        take_tls_vector(&mut payload, 1); // legacy_compression_methods
        let mut extensions = take_tls_vector(&mut payload, 2);
        assert_eq!(payload, b"");
        let mut offered_versions = None;
        while !extensions.is_empty() {
            let (kind, remaining) = extensions.split_at(2);
            extensions = remaining;
            let value = take_tls_vector(&mut extensions, 2);
            if kind == SUPPORTED_VERSIONS.to_be_bytes() {
                assert!(offered_versions.replace(value).is_none());
            }
        }
        assert_eq!(offered_versions, Some([2, 3, 4].as_slice())); // TLS 1.3 only
    }

    fn take_tls_vector<'a>(input: &mut &'a [u8], length_bytes: usize) -> &'a [u8] {
        let (length, remaining) = input.split_at(length_bytes);
        let length = length
            .iter()
            .fold(0, |n, byte| n * 256 + usize::from(*byte));
        let (value, remaining) = remaining.split_at(length);
        *input = remaining;
        value
    }

    #[tokio::test]
    #[rstest]
    #[case::hybrid(rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768, true)]
    #[case::classical(rustls::crypto::aws_lc_rs::kx_group::X25519, false)]
    async fn giganto_handshake_requires_hybrid_key_exchange(
        #[case] group: &'static dyn rustls::crypto::SupportedKxGroup,
        #[case] should_succeed: bool,
    ) {
        let (bundle, setup) = tls_bundle_valid_fullchain();
        let client = create_client_endpoint(&bundle).unwrap();
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![group];
        let server = create_server_endpoint_with_provider(&setup, provider).unwrap();
        let connecting = client
            .connect(server.local_addr().unwrap(), "localhost")
            .unwrap();
        let (client_result, server_result) = tokio::time::timeout(TEST_TIMEOUT, async {
            tokio::join!(connecting, async { server.accept().await.unwrap().await })
        })
        .await
        .expect("both sides must complete or reject the QUIC handshake");
        if should_succeed {
            let client_connection = client_result.expect("the hybrid-only server must connect");
            let _server_connection = server_result.expect("the hybrid-only server must accept");
            client_connection.close(0u32.into(), &[]);
        } else {
            let Err(quinn::ConnectionError::ConnectionClosed(client_error)) = client_result else {
                panic!("the classical-only server must reject the handshake: {client_result:?}");
            };
            let Err(quinn::ConnectionError::TransportError(server_error)) = server_result else {
                panic!("the server must report incompatible key exchange: {server_result:?}");
            };
            let handshake_failure = quinn::TransportErrorCode::crypto(u8::from(
                rustls::AlertDescription::HandshakeFailure,
            ));
            assert_eq!(client_error.error_code, handshake_failure);
            assert_eq!(server_error.code, handshake_failure);
            assert!(
                server_error.reason.contains("NoKxGroupsInCommon"),
                "{server_error}"
            );
        }
        client.close(0u32.into(), &[]);
        server.close(0u32.into(), &[]);
        tokio::join!(client.wait_idle(), server.wait_idle());
    }

    #[test]
    fn quic_transport_settings() {
        let (bundle, _) = tls_bundle_valid_fullchain();
        let certs = Certs::try_new(bundle.fullchain_cert(), bundle.key(), &bundle.ca_certs())
            .expect("valid test PEM material");
        for debug in [
            format!("{:?}", transport_config()),
            format!(
                "{:?}",
                client_config(&certs).expect("valid client configuration")
            ),
        ] {
            assert!(debug.contains("crypto_buffer_size: 65536,"), "{debug}");
            assert!(debug.contains("keep_alive_interval: Some(5s)"), "{debug}");
            assert!(debug.contains("max_idle_timeout: Some(30000)"), "{debug}");
            assert_eq!(PEER_LOSS_TIMEOUT, Duration::from_secs(5 + 30));
        }
    }

    fn tls_bundle_with_algorithm(algorithm: &'static rcgen::SignatureAlgorithm) -> TlsBundle {
        let root_key = KeyPair::generate_for(algorithm).expect("generate root key");
        let root = generate_params(true, "root", &[], 365)
            .self_signed(&root_key)
            .expect("sign root certificate");
        let root_issuer =
            rcgen::Issuer::from_ca_cert_pem(&root.pem(), &root_key).expect("parse root issuer");
        let intermediate_key = KeyPair::generate_for(algorithm).expect("generate intermediate key");
        let intermediate = generate_params(true, "intermediate", &[], 365)
            .signed_by(&intermediate_key, &root_issuer)
            .expect("sign intermediate certificate");
        let issuer = rcgen::Issuer::from_ca_cert_pem(&intermediate.pem(), &intermediate_key)
            .expect("parse intermediate issuer");
        let leaf_key = KeyPair::generate_for(algorithm).expect("generate leaf key");
        let leaf = generate_params(false, "localhost", &["localhost"], 365)
            .signed_by(&leaf_key, &issuer)
            .expect("sign leaf certificate");
        bundle([&leaf, &intermediate], &leaf_key, [&root])
    }

    #[tokio::test]
    #[rstest]
    #[case::ml_dsa_87(&rcgen::PKCS_ML_DSA_87)]
    #[case::ecdsa(&rcgen::PKCS_ECDSA_P256_SHA256)]
    async fn configured_endpoint_establishes_mtls(
        #[case] algorithm: &'static rcgen::SignatureAlgorithm,
    ) {
        let bundle = tls_bundle_with_algorithm(algorithm);
        assert!(bundle.key().starts_with(b"-----BEGIN PRIVATE KEY-----"));
        let certs = Certs::try_new(bundle.fullchain_cert(), bundle.key(), &bundle.ca_certs())
            .expect("parse chain and PKCS#8 key from PEM");
        let client = config(&certs).expect("create production client endpoint");
        let provider = Arc::new(default_profile_provider());
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(certs.ca_certs.clone()),
            Arc::clone(&provider),
        )
        .build()
        .expect("build mandatory client certificate verifier");
        let tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("enable TLS 1.3")
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs.certs.clone(), certs.key.clone_key())
            .expect("configure server chain and key");
        let mut server_config = ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(tls).expect("configure QUIC TLS"),
        ));
        server_config.transport_config(Arc::new(transport_config()));
        let server = Endpoint::server(server_config, "[::1]:0".parse().expect("loopback address"))
            .expect("bind test server");
        let connecting = client
            .connect(server.local_addr().expect("server address"), "localhost")
            .expect("start connection");
        let (client_result, server_result) = tokio::time::timeout(TEST_TIMEOUT, async {
            tokio::join!(connecting, async {
                server.accept().await.expect("incoming connection").await
            })
        })
        .await
        .expect("mTLS handshake must finish within the timeout");
        let client_connection = client_result.expect("client completes mTLS");
        let server_connection = server_result.expect("server authenticates client certificate");
        for connection in [&client_connection, &server_connection] {
            let controller = connection.congestion_state();
            assert_eq!(controller.initial_window(), 32_000);
            assert!(controller.into_any().is::<quinn::congestion::Cubic>());
            let chain = connection
                .peer_identity()
                .expect("authenticated peer certificate")
                .downcast::<Vec<CertificateDer<'static>>>()
                .expect("rustls peer certificate chain");
            assert_eq!(*chain, certs.certs);
        }
        client.close(0u32.into(), &[]);
        server.close(0u32.into(), &[]);
        tokio::join!(client.wait_idle(), server.wait_idle());
    }

    // =========================================================================
    // Handshake Tests
    // =========================================================================
    #[tokio::test]
    #[rstest]
    #[case::basic(tls_bundle_valid_fullchain())]
    #[case::intermediates(tls_bundle_valid_fullchain_multiple_intermediates())]
    #[case::multi_san(tls_bundle_valid_fullchain_multiple_leaf_san())]
    #[case::various_san(tls_bundle_valid_fullchain_various_leaf_san())]
    #[case::diff_ca(tls_bundle_valid_fullchain_different_ca_certs())]
    #[case::short_days(tls_bundle_valid_fullchain_short_valid_days())]
    #[case::bootroot_bundle(tls_bundle_bootroot_ca_bundle())]
    #[case::bootroot_split(tls_bundle_bootroot_split_ca_files())]
    async fn handshake_success(#[case] (client_bundle, cert_setup): (TlsBundle, ServerCertsSetup)) {
        let result = handshake(client_bundle, cert_setup).await;
        assert!(result.is_ok(), "Handshake result should be successful");
    }

    #[tokio::test]
    #[rstest]
    #[case::expired(tls_bundle_expired_leaf_cert())]
    #[case::bad_leaf(tls_bundle_invalid_leaf_cert())]
    #[case::empty_ca(tls_bundle_empty_ca_certs())]
    #[case::wrong_order(tls_bundle_wrong_chain_order())]
    #[case::key_mismatch(tls_bundle_leaf_key_not_matching_cert())]
    #[case::bootroot_leaf_only_vs_root(tls_bundle_bootroot_missing_intermediate_in_ca())]
    async fn handshake_failure(#[case] (client_bundle, cert_setup): (TlsBundle, ServerCertsSetup)) {
        let result = handshake(client_bundle, cert_setup).await;
        assert!(result.is_err(), "Handshake result should be an error");
    }

    // =========================================================================
    // Bootroot Acceptance Tests
    //
    // These tests verify Bootroot-style CA bundle handling: a single file
    // containing intermediate + root PEM blocks. They are designed to catch
    // regressions to first-PEM-only parsing.
    // =========================================================================

    /// Acceptance test: a single CA bundle file with intermediate + root must
    /// produce exactly 2 CA certificates. A first-PEM-only parser would yield
    /// only 1, causing this test to fail.
    #[test]
    fn bootroot_ca_bundle_loads_all_pem_blocks() {
        let (bundle, _) = tls_bundle_bootroot_ca_bundle();

        // The CA bundle is a single file; verify exactly 1 entry in the list
        assert_eq!(
            bundle.ca_cert_pems.len(),
            1,
            "Bootroot CA bundle should be a single file"
        );

        let root_store =
            Certs::to_ca_certs(&bundle.ca_certs()).expect("Should parse Bootroot CA bundle");

        // This is the key assertion: must be 2 (intermediate + root), not 1
        assert_eq!(
            root_store.len(),
            2,
            "Bootroot CA bundle must contain both intermediate and root; \
             a first-PEM-only parser would return 1"
        );
    }

    /// Acceptance test: the full Bootroot chain (leaf <- intermediate <- root)
    /// with a combined CA bundle must complete a TLS handshake successfully.
    #[tokio::test]
    async fn bootroot_ca_bundle_handshake_succeeds() {
        let (client_bundle, cert_setup) = tls_bundle_bootroot_ca_bundle();
        let result = handshake(client_bundle, cert_setup).await;
        assert!(
            result.is_ok(),
            "Bootroot CA bundle handshake should succeed: {result:?}"
        );
    }

    /// Negative test: the client presents only the leaf certificate (no
    /// intermediate) while the verifier trusts only the root. The handshake
    /// must fail because the verifier cannot build a path from leaf to root
    /// without the intermediate.
    #[tokio::test]
    async fn bootroot_leaf_only_fails_when_verifier_trusts_root() {
        let (client_bundle, cert_setup) = tls_bundle_bootroot_missing_intermediate_in_ca();
        let result = handshake(client_bundle, cert_setup).await;
        assert!(
            result.is_err(),
            "Handshake should fail when client presents leaf-only and verifier trusts only root"
        );
    }

    // =========================================================================
    // Disk-based Integration Tests
    //
    // These tests exercise the runtime loading path by writing PEM fixtures
    // to disk and reading them back through the same code paths used by main().
    // =========================================================================

    /// Integration test: write Bootroot-style cert/key/CA bundle to temp files,
    /// read them back via `fs::read`, and construct `Certs` through the same
    /// path used by the application entrypoint.
    #[test]
    fn bootroot_disk_round_trip_ca_bundle() {
        let (bundle, _) = tls_bundle_bootroot_ca_bundle();
        let dir = tempfile::tempdir().expect("Should create temp dir");

        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        let ca_bundle_path = dir.path().join("ca_bundle.pem");

        std::fs::write(&cert_path, bundle.fullchain_cert()).expect("write cert");
        std::fs::write(&key_path, bundle.key()).expect("write key");
        std::fs::write(&ca_bundle_path, &bundle.ca_cert_pems[0]).expect("write CA bundle");

        // Read back from disk (same as main.rs entrypoint)
        let cert_pem = std::fs::read(&cert_path).expect("read cert");
        let key_pem = std::fs::read(&key_path).expect("read key");
        let ca_pem = std::fs::read(&ca_bundle_path).expect("read CA bundle");
        let ca_slices: Vec<&[u8]> = vec![ca_pem.as_slice()];

        let certs = Certs::try_new(&cert_pem, &key_pem, &ca_slices)
            .expect("Should parse Bootroot certs from disk");

        assert_eq!(certs.certs.len(), 2, "leaf + intermediate in cert chain");
        assert_eq!(certs.ca_certs.len(), 2, "intermediate + root in CA store");
    }

    /// Integration test: write split CA files to disk and read them back.
    #[test]
    fn bootroot_disk_round_trip_split_ca_files() {
        let (bundle, _) = tls_bundle_bootroot_split_ca_files();
        let dir = tempfile::tempdir().expect("Should create temp dir");

        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");

        std::fs::write(&cert_path, bundle.fullchain_cert()).expect("write cert");
        std::fs::write(&key_path, bundle.key()).expect("write key");

        // Write each CA cert to a separate file (split-file format)
        let mut ca_paths = Vec::new();
        for (i, ca_pem) in bundle.ca_cert_pems.iter().enumerate() {
            let path = dir.path().join(format!("ca_{i}.pem"));
            std::fs::write(&path, ca_pem).expect("write CA cert");
            ca_paths.push(path);
        }

        // Read back from disk
        let cert_pem = std::fs::read(&cert_path).expect("read cert");
        let key_pem = std::fs::read(&key_path).expect("read key");
        let ca_pems: Vec<Vec<u8>> = ca_paths
            .iter()
            .map(|p| std::fs::read(p).expect("read CA cert"))
            .collect();
        let ca_slices: Vec<&[u8]> = ca_pems.iter().map(Vec::as_slice).collect();

        let certs = Certs::try_new(&cert_pem, &key_pem, &ca_slices)
            .expect("Should parse split CA certs from disk");

        assert_eq!(certs.certs.len(), 2, "leaf + intermediate in cert chain");
        assert_eq!(certs.ca_certs.len(), 2, "two separate CA certs loaded");
    }

    // =========================================================================
    // SharedTlsBytes Tests
    // =========================================================================

    #[test]
    fn shared_tls_bytes_snapshot_returns_current_bytes() {
        let initial = TlsBytes::new(vec![1, 2, 3], vec![4, 5, 6], vec![vec![7, 8, 9]]);
        let shared = SharedTlsBytes::new(initial.clone());

        let snap = shared.snapshot();
        assert_eq!(snap, initial);
    }

    #[test]
    fn shared_tls_bytes_replace_updates_snapshot_for_all_clones() {
        let original = TlsBytes::new(vec![0xA], vec![0xB], vec![vec![0xC]]);
        let shared = SharedTlsBytes::new(original.clone());
        let reader = shared.clone();

        // Both clones observe the initial bytes.
        assert_eq!(shared.snapshot(), original);
        assert_eq!(reader.snapshot(), original);

        // A swap on one handle is visible via the other handle too, so a
        // reload performed by main() reaches the request client's
        // reconnect path without further plumbing.
        let rotated = TlsBytes::new(vec![0x1A], vec![0x1B], vec![vec![0x1C, 0x2C]]);
        shared.replace(rotated.clone());

        assert_eq!(shared.snapshot(), rotated);
        assert_eq!(reader.snapshot(), rotated);
    }
}
