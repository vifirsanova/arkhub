//! WebTunnel WSS client backend.
//!
//! Only `wss://` URLs from signed config are accepted. CA verification uses
//! tokio-tungstenite's rustls/webpki-roots default connector. `tls_verify=false`
//! builds an explicitly dangerous no-certificate-verification connector and is
//! documented as a manual/demo-only mode.

use crate::{
    config::TransportConfig,
    transport::{PeerId, Stream, Transport, TransportError, TransportType, WsStream},
    vpn,
};
use async_trait::async_trait;
use rustls::{
    ClientConfig as RustlsClientConfig, DigitallySignedStruct, Error as RustlsError,
    SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use tokio::{
    net::{TcpSocket, TcpStream, lookup_host},
    sync::{Mutex, Semaphore},
};
use tokio_tungstenite::{Connector, client_async_tls_with_config};
use url::Url;

pub struct WebTunnelTransport {
    config: TransportConfig,
    healthy: Arc<AtomicBool>,
    active: Arc<Mutex<Option<Stream>>>,
    semaphore: Arc<Semaphore>,
}

impl WebTunnelTransport {
    pub fn new(config: TransportConfig) -> Result<Self, TransportError> {
        config.validate()?;
        vpn::check_binding_request(config.effective_outbound_interface())?;
        let max_connections = config.web_tunnel.max_connections;
        Ok(Self {
            config,
            healthy: Arc::new(AtomicBool::new(true)),
            active: Arc::new(Mutex::new(None)),
            semaphore: Arc::new(Semaphore::new(max_connections)),
        })
    }

    fn connector(&self) -> Result<Option<Connector>, TransportError> {
        if self.config.web_tunnel.tls_verify {
            // None asks tokio-tungstenite to build its rustls/webpki-roots
            // connector with CA and hostname verification enabled.
            Ok(None)
        } else {
            Ok(Some(Connector::Rustls(Arc::new(insecure_tls_config()?))))
        }
    }

    async fn connect_server(
        &self,
        server: &str,
        connector: Option<Connector>,
    ) -> Result<WsStream, TransportError> {
        let url = Url::parse(server)
            .map_err(|e| TransportError::InvalidConfig(format!("invalid WSS URL: {e}")))?;
        if url.scheme() != "wss" {
            return Err(TransportError::InvalidConfig(
                "WebTunnel server must use wss:// (plain ws:// is not allowed)".to_owned(),
            ));
        }
        let host = url
            .host_str()
            .ok_or_else(|| TransportError::InvalidConfig("WSS URL has no host".to_owned()))?;
        let port = url.port_or_known_default().ok_or_else(|| {
            TransportError::InvalidConfig("WSS URL has no port".to_owned())
        })?;
        let addrs = lookup_host((host, port)).await?;
        let mut last_error = None;

        for address in addrs {
            let tcp = match self.config.effective_outbound_interface() {
                Some(interface) => {
                    let socket = if address.is_ipv4() {
                        TcpSocket::new_v4()?
                    } else {
                        TcpSocket::new_v6()?
                    };
                    vpn::bind_socket_to_interface(&socket, interface)?;
                    socket.connect(address).await?
                }
                None => TcpStream::connect(address).await?,
            };
            match client_async_tls_with_config(
                url.as_str(),
                tcp,
                None,
                connector.clone(),
            )
            .await
            {
                Ok((stream, _response)) => return Ok(stream),
                Err(error) => {
                    last_error = Some(TransportError::WebTunnel(format!(
                        "WSS handshake failed for {host}:{port}: {error}"
                    )));
                }
            }
        }

        Err(last_error.unwrap_or(TransportError::WebTunnel(format!(
            "no resolved address for WSS server {host}:{port}"
        ))))
    }

    async fn send_active(&self, chunk: &[u8]) -> Result<(), TransportError> {
        let guard = self.active.lock().await;
        let stream = guard.as_ref().ok_or(TransportError::NotConnected)?;
        stream.send(chunk).await
    }

    async fn recv_active(&self) -> Result<bytes::Bytes, TransportError> {
        let guard = self.active.lock().await;
        let stream = guard.as_ref().ok_or(TransportError::NotConnected)?;
        stream.recv().await
    }
}

#[async_trait]
impl Transport for WebTunnelTransport {
    async fn connect(&self, _peer_id: PeerId) -> Result<Stream, TransportError> {
        vpn::check_binding_request(self.config.effective_outbound_interface())?;
        let servers = self.config.web_tunnel.servers.clone();
        if servers.is_empty() {
            return Err(TransportError::NoWebTunnelServer);
        }
        let connector = self.connector()?;
        let permit = self
            .semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| TransportError::TooManyConnections)?;
        let mut last_error = None;

        for server in servers {
            match self.connect_server(&server, connector.clone()).await {
                Ok(stream) => {
                    let stream = Stream::from_web_socket(TransportType::WebTunnel, stream, permit);
                    *self.active.lock().await = Some(stream.clone());
                    return Ok(stream);
                }
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or(TransportError::NoWebTunnelServer))
    }

    async fn send(&mut self, chunk: &[u8]) -> Result<(), TransportError> {
        self.send_active(chunk).await
    }

    async fn recv(&mut self) -> Result<bytes::Bytes, TransportError> {
        self.recv_active().await
    }

    fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Acquire)
    }

    fn get_type(&self) -> TransportType {
        TransportType::WebTunnel
    }
}

/// DEMO/MANUAL ONLY: accepts every certificate and every handshake signature.
/// This is reachable only through `web_tunnel.tls_verify = false`.
#[derive(Debug)]
struct NoCertificateVerification {
    schemes: Vec<SignatureScheme>,
}

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

fn insecure_tls_config() -> Result<RustlsClientConfig, TransportError> {
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let schemes = provider
        .signature_verification_algorithms
        .supported_schemes();
    let config = RustlsClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| TransportError::Tls(format!("protocol versions: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoCertificateVerification { schemes }))
        .with_no_client_auth();
    Ok(config)
}
