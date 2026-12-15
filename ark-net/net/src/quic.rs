//! Direct QUIC backend.
//!
//! Unbound dials use `libp2p::quic::tokio::Transport` (QUIC v1 with libp2p TLS,
//! no Noise). When an effective VPN interface is configured,
//! `GenTransport` does not expose a socket hook, so this backend constructs a
//! Quinn endpoint over a UDP socket that has already had `SO_BINDTODEVICE`
//! applied. It uses the same libp2p TLS certificate verifier and peer ID.
//! Bootstrap multiaddrs come only from signed config.

use crate::{
    config::TransportConfig,
    transport::{PeerId, Stream, Transport, TransportError, TransportType},
    vpn,
};
use async_trait::async_trait;
use futures_util::future::poll_fn;
use libp2p::{
    Multiaddr, PeerId as Libp2pPeerId,
    core::{
        Endpoint, Transport as Libp2pTransport,
        muxing::StreamMuxerExt,
        transport::{DialOpts, PortUse},
    },
    multiaddr::Protocol,
};
use quinn::crypto::rustls::QuicClientConfig;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::sync::Mutex;

pub struct QuicTransport {
    config: TransportConfig,
    keypair: libp2p::identity::Keypair,
    healthy: Arc<AtomicBool>,
    active: Arc<Mutex<Option<Stream>>>,
}

impl QuicTransport {
    pub fn new(config: TransportConfig) -> Result<Self, TransportError> {
        config.validate()?;
        vpn::check_binding_request(config.effective_outbound_interface())?;
        Ok(Self {
            config,
            // ECDSA keeps the dependency graph free of ed25519-dalek /
            // curve25519-dalek while still producing a libp2p TLS identity.
            keypair: libp2p::identity::Keypair::generate_ecdsa(),
            healthy: Arc::new(AtomicBool::new(true)),
            active: Arc::new(Mutex::new(None)),
        })
    }

    async fn connect_address(
        &self,
        address: &str,
        expected: &Libp2pPeerId,
    ) -> Result<Stream, TransportError> {
        let multiaddr: Multiaddr = address
            .parse()
            .map_err(|e| TransportError::InvalidConfig(format!("invalid QUIC multiaddr: {e}")))?;
        let (remote, announced_peer) = multiaddr_to_socket(&multiaddr)?;
        if let Some(announced) = announced_peer
            && &announced != expected
        {
            return Err(TransportError::InvalidConfig(format!(
                "bootstrap peer ID {announced} does not match requested peer {expected}"
            )));
        }

        match self.config.effective_outbound_interface() {
            Some(interface) => self.connect_bound(remote, expected, interface).await,
            None => self.connect_libp2p(multiaddr, expected).await,
        }
    }

    async fn connect_libp2p(
        &self,
        multiaddr: Multiaddr,
        expected: &Libp2pPeerId,
    ) -> Result<Stream, TransportError> {
        let mut transport =
            libp2p::quic::tokio::Transport::new(libp2p::quic::Config::new(&self.keypair));
        let dial = Libp2pTransport::dial(
            &mut transport,
            multiaddr,
            DialOpts {
                role: Endpoint::Dialer,
                port_use: PortUse::New,
            },
        )
        .map_err(|e| TransportError::Quic(format!("dial setup failed: {e}")))?;
        let (observed_peer, mut connection) = dial
            .await
            .map_err(|e| TransportError::Quic(format!("QUIC handshake failed: {e}")))?;
        if &observed_peer != expected {
            return Err(TransportError::Quic(format!(
                "QUIC peer mismatch: observed {observed_peer}, expected {expected}"
            )));
        }
        let substream = poll_fn(|cx| connection.poll_outbound_unpin(cx))
            .await
            .map_err(|e| TransportError::Quic(format!("open QUIC stream failed: {e}")))?;
        Ok(Stream::from_libp2p_quic(
            TransportType::DirectQuic,
            transport,
            connection,
            substream,
        ))
    }

    async fn connect_bound(
        &self,
        remote: SocketAddr,
        expected: &Libp2pPeerId,
        interface: &str,
    ) -> Result<Stream, TransportError> {
        vpn::check_binding_request(Some(interface))?;
        let rustls_client = libp2p_tls::make_client_config(&self.keypair, Some(*expected))
            .map_err(|e| TransportError::Tls(format!("libp2p QUIC TLS config: {e:?}")))?;
        let quic_client = QuicClientConfig::try_from(rustls_client)
            .map_err(|e| TransportError::Tls(format!("QUIC TLS conversion: {e:?}")))?;
        let client_config = quinn::ClientConfig::new(Arc::new(quic_client));

        let bind_addr = if remote.is_ipv4() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        };
        let socket = std::net::UdpSocket::bind(bind_addr)?;
        socket.set_nonblocking(true)?;
        vpn::bind_socket_to_interface(&socket, interface)?;

        let runtime: Arc<dyn quinn::Runtime> = Arc::new(quinn::TokioRuntime);
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            socket,
            runtime,
        )?;
        // Quinn requires a syntactically valid TLS server name. libp2p's own
        // QUIC transport uses "l"; the real peer is checked by libp2p TLS.
        let connecting = endpoint
            .connect_with(client_config, remote, "l")
            .map_err(|e| TransportError::Quic(format!("bound QUIC connect: {e}")))?;
        let connection = connecting
            .await
            .map_err(|e| TransportError::Quic(format!("bound QUIC handshake: {e}")))?;
        let (send, recv) = connection
            .open_bi()
            .await
            .map_err(|e| TransportError::Quic(format!("bound QUIC open_bi: {e}")))?;
        Ok(Stream::from_bound_quic(
            TransportType::DirectQuic,
            endpoint,
            connection,
            send,
            recv,
        ))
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
impl Transport for QuicTransport {
    async fn connect(&self, peer_id: PeerId) -> Result<Stream, TransportError> {
        vpn::check_binding_request(self.config.effective_outbound_interface())?;
        let expected = Libp2pPeerId::from_str(peer_id.as_str()).map_err(|e| {
            TransportError::InvalidConfig(format!("invalid libp2p peer ID {peer_id}: {e}"))
        })?;
        let node = self
            .config
            .direct
            .bootstrap_nodes
            .iter()
            .find(|node| node.peer_id == peer_id)
            .ok_or_else(|| TransportError::NoBootstrapAddress(peer_id.to_string()))?;

        let mut last_error = None;
        for address in &node.addresses {
            match self.connect_address(address, &expected).await {
                Ok(stream) => {
                    *self.active.lock().await = Some(stream.clone());
                    return Ok(stream);
                }
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            TransportError::NoBootstrapAddress(peer_id.to_string())
        }))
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
        TransportType::DirectQuic
    }
}

fn multiaddr_to_socket(
    addr: &Multiaddr,
) -> Result<(SocketAddr, Option<Libp2pPeerId>), TransportError> {
    let mut ip = None;
    let mut port = None;
    let mut quic_v1 = false;
    let mut peer = None;
    for protocol in addr.iter() {
        match protocol {
            Protocol::Ip4(value) => ip = Some(IpAddr::V4(value)),
            Protocol::Ip6(value) => ip = Some(IpAddr::V6(value)),
            Protocol::Udp(value) => port = Some(value),
            Protocol::QuicV1 => quic_v1 = true,
            Protocol::P2p(value) => peer = Some(value),
            _ => {}
        }
    }
    let (Some(ip), Some(port)) = (ip, port) else {
        return Err(TransportError::InvalidConfig(format!(
            "QUIC bootstrap address must contain IP and UDP: {addr}"
        )));
    };
    if !quic_v1 {
        return Err(TransportError::InvalidConfig(format!(
            "QUIC bootstrap address must contain /quic-v1: {addr}"
        )));
    }
    Ok((SocketAddr::new(ip, port), peer))
}
