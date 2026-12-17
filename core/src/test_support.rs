//! Test-only paired streams built from a loopback WebSocket connection. The
//! production `net::Stream` API intentionally exposes no in-memory pair.

use ark_core::net::{Stream, TransportType};
use std::sync::Arc;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};
use tokio_tungstenite::{MaybeTlsStream, accept_async, client_async};

pub(crate) async fn stream_pair() -> (Stream, Stream) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("test WebSocket listener binds");
    let address = listener
        .local_addr()
        .expect("test WebSocket listener has an address");
    let (client_socket, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
    let client_socket = client_socket.expect("test WebSocket client connects");
    let server_socket = accepted.expect("test WebSocket server accepts").0;

    let client_io = MaybeTlsStream::Plain(client_socket);
    let server_io = MaybeTlsStream::Plain(server_socket);
    let (client, server) = tokio::join!(
        client_async("ws://127.0.0.1/", client_io),
        accept_async(server_io),
    );
    let client = client.expect("test WebSocket client handshake succeeds").0;
    let server = server.expect("test WebSocket server handshake succeeds");

    let permits = Arc::new(Semaphore::new(2));
    let client_permit = Arc::clone(&permits)
        .acquire_owned()
        .await
        .expect("test WebSocket client permit is available");
    let server_permit = Arc::clone(&permits)
        .acquire_owned()
        .await
        .expect("test WebSocket server permit is available");

    (
        Stream::from_web_socket(TransportType::WebTunnel, client, client_permit),
        Stream::from_web_socket(TransportType::WebTunnel, server, server_permit),
    )
}
