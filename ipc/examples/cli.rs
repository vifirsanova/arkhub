//! Manual, non-interactive smoke test for the `ipc` crate.
//!
//!   ipc serve --bind 127.0.0.1:0 --token-file /tmp/ark.token --methods ping,echo
//!   ipc client --addr 127.0.0.1:<port> --token-file /tmp/ark.token \
//!              --method echo --params '{"x":1}'
//!
//! The server prints only the bound address and the token file path — never the
//! token itself. Ctrl-C triggers `ShutdownHandle::shutdown()`.

use std::{collections::HashMap, error::Error, path::PathBuf, sync::Arc, time::Duration};

use futures_util::{SinkExt, StreamExt};
use ipc::{BindAddress, Handler, IpcConfig, IpcError, IpcServer};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio_tungstenite::{
    client_async,
    tungstenite::{Message, client::IntoClientRequest, http::HeaderValue},
};

type BoxError = Box<dyn Error>;

/// Example handler only: the crate itself implements no methods.
struct DemoHandler;

impl Handler for DemoHandler {
    fn handle(&self, method: &str, params: Value) -> Result<Value, IpcError> {
        match method {
            "ping" => Ok(json!("pong")),
            "echo" => Ok(params),
            other => Err(IpcError::MethodNotAllowed(other.to_owned())),
        }
    }
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> Result<(), BoxError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("serve") => serve(&args[1..]).await,
        Some("client") => client(&args[1..]).await,
        _ => Err("usage: ipc <serve|client> [flags...]".into()),
    }
}

fn parse_flags(args: &[String], allowed: &[&str]) -> Result<HashMap<String, String>, BoxError> {
    let mut flags = HashMap::new();
    let mut index = 0;
    while index < args.len() {
        let key = args[index]
            .strip_prefix("--")
            .ok_or_else(|| format!("expected --flag, got {}", args[index]))?
            .to_owned();
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown flag --{key}").into());
        }
        let value = args
            .get(index + 1)
            .ok_or_else(|| format!("missing value for --{key}"))?
            .clone();
        flags.insert(key, value);
        index += 2;
    }
    Ok(flags)
}

fn required<'a>(flags: &'a HashMap<String, String>, key: &str) -> Result<&'a str, BoxError> {
    flags
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| format!("--{key} is required").into())
}

fn split_list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Accept only `127.0.0.1:<port>` / `localhost:<port>` — never `0.0.0.0`.
fn parse_bind(value: &str) -> Result<u16, BoxError> {
    let (host, port) = value
        .rsplit_once(':')
        .ok_or("--bind must be 127.0.0.1:<port> or localhost:<port>")?;
    if host != "127.0.0.1" && host != "localhost" {
        return Err("--bind host must be 127.0.0.1 or localhost (no network exposure)".into());
    }
    Ok(port.parse::<u16>()?)
}

async fn serve(args: &[String]) -> Result<(), BoxError> {
    let flags = parse_flags(
        args,
        &[
            "bind",
            "token-file",
            "methods",
            "origin",
            "max-message-bytes",
            "idle-timeout-secs",
        ],
    )?;
    let port = parse_bind(required(&flags, "bind")?)?;
    let token_file = PathBuf::from(required(&flags, "token-file")?);
    let methods = split_list(required(&flags, "methods")?);
    if methods.is_empty() {
        return Err("--methods must list at least one method".into());
    }
    let allowed_origins = match flags.get("origin") {
        Some(value) => split_list(value),
        None => vec!["file://".to_owned(), "http://localhost:1420".to_owned()],
    };
    let max_message_bytes = flags
        .get("max-message-bytes")
        .map(|v| v.parse::<usize>())
        .transpose()?
        .unwrap_or(64 * 1024);
    let idle_timeout_secs = flags
        .get("idle-timeout-secs")
        .map(|v| v.parse::<u64>())
        .transpose()?
        .unwrap_or(300);

    let config = IpcConfig {
        bind: BindAddress::TcpLoopback(port),
        token_file: Some(token_file.clone()),
        allowed_origins,
        allowed_methods: methods,
        max_message_bytes,
        idle_timeout_secs,
        ..IpcConfig::default()
    };
    let server = IpcServer::bind(config, Arc::new(DemoHandler)).await?;
    let bound = server.local_addr()?;
    let bound_port = match bound {
        BindAddress::TcpLoopback(port) => port,
        BindAddress::UnixSocket(_) => 0,
    };
    println!("bound address: 127.0.0.1:{bound_port}");
    println!("token file: {}", token_file.display());

    let shutdown = server.shutdown_handle();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            shutdown.shutdown();
        }
    });
    server.run().await?;
    Ok(())
}

async fn client(args: &[String]) -> Result<(), BoxError> {
    let flags = parse_flags(args, &["addr", "token-file", "method", "params", "origin"])?;
    let addr = required(&flags, "addr")?.to_owned();
    let token_file = PathBuf::from(required(&flags, "token-file")?);
    let method = required(&flags, "method")?.to_owned();
    let params: Value = match flags.get("params") {
        Some(text) => serde_json::from_str(text).map_err(|_| "--params must be valid JSON")?,
        None => Value::Null,
    };
    let token = std::fs::read_to_string(&token_file)?.trim().to_owned();
    if token.len() != 64 || !token.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("token file must contain 64 hex characters".into());
    }
    let origin = flags
        .get("origin")
        .cloned()
        .unwrap_or_else(|| "file://".to_owned());

    let stream = TcpStream::connect(&addr).await?;
    // Build from a URL so the WebSocket handshake headers are generated, then
    // set the Host/Origin headers the server validates.
    let mut request = format!("ws://{addr}/").into_client_request()?;
    request
        .headers_mut()
        .insert("Host", HeaderValue::from_str(&addr)?);
    request
        .headers_mut()
        .insert("Origin", HeaderValue::from_str(&origin)?);
    let (mut ws, _response) = client_async(request, stream).await?;

    ws.send(Message::text(json!({ "auth": token }).to_string()))
        .await?;
    let request = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params
    })
    .to_string();
    ws.send(Message::text(request)).await?;

    loop {
        match tokio::time::timeout(Duration::from_secs(10), ws.next()).await {
            Ok(Some(Ok(Message::Text(text)))) => {
                println!("{text}");
                return Ok(());
            }
            Ok(Some(Ok(Message::Close(frame)))) => {
                return Err(format!("connection closed before response: {frame:?}").into());
            }
            Ok(Some(Ok(_))) => continue,
            Ok(Some(Err(err))) => return Err(err.into()),
            Ok(None) => return Err("connection closed before response".into()),
            Err(_) => return Err("timed out waiting for a response".into()),
        }
    }
}
