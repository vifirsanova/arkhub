//! Optional local demo API for the Bash TUI and Flask web GUI.
//!
//! It is outside `net/`, uses only the public `net` API, keeps state in memory,
//! binds to loopback by default, and opens no real network connections.

use net::{
    Clock, InterfaceProbe, MockClock, MockInterfaceProbe, MockTransport, PeerId, SystemInterfaceProbe,
    Transport, TransportConfig, TransportError, TransportManager, TransportType,
};
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
};
use tokio::runtime::{Builder, Runtime};

const MAX_BODY: usize = 8 * 1024;
const SIGNED_CONFIG: &str = include_str!("../../../net/examples/signed-config.json");

struct DemoState {
    config: TransportConfig,
    manager: TransportManager,
    clock: MockClock,
    primary_attempts: Arc<AtomicUsize>,
    secondary_attempts: Arc<AtomicUsize>,
}

impl DemoState {
    fn new() -> Result<Self, TransportError> {
        let mut config = TransportConfig::default();
        config.health_check.failure_threshold = 3;
        config.health_check.cool_down_seconds = 2;

        let primary = MockTransport::failing(TransportType::DirectQuic, 3);
        let secondary = MockTransport::new(TransportType::WebTunnel);
        let primary_attempts = primary.connect_count_handle();
        let secondary_attempts = secondary.connect_count_handle();
        let backends: Vec<Box<dyn Transport>> = vec![Box::new(primary), Box::new(secondary)];

        let clock = MockClock::new(0);
        let probe: Arc<dyn InterfaceProbe> =
            Arc::new(MockInterfaceProbe::new(["lo"], true));
        let clock_arc: Arc<dyn Clock> = Arc::new(clock.clone());
        let manager = TransportManager::with_probe_and_clock(
            config.clone(),
            backends,
            probe,
            clock_arc,
        )?;

        Ok(Self {
            config,
            manager,
            clock,
            primary_attempts,
            secondary_attempts,
        })
    }

    fn snapshot(&self) -> Value {
        let health: Vec<Value> = self
            .manager
            .health_snapshot()
            .into_iter()
            .map(|h| {
                json!({
                    "transport": h.transport_type.as_str(),
                    "manager_healthy": h.manager_healthy,
                    "backend_healthy": h.backend_reports_healthy,
                    "cooldown_remaining_ms": h.cooldown_remaining_ms,
                    "consecutive_failures": h.consecutive_failures,
                    "high_rtt_strikes": h.high_rtt_strikes
                })
            })
            .collect();
        let events = self.manager.events();
        let start = events.len().saturating_sub(80);
        let recent_events = events[start..].to_vec();

        json!({
            "demo_only": true,
            "clock_ms": self.clock.now_ms(),
            "selected": self.manager.selected_transport().map(|t| t.as_str().to_owned()),
            "primary_attempts": self.primary_attempts.load(Ordering::Acquire),
            "secondary_attempts": self.secondary_attempts.load(Ordering::Acquire),
            "priority": self.config.priority.iter().map(|t| t.as_str()).collect::<Vec<_>>(),
            "health": health,
            "events": recent_events,
            "config": {
                "failure_threshold": self.config.health_check.failure_threshold,
                "cool_down_seconds": self.config.health_check.cool_down_seconds,
                "interval_seconds": self.config.health_check.interval_seconds,
                "tls_verify": self.config.web_tunnel.tls_verify,
                "servers": self.config.web_tunnel.servers.len(),
                "outbound_interface": self.config.outbound_interface,
                "require_vpn_interface": self.config.require_vpn_interface
            }
        })
    }

    fn step(&mut self, runtime: &Runtime) -> Value {
        let peer = PeerId::new("demo-peer");
        let outcome = runtime.block_on(async {
            match self.manager.connect(peer).await {
                Ok(stream) => {
                    let selected = stream.transport_type().as_str().to_owned();
                    stream.close().await;
                    Ok(selected)
                }
                Err(error) => Err(error.to_string()),
            }
        });
        let mut value = self.snapshot();
        let step = match outcome {
            Ok(selected) => json!({"ok": true, "selected": selected}),
            Err(error) => json!({"ok": false, "error": error}),
        };
        put(&mut value, "step", step);
        value
    }

    fn advance(&mut self, ms: u64) -> Value {
        self.clock.advance_ms(ms);
        let mut value = self.snapshot();
        put(&mut value, "advanced_ms", json!(ms));
        put(
            &mut value,
            "note",
            json!("Clock advanced. Press Step Connect once so the manager refreshes expired cooldowns."),
        );
        value
    }
}

fn put(value: &mut Value, key: &str, field: Value) {
    if let Some(object) = value.as_object_mut() {
        object.insert(key.to_owned(), field);
    }
}

struct Request {
    method: String,
    path: String,
    query: String,
    body: Vec<u8>,
}

fn route(
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
    state: &Mutex<DemoState>,
    runtime: &Runtime,
) -> (u16, Value) {
    if method == "OPTIONS" {
        return (204, json!({}));
    }
    if path == "/api/vpn" && method == "GET" {
        let name = query_value(query, "name").unwrap_or_else(|| "lo".to_owned());
        return (200, vpn_check(&name));
    }
    if path == "/api/config" && method == "GET" {
        return match config_check() {
            Ok(value) => (200, value),
            Err(error) => (500, json!({"error": error})),
        };
    }

    let mut guard = match state.lock() {
        Ok(guard) => guard,
        Err(_) => {
            return (
                500,
                json!({"error": "demo state lock was poisoned"}),
            );
        }
    };

    match (method, path) {
        ("GET", "/api/state") => (200, guard.snapshot()),
        ("POST", "/api/step") => (200, guard.step(runtime)),
        ("POST", "/api/advance") => {
            let ms = serde_json::from_slice::<Value>(body)
                .ok()
                .and_then(|value| value.get("ms").and_then(Value::as_u64))
                .unwrap_or(2_100);
            (200, guard.advance(ms))
        }
        ("POST", "/api/reset") => match DemoState::new() {
            Ok(fresh) => {
                *guard = fresh;
                let mut value = guard.snapshot();
                put(&mut value, "reset", json!(true));
                (200, value)
            }
            Err(error) => (500, json!({"error": error.to_string()})),
        },
        _ => (404, json!({"error": "not found", "method": method, "path": path})),
    }
}

fn vpn_check(name: &str) -> Value {
    let probe = SystemInterfaceProbe;
    let exists_and_up = probe.interface_exists_and_up(name);
    let binding_supported = probe.binding_supported();
    json!({
        "name": name,
        "exists_and_up": exists_and_up,
        "binding_supported": binding_supported,
        "required_result": if exists_and_up {
            "manager proceeds"
        } else {
            "TransportError::VpnInterfaceUnavailable"
        },
        "binding_result": if binding_supported {
            "SO_BINDTODEVICE available on Linux"
        } else {
            "TransportError::InterfaceBindingUnsupported"
        }
    })
}

fn config_check() -> Result<Value, String> {
    // DEMO ONLY: production callers must supply a real signature verifier.
    let config = TransportConfig::from_signed_json(SIGNED_CONFIG.as_bytes(), |_, _| true)
        .map_err(|error| error.to_string())?;
    Ok(json!({
        "demo_only": true,
        "verifier": "DEMO ONLY: accepts ALL signatures; no signature algorithm implemented",
        "priority": config.priority.iter().map(|t| t.as_str()).collect::<Vec<_>>(),
        "health": {
            "interval_seconds": config.health_check.interval_seconds,
            "failure_threshold": config.health_check.failure_threshold,
            "cool_down_seconds": config.health_check.cool_down_seconds,
            "rtt_threshold_ms": config.health_check.rtt_threshold_ms,
            "rtt_sustained_periods": config.health_check.rtt_sustained_periods
        },
        "web_tunnel": {
            "tls_verify": config.web_tunnel.tls_verify,
            "servers": config.web_tunnel.servers.len(),
            "max_connections": config.web_tunnel.max_connections
        },
        "vpn": {
            "outbound_interface": config.outbound_interface,
            "require_vpn_interface": config.require_vpn_interface,
            "effective_outbound_interface": config.effective_outbound_interface()
        }
    }))
}

fn parse_request<R: BufRead>(reader: &mut R) -> Result<Request, String> {
    let mut request_line = String::new();
    reader
        .read_line(&mut request_line)
        .map_err(|error| error.to_string())?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| "missing method".to_owned())?
        .to_owned();
    let target = parts
        .next()
        .ok_or_else(|| "missing request target".to_owned())?
        .to_owned();
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path.to_owned(), query.to_owned()),
        None => (target, String::new()),
    };

    let mut content_length = 0_usize;
    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line).map_err(|e| e.to_string())?;
        if read == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            content_length = value.trim().parse().unwrap_or(0);
        }
    }
    if content_length > MAX_BODY {
        return Err("request body too large".to_owned());
    }
    let mut body = vec![0_u8; content_length];
    if content_length > 0 {
        reader
            .read_exact(&mut body)
            .map_err(|error| error.to_string())?;
    }
    Ok(Request {
        method,
        path,
        query,
        body,
    })
}

fn handle_client(
    mut stream: TcpStream,
    state: Arc<Mutex<DemoState>>,
    runtime: Arc<Runtime>,
) {
    let mut read_stream = match stream.try_clone() {
        Ok(clone) => clone,
        Err(error) => {
            eprintln!("demo API stream clone failed: {error}");
            return;
        }
    };
    let parsed = {
        let mut reader = BufReader::new(&mut read_stream);
        parse_request(&mut reader)
    };
    let (status, body) = match parsed {
        Ok(request) => route(
            &request.method,
            &request.path,
            &request.query,
            &request.body,
            state.as_ref(),
            runtime.as_ref(),
        ),
        Err(error) => (400, json!({"error": error})),
    };
    let response = http_response(status, &body);
    if let Err(error) = stream.write_all(response.as_bytes()) {
        eprintln!("demo API write failed: {error}");
    }
}

fn http_response(status: u16, body: &Value) -> String {
    let body = serde_json::to_string(body).unwrap_or_else(|_| "{}".to_owned());
    format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nConnection: close\r\n\r\n{body}",
        status_text(status),
        body.len()
    )
}

fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Unknown",
    }
}

fn query_value(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if percent_decode(name) == key {
            Some(percent_decode(value))
        } else {
            None
        }
    })
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_value(bytes[i + 1]), hex_value(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn main() -> std::io::Result<()> {
    let runtime = Arc::new(Builder::new_multi_thread().enable_all().build()?);
    let state = Arc::new(Mutex::new(
        DemoState::new().map_err(|error| std::io::Error::other(error.to_string()))?,
    ));
    let host = std::env::var("NET_DEMO_API_HOST").unwrap_or_else(|_| "127.0.0.1".to_owned());
    let port = std::env::var("NET_DEMO_API_PORT")
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(8_787);
    let addr = format!("{host}:{port}");
    let listener = TcpListener::bind(&addr)?;
    println!("net-demo-api listening on http://{addr} (in-memory, no real network)");

    for accepted in listener.incoming() {
        match accepted {
            Ok(stream) => {
                let state = Arc::clone(&state);
                let runtime = Arc::clone(&runtime);
                thread::spawn(move || handle_client(stream, state, runtime));
            }
            Err(error) => eprintln!("demo API accept failed: {error}"),
        }
    }
    Ok(())
}
