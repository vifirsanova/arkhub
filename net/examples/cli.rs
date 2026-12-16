//! Manual CLI example for the `net` crate.
//!
//! `config-check` uses a DEMO-ONLY signature verifier that accepts every
//! signature; no signature algorithm is implemented here. All demos except the
//! explicitly manual WSS command are offline. Real QUIC/WebTunnel connections
//! remain manual and require caller-supplied bootstrap nodes or WSS relays.

use net::{
    InterfaceProbe, MockClock, MockInterfaceProbe, MockTransport, PeerId, SystemInterfaceProbe,
    Transport, TransportConfig, TransportManager, TransportType, WebTunnelTransport,
};
use std::{env, fs, sync::Arc, sync::atomic::Ordering};

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("config-check") => config_check(&args),
        Some("failover-demo") => failover_demo().await,
        Some("vpn-check") => vpn_check(&args),
        Some("webtunnel-tls-verify-off") => webtunnel_tls_verify_off(&args).await,
        Some("help") | None => {
            print_help();
            0
        }
        Some(command) => {
            eprintln!("unknown command: {command}");
            print_help();
            2
        }
    };
    if code != 0 {
        std::process::exit(code);
    }
}

fn config_check(args: &[String]) -> i32 {
    let Some(file) = arg_value(args, "--file") else {
        eprintln!("config-check requires --file path.json");
        return 2;
    };
    let Some(pubkey_hex) = arg_value(args, "--pubkey") else {
        eprintln!("config-check requires --pubkey hex");
        return 2;
    };
    let pubkey = match decode_hex(&pubkey_hex) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("invalid --pubkey hex: {error}");
            return 2;
        }
    };
    let bytes = match fs::read(&file) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("cannot read {file}: {error}");
            return 2;
        }
    };

    println!("DEMO ONLY: signature verification closure accepts ALL signatures.");
    println!(
        "DEMO ONLY: --pubkey ({} bytes) is hex-validated but not used; no signature algorithm is implemented.",
        pubkey.len()
    );
    // DEMO ONLY: production callers must supply a real FROST/signature check.
    let config = match TransportConfig::from_signed_json(&bytes, |_signature, _payload| true) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("config rejected: {error}");
            return 2;
        }
    };

    let priority = config
        .priority
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    println!("priority: [{priority}]");
    println!(
        "health: interval_seconds={}, failure_threshold={}, cool_down_seconds={}, rtt_threshold_ms={:?}, rtt_sustained_periods={}",
        config.health_check.interval_seconds,
        config.health_check.failure_threshold,
        config.health_check.cool_down_seconds,
        config.health_check.rtt_threshold_ms,
        config.health_check.rtt_sustained_periods
    );
    println!(
        "web_tunnel: tls_verify={}, servers={}, max_connections={}",
        config.web_tunnel.tls_verify,
        config.web_tunnel.servers.len(),
        config.web_tunnel.max_connections
    );
    println!(
        "vpn: outbound_interface={:?}, require_vpn_interface={:?}, effective_outbound_interface={:?}",
        config.outbound_interface,
        config.require_vpn_interface,
        config.effective_outbound_interface()
    );
    0
}

async fn failover_demo() -> i32 {
    println!("DEMO ONLY: no real network; two mock transports and an injectable clock.");
    let mut config = TransportConfig::default();
    config.health_check.failure_threshold = 3;
    config.health_check.cool_down_seconds = 2;

    let primary = MockTransport::failing(TransportType::DirectQuic, 3);
    let primary_count = primary.connect_count_handle();
    let backends: Vec<Box<dyn Transport>> = vec![
        Box::new(primary),
        Box::new(MockTransport::new(TransportType::WebTunnel)),
    ];
    let clock = MockClock::new(0);
    let probe: Arc<dyn InterfaceProbe> =
        Arc::new(MockInterfaceProbe::new(["lo"], true));
    let clock_arc: Arc<dyn net::Clock> = Arc::new(clock.clone());
    let mut manager = match TransportManager::with_probe_and_clock(
        config,
        backends,
        probe,
        clock_arc,
    ) {
        Ok(manager) => manager,
        Err(error) => {
            eprintln!("manager construction failed: {error}");
            return 2;
        }
    };
    let peer = PeerId::new("demo-peer");

    for attempt in 1..=4 {
        println!("connect attempt {attempt}:");
        match manager.connect(peer.clone()).await {
            Ok(stream) => {
                println!("  selected {}", stream.transport_type());
                stream.close().await;
            }
            Err(error) => println!("  error: {error}"),
        }
        print_manager_state(&mut manager);
    }

    clock.advance_ms(2_100);
    println!("clock advanced 2100ms; primary cooldown should expire");
    match manager.connect(peer).await {
        Ok(stream) => {
            println!("  selected {}", stream.transport_type());
            stream.close().await;
        }
        Err(error) => println!("  error: {error}"),
    }
    print_manager_state(&mut manager);
    println!(
        "primary connect attempts: {}",
        primary_count.load(Ordering::Acquire)
    );
    0
}

fn print_manager_state(manager: &mut TransportManager) {
    for event in manager.take_events() {
        println!("  decision: {event}");
    }
    for health in manager.health_snapshot() {
        println!(
            "  health: {} manager_healthy={} backend_healthy={} cooldown_remaining_ms={} failures={}",
            health.transport_type,
            health.manager_healthy,
            health.backend_reports_healthy,
            health.cooldown_remaining_ms,
            health.consecutive_failures
        );
    }
}

fn vpn_check(args: &[String]) -> i32 {
    let Some(interface) = arg_value(args, "--interface") else {
        eprintln!("vpn-check requires --interface NAME");
        return 2;
    };
    let probe = SystemInterfaceProbe;
    let up = probe.interface_exists_and_up(&interface);
    println!("interface {interface}: {}", if up { "exists+up" } else { "unavailable" });
    println!("SO_BINDTODEVICE supported on this OS: {}", probe.binding_supported());
    if up { 0 } else { 2 }
}

/// Optional real-network manual check for T10. Not run by any demo.
async fn webtunnel_tls_verify_off(args: &[String]) -> i32 {
    let Some(url) = arg_value(args, "--url") else {
        eprintln!("webtunnel-tls-verify-off requires --url wss://HOST:PORT");
        return 2;
    };
    println!("DEMO/MANUAL ONLY: CA verification is DISABLED; MITM is possible.");
    let mut config = TransportConfig::default();
    config.web_tunnel.servers = vec![url];
    config.web_tunnel.tls_verify = false;
    config.web_tunnel.max_connections = 1;
    let mut backend = match WebTunnelTransport::new(config) {
        Ok(backend) => backend,
        Err(error) => {
            eprintln!("backend construction failed: {error}");
            return 2;
        }
    };
    let stream = match backend.connect(PeerId::new("manual-peer")).await {
        Ok(stream) => stream,
        Err(error) => {
            eprintln!("connection attempt failed: {error}");
            return 2;
        }
    };
    if let Err(error) = backend.send(b"probe").await {
        eprintln!("send failed: {error}");
        stream.close().await;
        return 2;
    }
    stream.close().await;
    println!("connection attempt allowed with tls_verify=false");
    0
}

fn print_help() {
    println!(
        "Usage:\n\
         \x20 net config-check --file examples/signed-config.json --pubkey deadbeef\n\
         \x20 net failover-demo\n\
         \x20 net vpn-check --interface wg0\n\
         \x20 net webtunnel-tls-verify-off --url wss://127.0.0.1:8443\n\
         \n\
         Manual T10 (ignored test): start a local WSS server with a self-signed\n\
         certificate, then run:\n\
         \x20 NET_WEBTUNNEL_WSS_URL=wss://127.0.0.1:8443 \\\n\
         \x20   cargo test --test webtunnel_tests -- --ignored\n\
         \n\
         Real QUIC connection is manual too: place caller-owned bootstrap\n\
         multiaddrs in a signed config and run a separate libp2p QUIC listener.\n\
         No bootstrap nodes, discovery service, or real network is required for\n\
         config-check, failover-demo, or vpn-check."
    );
}

fn arg_value(args: &[String], key: &str) -> Option<String> {
    args.iter()
        .position(|arg| arg == key)
        .and_then(|index| args.get(index + 1).cloned())
}

fn decode_hex(input: &str) -> Result<Vec<u8>, String> {
    let input = input
        .strip_prefix("0x")
        .or_else(|| input.strip_prefix("0X"))
        .unwrap_or(input);
    let bytes = input.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err("odd number of hex digits".to_owned());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_value(pair[0]).ok_or_else(|| "non-hex byte".to_owned())?;
        let lo = hex_value(pair[1]).ok_or_else(|| "non-hex byte".to_owned())?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
