mod common;

use net::{
    InterfaceProbe, MockClock, MockTransport, PeerId, Transport, TransportError, TransportType,
};
use std::sync::atomic::Ordering;

#[tokio::test]
async fn t12_required_vpn_interface_present_allows_connect() {
    let mut config = common::config(3, 60);
    config.require_vpn_interface = Some("lo".to_owned());
    let backends: Vec<Box<dyn Transport>> = vec![
        Box::new(MockTransport::new(TransportType::DirectQuic)),
        Box::new(MockTransport::new(TransportType::WebTunnel)),
    ];
    let mut manager = common::manager_with_clock(
        config,
        backends,
        &["lo"],
        true,
        MockClock::new(0),
    )
    .unwrap();

    let stream = manager.connect(PeerId::new("peer-a")).await.unwrap();
    assert_eq!(stream.transport_type(), TransportType::DirectQuic);

    // Linux interface facts used by T12/T13; mocked above for portability.
    #[cfg(target_os = "linux")]
    {
        let probe = net::SystemInterfaceProbe;
        assert!(probe.interface_exists_and_up("lo"));
        assert!(!probe.interface_exists_and_up("wg-nonexistent"));
    }
    stream.close().await;
}

#[test]
fn t13_required_vpn_interface_absent_fails_closed() {
    let mut config = common::config(3, 60);
    config.require_vpn_interface = Some("wg-nonexistent".to_owned());
    let primary = MockTransport::new(TransportType::DirectQuic);
    let primary_count = primary.connect_count_handle();
    let backends: Vec<Box<dyn Transport>> = vec![
        Box::new(primary),
        Box::new(MockTransport::new(TransportType::WebTunnel)),
    ];

    let result = common::manager_with_clock(
        config,
        backends,
        &["lo"],
        true,
        MockClock::new(0),
    );

    assert!(matches!(result, Err(TransportError::VpnInterfaceUnavailable)));
    assert_eq!(primary_count.load(Ordering::Acquire), 0);
}

#[test]
fn t14_outbound_binding_on_unsupported_os_fails_closed() {
    let mut config = common::config(3, 60);
    config.outbound_interface = Some("wg0".to_owned());
    let primary = MockTransport::new(TransportType::DirectQuic);
    let primary_count = primary.connect_count_handle();
    let backends: Vec<Box<dyn Transport>> = vec![
        Box::new(primary),
        Box::new(MockTransport::new(TransportType::WebTunnel)),
    ];

    // Simulated non-Linux probe: the required name exists, but binding is not
    // supported. The manager must not fall back to an unbound default route.
    let result = common::manager_with_clock(
        config,
        backends,
        &["wg0"],
        false,
        MockClock::new(0),
    );

    assert!(matches!(
        result,
        Err(TransportError::InterfaceBindingUnsupported)
    ));
    assert_eq!(primary_count.load(Ordering::Acquire), 0);
}
