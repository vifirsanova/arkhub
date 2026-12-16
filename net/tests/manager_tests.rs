mod common;

use bytes::Bytes;
use net::{
    MockTransport, PeerId, Transport, TransportError, TransportType,
};
use std::sync::atomic::Ordering;

#[tokio::test]
async fn t1_trait_object_works() {
    let mut boxed: Box<dyn Transport> = Box::new(MockTransport::new(TransportType::DirectQuic));
    let peer = PeerId::new("peer-a");
    let stream = boxed.connect(peer).await.unwrap();
    assert_eq!(stream.transport_type(), TransportType::DirectQuic);
    boxed.send(b"ping").await.unwrap();
    assert_eq!(boxed.recv().await.unwrap(), Bytes::from_static(b"ping"));
    assert!(boxed.is_healthy());
    assert_eq!(boxed.get_type(), TransportType::DirectQuic);
    stream.close().await;
}

#[tokio::test]
async fn t2_priority_order_selects_first_healthy_transport() {
    let backends: Vec<Box<dyn Transport>> = vec![
        Box::new(MockTransport::new(TransportType::DirectQuic)),
        Box::new(MockTransport::new(TransportType::WebTunnel)),
    ];
    let (mut manager, _clock) = common::manager(common::config(3, 60), backends, &["lo"], true);
    let stream = manager.connect(PeerId::new("peer-a")).await.unwrap();
    assert_eq!(stream.transport_type(), TransportType::DirectQuic);
    assert_eq!(manager.selected_transport(), Some(TransportType::DirectQuic));
    assert!(manager
        .events()
        .iter()
        .any(|event| event.contains("selected direct_quic")));
    stream.close().await;
}

#[tokio::test]
async fn t3_failover_after_three_failed_connection_attempts() {
    let primary = MockTransport::failing(TransportType::DirectQuic, 3);
    let primary_count = primary.connect_count_handle();
    let backends: Vec<Box<dyn Transport>> = vec![
        Box::new(primary),
        Box::new(MockTransport::new(TransportType::WebTunnel)),
    ];
    let (mut manager, _clock) = common::manager(common::config(3, 60), backends, &["lo"], true);
    let peer = PeerId::new("peer-a");

    assert!(manager.connect(peer.clone()).await.is_err());
    assert!(manager.connect(peer.clone()).await.is_err());
    let stream = manager.connect(peer).await.unwrap();

    assert_eq!(stream.transport_type(), TransportType::WebTunnel);
    assert_eq!(primary_count.load(Ordering::Acquire), 3);
    assert_eq!(manager.selected_transport(), Some(TransportType::WebTunnel));
    assert!(manager.health_snapshot().iter().any(|health| {
        health.transport_type == TransportType::DirectQuic
            && !health.manager_healthy
            && health.cooldown_remaining_ms > 0
    }));
    stream.close().await;
}

#[tokio::test]
async fn t4_hysteresis_blocks_primary_during_cooldown() {
    let primary = MockTransport::failing(TransportType::DirectQuic, 3);
    let primary_count = primary.connect_count_handle();
    let backends: Vec<Box<dyn Transport>> = vec![
        Box::new(primary),
        Box::new(MockTransport::new(TransportType::WebTunnel)),
    ];
    let (mut manager, _clock) = common::manager(common::config(3, 60), backends, &["lo"], true);
    let peer = PeerId::new("peer-a");

    for _ in 0..3 {
        let _ = manager.connect(peer.clone()).await;
    }
    let before = primary_count.load(Ordering::Acquire);
    let stream = manager.connect(peer).await.unwrap();

    assert_eq!(stream.transport_type(), TransportType::WebTunnel);
    assert_eq!(primary_count.load(Ordering::Acquire), before);
    assert!(manager.events().iter().any(|event| {
        event.contains("skipped direct_quic") && event.contains("cooldown_remaining_ms=60000")
    }));
    stream.close().await;
}

#[tokio::test]
async fn t5_recovery_after_cooldown_expires() {
    let primary = MockTransport::failing(TransportType::DirectQuic, 3);
    let primary_count = primary.connect_count_handle();
    let backends: Vec<Box<dyn Transport>> = vec![
        Box::new(primary),
        Box::new(MockTransport::new(TransportType::WebTunnel)),
    ];
    let (mut manager, clock) = common::manager(common::config(3, 1), backends, &["lo"], true);
    let peer = PeerId::new("peer-a");

    for _ in 0..3 {
        let _ = manager.connect(peer.clone()).await;
    }
    clock.advance_ms(1_100);
    let stream = manager.connect(peer).await.unwrap();

    assert_eq!(stream.transport_type(), TransportType::DirectQuic);
    assert_eq!(primary_count.load(Ordering::Acquire), 4);
    assert!(manager
        .events()
        .iter()
        .any(|event| event.contains("direct_quic cooldown expired")));
    stream.close().await;
}

#[tokio::test]
async fn t6_all_down_is_fail_closed_without_panic() {
    let backends: Vec<Box<dyn Transport>> = vec![
        Box::new(MockTransport::always_failing(TransportType::DirectQuic)),
        Box::new(MockTransport::always_failing(TransportType::WebTunnel)),
    ];
    let (mut manager, _clock) = common::manager(common::config(1, 60), backends, &["lo"], true);
    let result = manager.connect(PeerId::new("peer-a")).await;

    assert!(matches!(result, Err(TransportError::NoHealthyTransport)));
    assert!(manager
        .health_snapshot()
        .iter()
        .all(|health| !health.manager_healthy));
}

#[tokio::test]
async fn t11_stream_send_recv_roundtrip_via_manager() {
    let backends: Vec<Box<dyn Transport>> = vec![
        Box::new(MockTransport::new(TransportType::DirectQuic)),
        Box::new(MockTransport::new(TransportType::WebTunnel)),
    ];
    let (mut manager, _clock) = common::manager(common::config(3, 60), backends, &["lo"], true);
    let mut stream = manager.connect(PeerId::new("peer-a")).await.unwrap();

    manager.send(&mut stream, b"roundtrip bytes").await.unwrap();
    let received = manager.recv(&mut stream).await.unwrap();
    assert_eq!(received, Bytes::from_static(b"roundtrip bytes"));
    stream.close().await;
}
