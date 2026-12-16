mod common;

use net::{TransportConfig, TransportError, TransportType};

#[test]
fn t7_valid_signed_config_is_parsed() {
    let json = common::signed_json(&common::config_payload(), "deadbeef");
    let config = TransportConfig::from_signed_json(&json, |signature, payload| {
        assert_eq!(signature, &[0xde, 0xad, 0xbe, 0xef]);
        assert!(payload.starts_with(b"{"));
        true
    })
    .unwrap();

    assert_eq!(
        config.priority,
        vec![TransportType::DirectQuic, TransportType::WebTunnel]
    );
    assert_eq!(config.health_check.interval_seconds, 30);
    assert_eq!(config.health_check.failure_threshold, 3);
    assert_eq!(config.health_check.cool_down_seconds, 60);
    assert!(config.web_tunnel.tls_verify);
    assert!(config.outbound_interface.is_none());
    assert!(config.require_vpn_interface.is_none());
}

#[test]
fn t8_invalid_signature_is_rejected() {
    let json = common::signed_json(&common::config_payload(), "deadbeef");
    let result = TransportConfig::from_signed_json(&json, |_signature, _payload| false);

    assert!(matches!(
        result,
        Err(TransportError::InvalidConfigSignature)
    ));
}

#[test]
fn t9_malformed_json_returns_parse_error_without_panic() {
    let result = TransportConfig::from_signed_json(b"\xff{not json", |_signature, _payload| true);

    assert!(matches!(result, Err(TransportError::ConfigParse(_))));
}

#[test]
fn t9b_unknown_field_in_payload_is_config_parse_error() {
    let mut payload = common::config_payload();
    payload
        .as_object_mut()
        .expect("test payload is a JSON object")
        .insert("unexpected_payload_field".to_owned(), serde_json::json!(true));
    let json = common::signed_json(&payload, "deadbeef");

    let result = TransportConfig::from_signed_json(&json, |_signature, _payload| true);

    assert!(matches!(result, Err(TransportError::ConfigParse(_))));
}

#[test]
fn t9c_unknown_field_in_envelope_is_config_parse_error() {
    let json = common::signed_json(&common::config_payload(), "deadbeef");
    let mut envelope: serde_json::Value =
        serde_json::from_slice(&json).expect("test envelope is valid JSON");
    envelope
        .as_object_mut()
        .expect("test envelope is a JSON object")
        .insert("unexpected_envelope_field".to_owned(), serde_json::json!("x"));
    let json = serde_json::to_vec(&envelope).expect("test envelope serializes");

    let result = TransportConfig::from_signed_json(&json, |_signature, _payload| true);

    assert!(matches!(result, Err(TransportError::ConfigParse(_))));
}

#[test]
fn bundled_signed_config_example_still_parses() {
    let json = include_bytes!("../examples/signed-config.json");

    let config = TransportConfig::from_signed_json(json, |_signature, _payload| true).unwrap();

    assert_eq!(
        config.priority,
        vec![TransportType::DirectQuic, TransportType::WebTunnel]
    );
}
