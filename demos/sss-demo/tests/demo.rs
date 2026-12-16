use sss_demo::{EncodedShare, ReconstructRequest, SplitRequest};
use axum::{body::Body, http::{Request, StatusCode}};
use tower::ServiceExt;

#[test] fn core_adapters_roundtrip_and_insufficient() {
    let mut result=sss_demo::split(SplitRequest{secret:"hello".into(),k:3,n:5}).unwrap().shares;
    assert_eq!(result.len(),5);
    let two=result.drain(0..2).collect();
    assert!(sss_demo::reconstruct(ReconstructRequest{k:3,shares:two}).unwrap_err().contains("insufficient"));
    let recovered=sss_demo::reconstruct(ReconstructRequest{k:3,shares:result}).unwrap();
    assert_eq!(recovered.text.as_deref(),Some("hello"));
}
#[test] fn rejects_invalid_hex_and_parameters() {
    assert!(sss_demo::split(SplitRequest{secret:"x".into(),k:3,n:2}).is_err());
    assert!(sss_demo::reconstruct(ReconstructRequest{k:2,shares:vec![EncodedShare{index:1,data:"zz".into()}]}).is_err());
}
#[tokio::test] async fn web_api_roundtrip_and_origin_guard() {
    let app=sss_demo::web::app();
    let req=Request::builder().method("POST").uri("/api/split").header("host","127.0.0.1:8765").header("origin","http://127.0.0.1:8765").header("content-type","application/json").body(Body::from(r#"{"secret":"hi","k":2,"n":3}"#)).unwrap();
    let response=app.clone().oneshot(req).await.unwrap(); assert_eq!(response.status(),StatusCode::OK);
    let bytes=http_body_util::BodyExt::collect(response.into_body()).await.unwrap().to_bytes();
    let mut shares:Vec<EncodedShare>=serde_json::from_slice::<sss_demo::SplitResponse>(&bytes).unwrap().shares; shares.truncate(2);
    let req=Request::builder().method("POST").uri("/api/reconstruct").header("host","127.0.0.1:8765").header("content-type","application/json").body(Body::from(serde_json::to_vec(&ReconstructRequest{k:2,shares}).unwrap())).unwrap();
    let response=app.clone().oneshot(req).await.unwrap();assert_eq!(response.status(),StatusCode::OK);
    let bytes=http_body_util::BodyExt::collect(response.into_body()).await.unwrap().to_bytes();assert_eq!(serde_json::from_slice::<sss_demo::ReconstructResponse>(&bytes).unwrap().text.as_deref(),Some("hi"));
    let req=Request::builder().uri("/").header("host","127.0.0.1:8765").header("origin","https://evil.example").body(Body::empty()).unwrap();
    assert_eq!(app.oneshot(req).await.unwrap().status(),StatusCode::FORBIDDEN);
}
