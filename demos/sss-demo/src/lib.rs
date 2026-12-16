//! Educational adapters. Never use with real secrets.
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub struct EncodedShare { pub index: u8, pub data: String }
#[derive(Debug, Deserialize, Serialize)]
pub struct SplitRequest { pub secret: String, pub k: u8, pub n: u8 }
#[derive(Debug, Deserialize, Serialize)]
pub struct ReconstructRequest { pub k: u8, pub shares: Vec<EncodedShare> }
#[derive(Debug, Serialize, Deserialize)]
pub struct SplitResponse { pub shares: Vec<EncodedShare> }
#[derive(Debug, Serialize, Deserialize)]
pub struct ReconstructResponse { pub secret_hex: String, pub text: Option<String> }

pub fn split(req: SplitRequest) -> Result<SplitResponse, String> {
    let shares = sss::split(req.secret.as_bytes(), req.k, req.n, &mut rand::rng()).map_err(|e| e.to_string())?;
    Ok(SplitResponse { shares: shares.iter().map(|s| EncodedShare { index: s.index(), data: hex::encode(s.data()) }).collect() })
}
pub fn reconstruct(req: ReconstructRequest) -> Result<ReconstructResponse, String> {
    if req.shares.len() > 255 { return Err("at most 255 shares".into()); }
    let mut shares = Vec::with_capacity(req.shares.len());
    for s in req.shares {
        if s.data.len() > 2048 { return Err("share too long".into()); }
        let data = hex::decode(&s.data).map_err(|_| "invalid hex data")?;
        shares.push(sss::Share::from_parts(s.index, data, req.k).map_err(|e| e.to_string())?);
    }
    let secret = sss::reconstruct(&shares).map_err(|e| e.to_string())?;
    Ok(ReconstructResponse { secret_hex: hex::encode(&*secret), text: std::str::from_utf8(&secret).ok().map(str::to_owned) })
}

pub mod web {
    use super::*;
    use axum::{Json, Router, extract::DefaultBodyLimit, http::{HeaderMap, StatusCode, header}, response::{Html, IntoResponse, Response}, routing::{get, post}};
    use serde_json::json;
    fn origin_ok(headers: &HeaderMap) -> bool {
        let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
        let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
        matches!(host, Some("127.0.0.1:8765")) && origin.is_none_or(|o| o == "http://127.0.0.1:8765")
    }
    async fn index(headers: HeaderMap) -> Response {
        if !origin_ok(&headers) { return StatusCode::FORBIDDEN.into_response(); }
        let mut r = Html(include_str!("../web/index.html")).into_response();
        r.headers_mut().insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
        r.headers_mut().insert(header::CONTENT_SECURITY_POLICY, "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'".parse().unwrap());
        r
    }
    fn result<T: Serialize>(result: Result<T, String>) -> Response {
        match result { Ok(v) => Json(json!(v)).into_response(), Err(e) => (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response() }
    }
    async fn do_split(headers: HeaderMap, Json(req): Json<SplitRequest>) -> Response {
        if !origin_ok(&headers) { return StatusCode::FORBIDDEN.into_response(); } result(split(req))
    }
    async fn do_reconstruct(headers: HeaderMap, Json(req): Json<ReconstructRequest>) -> Response {
        if !origin_ok(&headers) { return StatusCode::FORBIDDEN.into_response(); } result(reconstruct(req))
    }
    pub fn app() -> Router { Router::new().route("/", get(index)).route("/api/split", post(do_split)).route("/api/reconstruct", post(do_reconstruct)).layer(DefaultBodyLimit::max(600_000)) }
}
