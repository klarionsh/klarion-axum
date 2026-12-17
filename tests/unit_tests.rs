use axum::{
    body::{to_bytes, Body},
    http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode},
    middleware,
    response::IntoResponse,
    routing::{get, post},
    Router,
};
use hmac::{Hmac, Mac};
use klarion_axum::{
    compute_ja4h, extract_canary_token, extract_client_ip, extract_probe_sample,
    klarion_middleware, resolve_effective_method, sanitize_gateway_path, truncate_utf8_bytes,
    EvaluateInput, KlarionClient, KlarionConfig,
};
use sha2::Sha256;
use std::net::SocketAddr;
use std::time::Duration;
use tower::ServiceExt;

type HmacSha256 = Hmac<Sha256>;

const TEST_SECRET: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn sign(secret: &str, msg: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(msg);
    hex::encode(mac.finalize().into_bytes())
}

#[test]
fn ja4h_exact_parity() {
    let j = compute_ja4h(
        "GET",
        &[
            ("host", "api.example.com"),
            ("user-agent", "Mozilla/5.0 Safari/605.1.15"),
            ("accept-language", "en-US,en;q=0.9"),
            ("cookie", "session=1"),
        ],
    );
    assert!(j.starts_with("ge11cn03enus_"), "unexpected JA4H: {j}");
    assert_eq!(j.len(), "ge11cn03enus_".len() + 12);
}

#[test]
fn helpers_and_hardening() {
    assert_eq!(truncate_utf8_bytes("a😀b", 3), "a");
    assert_eq!(truncate_utf8_bytes("a😀b", 5), "a😀");
    assert_eq!(sanitize_gateway_path("admin/users\r\n?x=1#f"), "/admin/users");

    let mut hdrs = HeaderMap::new();
    hdrs.insert("x-forwarded-for", HeaderValue::from_static("1.1.1.1, 203.0.113.42, bogus"));
    let peer: SocketAddr = "10.0.0.1:4321".parse().unwrap();
    assert_eq!(extract_client_ip(&hdrs, Some(peer), true), "203.0.113.42");
    assert_eq!(extract_client_ip(&hdrs, Some(peer), false), "10.0.0.1");

    let mut ov = HeaderMap::new();
    ov.insert("x-http-method-override", HeaderValue::from_static("DELETE"));
    assert_eq!(resolve_effective_method(&Method::GET, &ov), "DELETE");

    let mut down = HeaderMap::new();
    down.insert("x-http-method-override", HeaderValue::from_static("GET"));
    assert_eq!(resolve_effective_method(&Method::POST, &down), "POST");

    let mut canary_hdrs = HeaderMap::new();
    canary_hdrs.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer kg_canary_deadbeef"),
    );
    assert_eq!(
        extract_canary_token(&canary_hdrs).as_deref(),
        Some("kg_canary_deadbeef")
    );

    let padded = format!("HEAD_START {} TAIL_END_PAYLOAD", "x".repeat(100_000));
    let mut auth_hdrs = HeaderMap::new();
    auth_hdrs.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer eyJhbGciOiJub25lIn0.SECRET_CLAIMS.SIG"),
    );
    let sample = extract_probe_sample(Some("foo=1"), &auth_hdrs, &padded).unwrap();
    assert!(sample.contains("HEAD_START"));
    assert!(sample.contains("TAIL_END_PAYLOAD"));
    assert!(sample.contains("Bearer eyJhbGciOiJub25lIn0."));
    assert!(!sample.contains("SECRET_CLAIMS"));
    assert!(sample.len() <= 1024);
}

async fn mock_gateway(headers: HeaderMap, body: String) -> impl IntoResponse {
    let ts = headers
        .get("x-guard-time")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let nonce = headers
        .get("x-guard-nonce")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let sig = headers
        .get("x-guard-signature")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let expected = sign(TEST_SECRET, format!("{ts}\n{nonce}\n{body}").as_bytes());
    if expected != sig {
        return (StatusCode::UNAUTHORIZED, HeaderMap::new(), "bad sig".to_string());
    }

    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
    let path = parsed["path"].as_str().unwrap_or("/");

    let mut out_headers = HeaderMap::new();
    out_headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));

    if path == "/tamper" {
        let resp = r#"{"action":"allow","reason":"ok","route":"/tamper"}"#.to_string();
        out_headers.insert(
            "x-guard-response-mac",
            HeaderValue::from_static("v1=0000000000000000000000000000000000000000000000000000000000000000"),
        );
        return (StatusCode::OK, out_headers, resp);
    }

    let resp = if path == "/.env" {
        r#"{"action":"decoy","reason":"honeypot","route":"/.env","payload":"DB_PASS=fake_canary"}"#
            .to_string()
    } else {
        format!(r#"{{"action":"allow","reason":"ok","route":"{path}"}}"#)
    };

    let mac = format!(
        "v1={}",
        sign(
            TEST_SECRET,
            format!("klarion.guard/decision-response/v1\n200\n{ts}\n{nonce}\n{sig}\n{resp}")
                .as_bytes()
        )
    );
    out_headers.insert("x-guard-response-mac", HeaderValue::from_str(&mac).unwrap());
    (StatusCode::OK, out_headers, resp)
}

#[tokio::test]
async fn end_to_end_signed_mac_and_axum_middleware() {
    let gw_app = Router::new().route("/v1/decision", post(mock_gateway));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let gw_task = tokio::spawn(async move {
        let _ = axum::serve(listener, gw_app).await;
    });

    let mut cfg = KlarionConfig::new("https://api.example.com", TEST_SECRET);
    cfg.endpoint = format!("http://{addr}");
    cfg.timeout = Duration::from_secs(2);
    cfg.require_response_mac = true;
    cfg.fail_closed = true;
    cfg.trust_proxy_headers = true;
    let client = KlarionClient::new(cfg).unwrap();

    // 1. Tampered response MAC rejected when fail_closed is true
    let tamper_dec = client
        .evaluate(&EvaluateInput {
            ip: "203.0.113.42".into(),
            path: "/tamper".into(),
            method: "GET".into(),
            ..Default::default()
        })
        .await;
    assert_eq!(tamper_dec.action, "block");
    assert_eq!(tamper_dec.reason, "invalid-response-mac");

    // 2. Axum middleware intercepts /.env decoy and lets /api/ok pass through
    let app = Router::new()
        .route("/.env", get(|| async { "REAL_SECRET" }))
        .route("/api/ok", get(|| async { "ORIGIN_OK" }))
        .layer(middleware::from_fn_with_state(client, klarion_middleware));

    let decoy_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.env")
                .header("user-agent", "curl/8.0")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(decoy_resp.status(), StatusCode::OK);
    assert_eq!(
        decoy_resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("default-src 'none'; frame-ancestors 'none'; sandbox")
    );
    let decoy_body = to_bytes(decoy_resp.into_body(), 4096).await.unwrap();
    assert_eq!(&decoy_body[..], b"DB_PASS=fake_canary");

    let ok_resp = app
        .oneshot(
            Request::builder()
                .uri("/api/ok")
                .header("user-agent", "Mozilla/5.0")
                .header("accept-language", "en-US")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let ok_body = to_bytes(ok_resp.into_body(), 4096).await.unwrap();
    assert_eq!(&ok_body[..], b"ORIGIN_OK");

    gw_task.abort();
}
