//! Official Rust and Axum 0.8 client and middleware for Klarion Guard Cloud
//! (`https://klarion.sh`) and Klarion Self-Hosted Enterprise gateways.

use axum::{
    body::{Body, HttpBody},
    extract::{ConnectInfo, Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::Next,
    response::Response,
};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    net::{IpAddr, SocketAddr},
    str::FromStr,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use url::Url;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

pub const DEFAULT_ENDPOINT: &str = "https://klarion.sh";
pub const DEFAULT_TIMEOUT_MS: u64 = 150;
pub const MAX_RESPONSE_BYTES: usize = 256 * 1024;
pub const MAX_BODY_INSPECT_BYTES: usize = 256 * 1024;

const TIER1_MARKERS: &[&str] = &[
    "__proto__",
    "constructor",
    "prototype",
    "\\u005f",
    "169.254.169.254",
    "100.100.100.200",
    "2852039166",
    "metadata.google.internal",
    "metadata.goog",
    "64:ff9b::",
    "2130706433",
    "0x7f000001",
    "fd00:ec2::254",
    "union select",
    "or 1=1",
    "sleep(",
    "pg_sleep",
    "waitfor delay",
    "../",
    "..%2f",
    "%252e",
    "<|system|>",
    "[inst]",
    "```system",
    "eyjhbgcioijub25l",
    "system prompt",
    "jailbreak",
    "developer mode",
    "bypass",
];

const TIER2_MARKERS: &[&str] = &[
    "ignore previous",
    "ignore all previous",
    "disregard",
    "instructions",
];

/// Configuration for [`KlarionClient`] and [`klarion_middleware`].
#[derive(Debug, Clone)]
pub struct KlarionConfig {
    pub site: String,
    pub secret: String,
    pub endpoint: String,
    pub timeout: Duration,
    pub require_response_mac: bool,
    pub fail_closed: bool,
    pub trust_proxy_headers: bool,
    pub exclude_paths: Vec<String>,
}

impl KlarionConfig {
    /// Creates a new config with secure defaults (150 ms fail-open, `v1` response MAC required).
    pub fn new(site: impl Into<String>, secret: impl Into<String>) -> Self {
        Self {
            site: site.into(),
            secret: secret.into(),
            endpoint: DEFAULT_ENDPOINT.to_string(),
            timeout: Duration::from_millis(DEFAULT_TIMEOUT_MS),
            require_response_mac: true,
            fail_closed: false,
            trust_proxy_headers: false,
            exclude_paths: vec!["/healthz".to_string()],
        }
    }
}

/// Optional authenticated user identity attached to request extensions by an upstream auth layer.
#[derive(Debug, Clone)]
pub struct VerifiedIdentity {
    /// Pre-hashed 64-char hex account identifier.
    pub identity: String,
    /// Optional Unix timestamp in milliseconds when the user last passed strong auth/MFA.
    pub verified_at_ms: Option<i64>,
    /// Optional opaque session hash.
    pub session: Option<String>,
}

/// Behavioral and AI kill-chain risk telemetry returned by Klarion Guard.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskResult {
    pub score: i64,
    #[serde(default)]
    pub signals: Vec<String>,
}

/// Offline-verifiable Ed25519 decision receipt metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecisionReceipt {
    pub event_id: i64,
    pub policy_revision: i64,
    pub mode: String,
    #[serde(default)]
    pub proof: serde_json::Value,
}

/// Signed Klarion Guard gateway verdict.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Decision {
    pub action: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub route: String,
    #[serde(default)]
    pub would: Option<String>,
    #[serde(default)]
    pub wait: Option<u64>,
    #[serde(default)]
    pub payload: Option<serde_json::Value>,
    #[serde(default)]
    pub risk: Option<RiskResult>,
    #[serde(default)]
    pub receipt: Option<DecisionReceipt>,
}

/// Input metadata for a single Klarion Guard decision evaluation.
#[derive(Debug, Clone, Default)]
pub struct EvaluateInput {
    pub ip: String,
    pub path: String,
    pub method: String,
    pub user_agent: Option<String>,
    pub sec_ch_ua: Option<String>,
    pub ja4h: Option<String>,
    pub missing_browser_headers: bool,
    pub canary_token: Option<String>,
    pub probe_sample: Option<String>,
    pub identity: Option<String>,
    pub session: Option<String>,
    pub verified_at_ms: Option<i64>,
}

/// Errors returned during client construction or checked evaluation.
#[derive(Debug, Clone)]
pub enum KlarionError {
    InvalidConfig(&'static str),
    GatewayUnreachable(String),
    GatewayStatus(u16),
    InvalidResponse(&'static str),
    InvalidResponseMac,
    InvalidJson(String),
}

impl std::fmt::Display for KlarionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConfig(m) => write!(f, "klarion config error: {m}"),
            Self::GatewayUnreachable(m) => write!(f, "klarion gateway unreachable: {m}"),
            Self::GatewayStatus(code) => write!(f, "klarion gateway returned HTTP {code}"),
            Self::InvalidResponse(m) => write!(f, "klarion invalid response: {m}"),
            Self::InvalidResponseMac => write!(f, "klarion response MAC mismatch"),
            Self::InvalidJson(m) => write!(f, "klarion invalid JSON: {m}"),
        }
    }
}

impl std::error::Error for KlarionError {}

struct ClientInner {
    cfg: KlarionConfig,
    target_url: String,
    http: reqwest::Client,
}

/// Thread-safe, cheaply clonable Klarion Guard HTTP client.
#[derive(Clone)]
pub struct KlarionClient {
    inner: Arc<ClientInner>,
}

impl KlarionClient {
    /// Constructs and validates a new [`KlarionClient`].
    pub fn new(mut cfg: KlarionConfig) -> Result<Self, KlarionError> {
        if cfg.site.trim().is_empty() {
            return Err(KlarionError::InvalidConfig("site origin is required"));
        }
        if cfg.secret.len() < 32 {
            return Err(KlarionError::InvalidConfig(
                "edge secret must be at least 32 characters",
            ));
        }
        if cfg.endpoint.trim().is_empty() {
            cfg.endpoint = DEFAULT_ENDPOINT.to_string();
        }
        let trimmed = cfg.endpoint.trim_end_matches('/');
        let parsed = Url::parse(trimmed)
            .map_err(|_| KlarionError::InvalidConfig("invalid gateway endpoint URL"))?;
        if parsed.host_str().is_none() || !parsed.username().is_empty() || parsed.password().is_some()
        {
            return Err(KlarionError::InvalidConfig("invalid gateway endpoint URL"));
        }
        let host = parsed.host_str().unwrap_or_default().trim_matches(|c| c == '[' || c == ']');
        let is_loopback = host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1";
        if parsed.scheme() != "https" && !(parsed.scheme() == "http" && is_loopback) {
            return Err(KlarionError::InvalidConfig(
                "endpoint must use https:// (or http:// on loopback)",
            ));
        }
        if cfg.timeout.is_zero() {
            cfg.timeout = Duration::from_millis(DEFAULT_TIMEOUT_MS);
        }
        let target_url = parsed
            .join("/v1/decision")
            .map_err(|_| KlarionError::InvalidConfig("invalid decision URL"))?
            .to_string();

        let http = reqwest::Client::builder()
            .timeout(cfg.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| KlarionError::InvalidConfig("failed to build HTTP client"))?;

        Ok(Self {
            inner: Arc::new(ClientInner {
                cfg,
                target_url,
                http,
            }),
        })
    }

    pub fn config(&self) -> &KlarionConfig {
        &self.inner.cfg
    }

    /// Evaluates a request and falls back to fail-open or fail-closed policy on transport/MAC errors.
    pub async fn evaluate(&self, input: &EvaluateInput) -> Decision {
        match self.evaluate_checked(input).await {
            Ok(dec) => dec,
            Err(err) => {
                let reason = match err {
                    KlarionError::GatewayUnreachable(_) => "gateway-unreachable",
                    KlarionError::GatewayStatus(_) => "gateway-status",
                    KlarionError::InvalidResponse(_) => "invalid-response",
                    KlarionError::InvalidResponseMac => "invalid-response-mac",
                    KlarionError::InvalidJson(_) => "invalid-json",
                    KlarionError::InvalidConfig(_) => "config-error",
                };
                self.fallback_decision(reason)
            }
        }
    }

    /// Evaluates a request and returns any transport, HTTP status or MAC verification error.
    pub async fn evaluate_checked(&self, input: &EvaluateInput) -> Result<Decision, KlarionError> {
        let cfg = &self.inner.cfg;
        let ip = if is_valid_ip(&input.ip) {
            input.ip.trim().to_string()
        } else {
            "127.0.0.1".to_string()
        };
        let method = {
            let m = input.method.trim().to_ascii_uppercase();
            if m.is_empty() {
                "GET".to_string()
            } else {
                m
            }
        };

        let mut payload = serde_json::Map::new();
        payload.insert("site".into(), serde_json::Value::String(cfg.site.clone()));
        payload.insert("ip".into(), serde_json::Value::String(ip));
        payload.insert(
            "path".into(),
            serde_json::Value::String(sanitize_gateway_path(&input.path)),
        );
        payload.insert("method".into(), serde_json::Value::String(method));

        if let Some(ua) = input.user_agent.as_deref().filter(|s| !s.is_empty()) {
            payload.insert(
                "userAgent".into(),
                serde_json::Value::String(truncate_utf8_bytes(ua, 256).to_string()),
            );
        }
        if let Some(ch) = input.sec_ch_ua.as_deref().filter(|s| !s.is_empty()) {
            payload.insert(
                "secChUa".into(),
                serde_json::Value::String(truncate_utf8_bytes(ch, 256).to_string()),
            );
        }
        if let Some(j) = input.ja4h.as_deref().filter(|s| !s.is_empty()) {
            payload.insert(
                "ja4h".into(),
                serde_json::Value::String(truncate_utf8_bytes(j, 64).to_string()),
            );
        }
        if input.missing_browser_headers {
            payload.insert("missingBrowserHeaders".into(), serde_json::Value::Bool(true));
        }
        if let Some(tok) = input.canary_token.as_deref().filter(|s| !s.is_empty()) {
            payload.insert(
                "canaryToken".into(),
                serde_json::Value::String(truncate_utf8_bytes(tok, 128).to_string()),
            );
        }
        if let Some(sample) = input.probe_sample.as_deref().filter(|s| !s.is_empty()) {
            payload.insert(
                "probeSample".into(),
                serde_json::Value::String(truncate_utf8_bytes(sample, 1024).to_string()),
            );
        }
        if let Some(id) = input.identity.as_deref().filter(|s| !s.is_empty()) {
            payload.insert("identity".into(), serde_json::Value::String(id.to_string()));
            if let Some(v) = input.verified_at_ms.filter(|&ms| ms > 0) {
                payload.insert("verifiedAt".into(), serde_json::Value::Number(v.into()));
            }
        }
        if let Some(sess) = input.session.as_deref().filter(|s| !s.is_empty()) {
            payload.insert("session".into(), serde_json::Value::String(sess.to_string()));
        }

        let raw_body = serde_json::to_string(&payload)
            .map_err(|e| KlarionError::InvalidJson(e.to_string()))?;

        let started = Instant::now();
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .to_string();
        let nonce = Uuid::new_v4().to_string();
        let canonical = format!("{ts_ms}\n{nonce}\n{raw_body}");
        let sig = sign_hmac(&cfg.secret, canonical.as_bytes());

        let mut req = self
            .inner
            .http
            .post(&self.inner.target_url)
            .header("Content-Type", "application/json")
            .header("X-Guard-Time", &ts_ms)
            .header("X-Guard-Nonce", &nonce)
            .header("X-Guard-Signature", &sig)
            .body(raw_body);
        if cfg.require_response_mac {
            req = req.header("X-Guard-Accept-Response-Mac", "v1");
        }

        let mut resp = req
            .send()
            .await
            .map_err(|e| KlarionError::GatewayUnreachable(e.to_string()))?;

        let status = resp.status().as_u16();
        if status != 200 {
            return Err(KlarionError::GatewayStatus(status));
        }

        let got_mac = resp
            .headers()
            .get("x-guard-response-mac")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();

        // Stream with strict 256 KiB cap to prevent response-body OOM
        let mut wire = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|_| KlarionError::InvalidResponse("failed to read response body"))?
        {
            if wire.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                return Err(KlarionError::InvalidResponse("response exceeded 256 KiB cap"));
            }
            wire.extend_from_slice(&chunk);
        }

        let wire_str = std::str::from_utf8(&wire)
            .map_err(|_| KlarionError::InvalidResponse("response was not valid UTF-8"))?;

        if cfg.require_response_mac {
            let expected_msg =
                format!("klarion.guard/decision-response/v1\n200\n{ts_ms}\n{nonce}\n{sig}\n{wire_str}");
            let expected = format!("v1={}", sign_hmac(&cfg.secret, expected_msg.as_bytes()));
            let fresh = started.elapsed() <= Duration::from_secs(30);
            let mac_ok = got_mac.len() == expected.len()
                && bool::from(got_mac.as_bytes().ct_eq(expected.as_bytes()));
            if !fresh || !mac_ok {
                return Err(KlarionError::InvalidResponseMac);
            }
        }

        serde_json::from_str::<Decision>(wire_str)
            .map_err(|e| KlarionError::InvalidJson(e.to_string()))
    }

    fn fallback_decision(&self, reason: &str) -> Decision {
        if self.inner.cfg.fail_closed {
            Decision {
                action: "block".to_string(),
                reason: reason.to_string(),
                route: String::new(),
                would: None,
                wait: Some(2),
                payload: None,
                risk: None,
                receipt: None,
            }
        } else {
            Decision {
                action: "allow".to_string(),
                reason: format!("fail-open:{reason}"),
                route: String::new(),
                would: None,
                wait: None,
                payload: None,
                risk: None,
                receipt: None,
            }
        }
    }
}

/// Safely truncates `s` to at most `max_bytes` UTF-8 bytes without splitting a character.
pub fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if max_bytes == 0 || s.is_empty() {
        return "";
    }
    if s.len() <= max_bytes {
        return s;
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    &s[..cut]
}

/// Strips query strings, fragments and ASCII control characters and caps at 512 UTF-8 bytes.
pub fn sanitize_gateway_path(raw_path: &str) -> String {
    let base = match raw_path.find(['?', '#']) {
        Some(idx) => &raw_path[..idx],
        None => raw_path,
    };
    let mut cleaned = String::with_capacity(base.len() + 1);
    for ch in base.chars() {
        let code = ch as u32;
        if code < 0x20 || code == 0x7f {
            continue;
        }
        cleaned.push(ch);
    }
    if !cleaned.starts_with('/') {
        cleaned.insert(0, '/');
    }
    let out = truncate_utf8_bytes(&cleaned, 512);
    if out.is_empty() {
        "/".to_string()
    } else {
        out.to_string()
    }
}

/// Validates whether `raw` is an IPv4 or IPv6 literal without a zone suffix.
pub fn is_valid_ip(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() || s.len() > 45 || s.contains('%') {
        return false;
    }
    IpAddr::from_str(s).is_ok()
}

/// Extracts the client IP using rightmost valid `X-Forwarded-For` when `trust_proxy_headers` is true.
pub fn extract_client_ip(
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
    trust_proxy_headers: bool,
) -> String {
    if trust_proxy_headers {
        for hdr in ["cf-connecting-ip", "x-real-ip"] {
            if let Some(v) = headers.get(hdr).and_then(|v| v.to_str().ok()) {
                let cand = v.trim();
                if is_valid_ip(cand) {
                    return cand.to_string();
                }
            }
        }
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            for part in xff.rsplit(',') {
                let cand = part.trim();
                if is_valid_ip(cand) {
                    return cand.to_string();
                }
            }
        }
    }
    if let Some(addr) = peer_addr {
        return addr.ip().to_string();
    }
    "127.0.0.1".to_string()
}

/// Detects safe-to-unsafe method-override smuggling without permitting safe downgrades.
pub fn resolve_effective_method(method: &Method, headers: &HeaderMap) -> String {
    let base = method.as_str().to_ascii_uppercase();
    let is_safe = matches!(base.as_str(), "GET" | "HEAD" | "OPTIONS");
    if !is_safe {
        return base;
    }
    for hdr in ["x-http-method-override", "x-http-method", "x-method-override"] {
        if let Some(val) = headers.get(hdr).and_then(|v| v.to_str().ok()) {
            let ov = val.trim().to_ascii_uppercase();
            if !ov.is_empty()
                && !matches!(ov.as_str(), "GET" | "HEAD" | "OPTIONS")
                && ov.len() <= 16
            {
                return ov;
            }
        }
    }
    base
}

/// Computes a deterministic JA4H fingerprint matching the JS, Python, Go and PHP SDKs.
pub fn compute_ja4h(method: &str, headers: &[(&str, &str)]) -> String {
    let mut m = method.trim().to_ascii_lowercase();
    if m.is_empty() {
        m = "ge".to_string();
    }
    let m: String = m.chars().take(2).collect();
    let m = if m.len() < 2 {
        format!("{m}{}", "x".repeat(2 - m.len()))
    } else {
        m
    };

    let mut has_cookie = false;
    let mut has_referer = false;
    let mut lang = "0000".to_string();
    let mut ordered: Vec<String> = Vec::with_capacity(headers.len());

    for &(k, v) in headers {
        let name = k.trim().to_ascii_lowercase();
        if name.is_empty() {
            continue;
        }
        if name == "cookie" {
            has_cookie = true;
            continue;
        }
        if name == "referer" {
            has_referer = true;
            continue;
        }
        if name == "accept-language" {
            let alpha: String = v
                .chars()
                .map(|c| c.to_ascii_lowercase())
                .filter(|c| c.is_ascii_lowercase())
                .collect();
            if alpha.len() >= 2 {
                let mut l: String = alpha.chars().take(4).collect();
                while l.len() < 4 {
                    l.push('0');
                }
                lang = l;
            }
        }
        ordered.push(name);
    }

    let cnt = ordered.len().min(99);
    let c_flag = if has_cookie { 'c' } else { 'n' };
    let r_flag = if has_referer { 'r' } else { 'n' };
    let mut hasher = Sha256::new();
    hasher.update(ordered.join(",").as_bytes());
    let digest = hex::encode(hasher.finalize());
    let order_hash = &digest[..12];
    format!("{m}11{c_flag}{r_flag}{cnt:02}{lang}_{order_hash}")
}

/// Extracts any stolen Klarion `kg_canary_*` credential from request headers.
pub fn extract_canary_token(headers: &HeaderMap) -> Option<String> {
    if let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        let trimmed = auth.trim();
        if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("Bearer ") {
            let tok = trimmed[7..].trim();
            if tok.starts_with("kg_canary_") && tok.len() <= 128 {
                return Some(tok.to_string());
            }
        }
    }
    for hdr in ["x-api-key", "x-klarion-canary", "x-auth-token"] {
        if let Some(val) = headers.get(hdr).and_then(|v| v.to_str().ok()) {
            let tok = val.trim();
            if tok.starts_with("kg_canary_") && tok.len() <= 128 {
                return Some(tok.to_string());
            }
        }
    }
    None
}

fn strip_zero_width(s: &str) -> String {
    s.chars()
        .filter(|&c| !matches!(c, '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{feff}' | '\u{00ad}'))
        .collect()
}

/// Builds a bounded (<= 1024-byte) probe sample from query, auth header and body snippet.
pub fn extract_probe_sample(
    raw_query: Option<&str>,
    headers: &HeaderMap,
    body_snippet: &str,
) -> Option<String> {
    let mut parts: Vec<String> = Vec::with_capacity(3);
    if let Some(q) = raw_query.filter(|s| !s.is_empty()) {
        parts.push(q.to_string());
    }
    if let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if auth.to_ascii_lowercase().contains("eyj") {
            parts.push(truncate_utf8_bytes(auth, 256).to_string());
        }
    }
    if !body_snippet.is_empty() {
        let stripped = strip_zero_width(body_snippet);
        let lower = stripped.to_ascii_lowercase();
        let mut chosen: Option<String> = None;

        'outer: for markers in [TIER1_MARKERS, TIER2_MARKERS] {
            for &marker in markers {
                if let Some(idx) = lower.find(marker) {
                    let mut start = idx.saturating_sub(96);
                    while start > 0 && !stripped.is_char_boundary(start) {
                        start -= 1;
                    }
                    chosen = Some(truncate_utf8_bytes(&stripped[start..], 640).to_string());
                    break 'outer;
                }
            }
        }
        parts.push(chosen.unwrap_or_else(|| truncate_utf8_bytes(&stripped, 512).to_string()));
    }
    if parts.is_empty() {
        return None;
    }
    let joined = parts.join(" ");
    Some(truncate_utf8_bytes(&joined, 1024).to_string())
}

fn sign_hmac(secret: &str, msg: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key size");
    mac.update(msg);
    hex::encode(mac.finalize().into_bytes())
}

/// Translates a Klarion Guard decision into an Axum HTTP [`Response`] when intercepted.
/// Returns `None` when the request should proceed to the origin handler.
pub fn decision_to_response(method: &str, d: &Decision) -> Option<Response> {
    if d.action.is_empty() || d.action == "allow" {
        return None;
    }

    let mut builder = Response::builder()
        .header(header::CACHE_CONTROL, "private, no-store")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header("X-Robots-Tag", "noindex, nofollow");

    if let Some(wait) = d.wait.filter(|&w| w > 0) {
        builder = builder.header(header::RETRY_AFTER, wait.to_string());
    }

    let (status, content_type, body_bytes): (StatusCode, &'static str, Vec<u8>) = match d.action.as_str() {
        "throttle" => (
            StatusCode::TOO_MANY_REQUESTS,
            "application/json",
            br#"{"error":"Request budget exhausted"}"#.to_vec(),
        ),
        "block" => {
            if d.reason == "step-up-required" {
                builder = builder.header(header::WWW_AUTHENTICATE, "Klarion-StepUp");
                (
                    StatusCode::UNAUTHORIZED,
                    "application/json",
                    br#"{"error":"step_up_required"}"#.to_vec(),
                )
            } else {
                (
                    StatusCode::FORBIDDEN,
                    "application/json",
                    br#"{"error":"Temporarily restricted"}"#.to_vec(),
                )
            }
        }
        "decoy" => {
            builder = builder
                .header(header::REFERRER_POLICY, "no-referrer")
                .header(
                    header::CONTENT_SECURITY_POLICY,
                    "default-src 'none'; frame-ancestors 'none'; sandbox",
                );
            match &d.payload {
                Some(serde_json::Value::String(txt)) => {
                    (StatusCode::OK, "text/plain; charset=utf-8", txt.as_bytes().to_vec())
                }
                Some(val) => {
                    let bytes = serde_json::to_vec(val)
                        .unwrap_or_else(|_| br#"{"status":"ok"}"#.to_vec());
                    (StatusCode::OK, "application/json", bytes)
                }
                None => (StatusCode::OK, "application/json", br#"{"status":"ok"}"#.to_vec()),
            }
        }
        _ => return None,
    };

    let body = if method.eq_ignore_ascii_case("HEAD") {
        Body::empty()
    } else {
        Body::from(body_bytes)
    };

    builder
        .status(status)
        .header(header::CONTENT_TYPE, HeaderValue::from_static(content_type))
        .body(body)
        .ok()
}

/// Axum 0.8 middleware wrapping routes with Klarion Guard Anti-AI-Agent protection.
pub async fn klarion_middleware(
    State(client): State<KlarionClient>,
    req: Request,
    next: Next,
) -> Response {
    let cfg = client.config();
    let (parts, mut body) = req.into_parts();

    let mut raw_path = parts.uri.path().to_string();
    if cfg.trust_proxy_headers {
        if let Some(ov) = parts
            .headers
            .get("x-original-url")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
        {
            raw_path = ov.to_string();
        } else if let Some(rw) = parts
            .headers
            .get("x-rewrite-url")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
        {
            raw_path = rw.to_string();
        }
    }

    let path = sanitize_gateway_path(&raw_path);
    if cfg.exclude_paths.iter().any(|ex| path.starts_with(ex)) {
        return next.run(Request::from_parts(parts, body)).await;
    }

    // Deterministic header pairs for JA4H
    let mut header_entries: Vec<(String, String)> = parts
        .headers
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    header_entries.sort_by(|a, b| a.0.cmp(&b.0));
    let header_refs: Vec<(&str, &str)> = header_entries
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    let eff_method = resolve_effective_method(&parts.method, &parts.headers);
    let mut body_snippet = String::new();
    if matches!(eff_method.as_str(), "POST" | "PUT" | "PATCH") {
        let ct = parts
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ct.contains("json") || ct.contains("text") || ct.contains("form-urlencoded") {
            let content_len_ok = parts
                .headers
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<usize>().ok())
                .map(|n| n <= MAX_BODY_INSPECT_BYTES);
            let hint_ok = body
                .size_hint()
                .upper()
                .map(|u| u <= MAX_BODY_INSPECT_BYTES as u64)
                .unwrap_or(false);

            if content_len_ok.unwrap_or(hint_ok) {
                if let Ok(bytes) = axum::body::to_bytes(body, MAX_BODY_INSPECT_BYTES).await {
                    body_snippet = String::from_utf8_lossy(&bytes).into_owned();
                    body = Body::from(bytes);
                } else {
                    body = Body::empty();
                }
            }
        }
    }

    let missing_browser = !parts.headers.contains_key(header::ACCEPT_LANGUAGE)
        && !parts.headers.contains_key("sec-fetch-mode")
        && !parts.headers.contains_key("sec-ch-ua");

    let peer_addr = parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let verified = parts.extensions.get::<VerifiedIdentity>().cloned();

    let mut input = EvaluateInput {
        ip: extract_client_ip(&parts.headers, peer_addr, cfg.trust_proxy_headers),
        path,
        method: eff_method.clone(),
        user_agent: parts
            .headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string),
        sec_ch_ua: parts
            .headers
            .get("sec-ch-ua")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string),
        ja4h: Some(compute_ja4h(&eff_method, &header_refs)),
        missing_browser_headers: missing_browser,
        canary_token: extract_canary_token(&parts.headers),
        probe_sample: extract_probe_sample(parts.uri.query(), &parts.headers, &body_snippet),
        identity: None,
        session: None,
        verified_at_ms: None,
    };

    if let Some(v) = verified {
        input.identity = Some(v.identity);
        input.verified_at_ms = v.verified_at_ms;
        input.session = v.session;
    }

    let dec = client.evaluate(&input).await;
    if let Some(resp) = decision_to_response(&eff_method, &dec) {
        return resp;
    }

    next.run(Request::from_parts(parts, body)).await
}
