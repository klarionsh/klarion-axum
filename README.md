# klarion-axum

Official Rust and Axum 0.8 middleware SDK for **Klarion Guard Cloud** (`https://klarion.sh`) and **Klarion Self-Hosted Enterprise**.

Protects Rust web services against autonomous AI pentest agents, credential-stuffing fleets, SSRF/SQLi/prototype-pollution probes and stolen canary token replay with sub-millisecond overhead.

## Features

- **Anti-AI-Agent telemetry parity**: deterministic JA4H fingerprinting, missing-browser-header scoring, `kg_canary_*` honeytoken detection and bounded 256 KiB Tier 1/Tier 2 payload probe sampling with zero-width character stripping.
- **Cryptographic gateway channel**: per-request HMAC-SHA256 signing (`X-Guard-Time`, `X-Guard-Nonce` and `X-Guard-Signature`) plus constant-time `v1` response MAC verification (`X-Guard-Response-Mac`).
- **Hardened HTTP parsing**: rightmost valid `X-Forwarded-For` extraction behind `trust_proxy_headers`, safe-to-unsafe method-override smuggling detection and UTF-8 char-boundary truncation.
- **Fail-open by default**: strict 150 ms gateway budget with optional `fail_closed` mode for high-security endpoints.

## Install

```bash
cargo add klarion-axum
```

## Axum 0.8 Quick Start

```rust
use axum::{middleware, routing::get, Router};
use klarion_axum::{klarion_middleware, KlarionClient, KlarionConfig};
use std::net::SocketAddr;

#[tokio::main]
async fn main() {
    let mut cfg = KlarionConfig::new(
        std::env::var("KLARION_SITE").expect("KLARION_SITE"),
        std::env::var("KLARION_SECRET").expect("KLARION_SECRET"),
    );
    cfg.trust_proxy_headers = true;

    let client = KlarionClient::new(cfg).expect("valid Klarion config");

    let app = Router::new()
        .route("/api/profile", get(|| async { "ok" }))
        .layer(middleware::from_fn_with_state(client, klarion_middleware));

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await.unwrap();
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .unwrap();
}
```

## Passing Verified User Identities

If an upstream authentication layer verifies a session, insert `klarion_axum::VerifiedIdentity` into request extensions so Klarion can apply per-account protections and step-up checks:

```rust
req.extensions_mut().insert(klarion_axum::VerifiedIdentity {
    identity: pre_hashed_64_char_hex_id,
    verified_at_ms: Some(verified_unix_ms),
    session: Some(session_hash),
});
```

## License

MIT
