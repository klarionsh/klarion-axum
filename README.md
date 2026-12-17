# klarion-axum

Rust client and Axum 0.8 middleware for [Klarion Guard](https://klarion.sh).

## Install

```bash
cargo add klarion-axum
```

## Usage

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

    let client = KlarionClient::new(cfg).expect("valid config");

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

If an upstream auth layer verifies a session, insert `klarion_axum::VerifiedIdentity` into request extensions so Klarion can apply per-account limits and step-up rules:

```rust
req.extensions_mut().insert(klarion_axum::VerifiedIdentity {
    identity: pre_hashed_64_char_hex_id,
    verified_at_ms: Some(verified_unix_ms),
    session: Some(session_hash),
});
```

## Defaults

Requests are signed with HMAC-SHA256 and responses are checked in constant time via `X-Guard-Response-Mac` (`v1`). Timeouts default to 150 ms and fail open unless `fail_closed` is set to `true`.

## License

MIT
