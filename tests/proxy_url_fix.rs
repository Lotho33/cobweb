//! Regression: a malformed caller-supplied `proxy_url` must not echo its
//! credentials back in the 400 body — `IntoResponse` logs the same string, so
//! a proxy password would end up in the service logs too.

use serde_json::json;
use tokio::net::TcpListener;

use cobweb::config::Config;
use cobweb::state::AppState;

const SECRET: &str = "sup3rs3cret-token";
/// userinfo plus a space, so `Url::parse` fails and the error path is taken.
const MALFORMED_PROXY: &str = "http://bot:sup3rs3cret-token @exa mple.invalid:8080";

async fn spawn() -> (String, tempfile::TempDir) {
    let jar_dir = tempfile::tempdir().unwrap();
    let cfg = Config::parse(&format!(
        r#"
        [server]
        port = 0
        browser_engine = "none"
        allow_private_targets = true
        [jar]
        path = {:?}
        [egress.direct]
        proxy = ""
        "#,
        jar_dir.path()
    ))
    .unwrap();

    let state = AppState::from_config(cfg).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = cobweb::serve_on(state, listener).await;
    });

    (format!("http://{addr}"), jar_dir)
}

#[tokio::test]
async fn malformed_proxy_url_does_not_echo_credentials() {
    let (base, _jar) = spawn().await;
    let http = wreq::Client::new();

    for path in ["/v1/fetch", "/v1/resolve"] {
        let resp = http
            .post(format!("{base}{path}"))
            .json(&json!({ "url": "https://example.invalid/", "proxy_url": MALFORMED_PROXY }))
            .send()
            .await
            .expect("request must reach cobweb");
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap();

        assert_eq!(status, 400, "{path} must reject a malformed proxy_url");
        assert!(
            !body.contains(SECRET),
            "{path} leaked the proxy credentials in the error body: {body}"
        );
    }
}
