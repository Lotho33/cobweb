//! M4: FlareSolverr both directions.
//!  - inbound: `POST /v1` runs the (mock) browser tier and answers FS-shaped
//!  - outbound: an unsolved challenge is delegated to an external FS (wiremock)
//!    and the browser tier is retried with the cookies it returned

#![cfg(feature = "flaresolverr")]

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::net::TcpListener;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use cobweb::blocklist::Blocklist;
use cobweb::browser::mock::{MockEngine, SniffScript};
use cobweb::browser::BrowserEngine;
use cobweb::config::{BlocklistConfig, Config, SettingsConfig};
use cobweb::egress::EgressRegistry;
use cobweb::fastpath::WreqClient;
use cobweb::jar::Jar;
use cobweb::settings::RuntimeSettings;
use cobweb::state::AppState;

struct App {
    base: String,
    upstream: MockServer,
    jar_dir: tempfile::TempDir,
    http: wreq::Client,
}

impl App {
    async fn spawn(engine: Option<MockEngine>, fs_endpoint: Option<String>) -> Self {
        let upstream = MockServer::start().await;
        let jar_dir = tempfile::tempdir().unwrap();
        let fs_line = match fs_endpoint {
            Some(e) => format!("[flaresolverr]\nendpoint = \"{e}\"\n"),
            None => String::new(),
        };
        let cfg = Config::parse(&format!(
            "[server]\nport = 0\nallow_private_targets = true\n[jar]\npath = {:?}\n[egress.direct]\nproxy = \"\"\n{fs_line}",
            jar_dir.path()
        ))
        .unwrap();

        let egress = EgressRegistry::from_config(&cfg).unwrap();
        let jar = Jar::new(jar_dir.path().to_path_buf(), Duration::from_secs(2700), 3);
        let browser = engine.map(|e| Arc::new(e) as Arc<dyn BrowserEngine>);
        let settings = Arc::new(RuntimeSettings::new(SettingsConfig::default()));
        let state = AppState::new(
            cfg,
            egress,
            jar,
            Arc::new(WreqClient::new(true, settings.clone())),
            browser,
            Arc::new(Blocklist::new(BlocklistConfig::default())),
            settings,
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = cobweb::serve_on(state, listener).await;
        });
        Self {
            base: format!("http://{addr}"),
            upstream,
            jar_dir,
            http: wreq::Client::new(),
        }
    }

    async fn v1(&self, body: Value) -> Value {
        self.http
            .post(format!("{}/v1", self.base))
            .json(&body)
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()
    }

    fn jar_files(&self) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(self.jar_dir.path())
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|n| n.ends_with(".json"))
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    }
}

// ─── inbound ───────────────────────────────────────────────────────────────

#[tokio::test]
async fn inbound_request_get_returns_flaresolverr_shape() {
    let engine = MockEngine::default().nav_html("<html><body>real page</body></html>");
    let app = App::spawn(Some(engine), None).await;

    let out = app
        .v1(json!({ "cmd": "request.get", "url": "https://example.com/x", "maxTimeout": 20000 }))
        .await;

    assert_eq!(out["status"], json!("ok"), "{out}");
    assert_eq!(out["solution"]["status"], json!(200));
    assert!(out["solution"]["response"]
        .as_str()
        .unwrap()
        .contains("real page"));
    assert!(out["solution"]["userAgent"]
        .as_str()
        .unwrap()
        .contains("Chrome"));
    assert!(out["version"].as_str().unwrap().starts_with("cobweb-"));
    // the mock's storage cookie made it into the solution
    let names: Vec<_> = out["solution"]["cookies"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"cf_clearance"));
}

#[tokio::test]
async fn inbound_request_get_on_challenge_is_an_error() {
    let engine = MockEngine::with_sniff(SniffScript::Challenge); // navigate() flags challenge
    let app = App::spawn(Some(engine), None).await;

    let out = app
        .v1(json!({ "cmd": "request.get", "url": "https://example.com/blocked" }))
        .await;
    assert_eq!(out["status"], json!("error"), "{out}");
    assert!(
        out["solution"].is_object(),
        "challenge still returns the page"
    );
}

#[tokio::test]
async fn inbound_without_a_browser_is_an_error() {
    let app = App::spawn(None, None).await;
    let out = app
        .v1(json!({ "cmd": "request.get", "url": "https://example.com/" }))
        .await;
    assert_eq!(out["status"], json!("error"));
    assert!(out["message"].as_str().unwrap().contains("chromium"));
}

#[tokio::test]
async fn inbound_sessions_lifecycle() {
    let app = App::spawn(Some(MockEngine::default()), None).await;

    let c = app
        .v1(json!({ "cmd": "sessions.create", "session": "acme" }))
        .await;
    assert_eq!(c["status"], json!("ok"));
    assert_eq!(c["session"], json!("acme"));

    let l = app.v1(json!({ "cmd": "sessions.list" })).await;
    assert_eq!(l["sessions"], json!(["acme"]));

    let d = app
        .v1(json!({ "cmd": "sessions.destroy", "session": "acme" }))
        .await;
    assert_eq!(d["status"], json!("ok"));

    let l = app.v1(json!({ "cmd": "sessions.list" })).await;
    assert_eq!(l["sessions"], json!([]));
}

// ─── outbound (tier 3b) ────────────────────────────────────────────────────

#[tokio::test]
async fn outbound_delegate_solves_then_browser_retry_wins() {
    // external FlareSolverr: returns a cf_clearance cookie.
    let fs = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "ok",
            "message": "",
            "solution": {
                "url": "https://vix.example/",
                "status": 200,
                "headers": {},
                "response": "<html>ok</html>",
                "userAgent": "Mozilla/5.0 FS",
                "cookies": [
                    { "name": "cf_clearance", "value": "from-flaresolverr", "domain": ".vix.example", "path": "/", "secure": true, "httpOnly": true }
                ]
            }
        })))
        .mount(&fs)
        .await;

    // browser tier: challenge on the first sniff, hit on the retry.
    let engine = MockEngine::with_sniffs(vec![
        SniffScript::Challenge,
        SniffScript::Hit {
            url: "https://cdn.vix.example/master.m3u8".into(),
            headers: vec![("referer".into(), "https://vix.example/".into())],
        },
    ]);
    let app = App::spawn(Some(engine.clone()), Some(fs.uri())).await;

    // fast path must escalate: serve a Cloudflare interstitial.
    Mock::given(method("GET"))
        .and(path("/e"))
        .respond_with(
            ResponseTemplate::new(403)
                .insert_header("server", "cloudflare")
                .set_body_string("<title>Just a moment...</title>"),
        )
        .mount(&app.upstream)
        .await;

    let (status, body) = {
        let resp = app
            .http
            .post(format!("{}/v1/resolve", app.base))
            .json(&json!({ "url": format!("{}/e", app.upstream.uri()), "mode": "auto" }))
            .send()
            .await
            .unwrap();
        (resp.status().as_u16(), resp.json::<Value>().await.unwrap())
    };

    assert_eq!(status, 200, "body: {body}");
    assert_eq!(body["via_tier"], json!("flaresolverr"));
    assert_eq!(engine.pauses(), 1, "our browser must be down meanwhile");
    assert!(body["stream_url"]
        .as_str()
        .unwrap()
        .ends_with("/master.m3u8"));

    // the delegate's cookie is now in the jar
    let files = app.jar_files();
    assert_eq!(files.len(), 1, "{files:?}");
    let jar = std::fs::read_to_string(app.jar_dir.path().join(&files[0])).unwrap();
    assert!(jar.contains("from-flaresolverr"), "jar: {jar}");
}

/// An external FlareSolverr that answers with `body`, after `delay`.
async fn flaresolverr(body: Value, delay: Duration) -> MockServer {
    let fs = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(body)
                .set_delay(delay),
        )
        .mount(&fs)
        .await;
    fs
}

fn solved() -> Value {
    json!({
        "status": "ok",
        "message": "",
        "solution": {
            "url": "https://vix.example/",
            "status": 200,
            "response": "<html>ok</html>",
            "userAgent": "Mozilla/5.0 FS",
            "cookies": [{ "name": "cf_clearance", "value": "from-flaresolverr", "domain": "127.0.0.1", "path": "/" }]
        }
    })
}

/// Challenged on the first sniff only.
fn challenged_once() -> MockEngine {
    MockEngine::with_sniffs(vec![
        SniffScript::Challenge,
        SniffScript::Hit {
            url: "https://cdn.vix.example/master.m3u8".into(),
            headers: vec![],
        },
    ])
}

async fn posts(fs: &MockServer) -> usize {
    let r = fs.received_requests().await.unwrap();
    r.iter().filter(|r| r.method.as_str() == "POST").count()
}

impl App {
    /// `/v1/sniff` with a pattern that goes straight to the browser.
    async fn sniff(&self, client_timeout: Duration) -> Option<(u16, Value)> {
        let r = self
            .http
            .post(format!("{}/v1/sniff", self.base))
            .timeout(client_timeout)
            .json(&json!({
                "trigger_url": format!("{}/e", self.upstream.uri()),
                "url_pattern": "*master*",
                "timeout_ms": 20000
            }))
            .send()
            .await
            .ok()?;
        Some((r.status().as_u16(), r.json().await.ok()?))
    }

    fn jar_text(&self) -> String {
        self.jar_files()
            .iter()
            .map(|f| std::fs::read_to_string(self.jar_dir.path().join(f)).unwrap())
            .collect()
    }
}

const PATIENT: Duration = Duration::from_secs(30);

#[tokio::test]
async fn sniff_delegates_a_challenge_too() {
    let fs = flaresolverr(solved(), Duration::ZERO).await;
    let engine = challenged_once();
    let app = App::spawn(Some(engine.clone()), Some(fs.uri())).await;

    let (status, body) = app.sniff(PATIENT).await.unwrap();
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["intercepted_url"],
        json!("https://cdn.vix.example/master.m3u8")
    );
    assert_eq!((posts(&fs).await, engine.pauses()), (1, 1));
    assert!(app.jar_text().contains("from-flaresolverr"));
}

#[tokio::test]
async fn delegate_cookies_survive_a_caller_that_hangs_up() {
    let fs = flaresolverr(solved(), Duration::from_millis(1500)).await;
    let app = App::spawn(Some(challenged_once()), Some(fs.uri())).await;

    assert!(app.sniff(Duration::from_millis(500)).await.is_none());
    assert!(!app.jar_text().contains("from-flaresolverr"));
    tokio::time::timeout(Duration::from_secs(10), async {
        while !app.jar_text().contains("from-flaresolverr") {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the delegation finishes without its caller");

    let (status, body) = app.sniff(PATIENT).await.unwrap();
    assert_eq!(status, 200, "{body}");
    assert_eq!(posts(&fs).await, 1);
}

#[tokio::test]
async fn a_stopped_delegate_leaves_our_browser_alone() {
    // Nothing listens on port 1; a just-freed port could go to another test.
    let endpoint = "http://127.0.0.1:1".to_string();
    let engine = MockEngine::with_sniff(SniffScript::Challenge);
    let app = App::spawn(Some(engine.clone()), Some(endpoint)).await;

    let started = std::time::Instant::now();
    let (status, body) = app.sniff(PATIENT).await.unwrap();
    assert_eq!(status, 422, "{body}");
    assert_eq!(engine.pauses(), 0);
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn a_site_the_delegate_cannot_solve_is_not_retried_at_once() {
    let mut no_cookies = solved();
    no_cookies["solution"]["cookies"] = json!([]);
    let mut still_up = solved();
    still_up["solution"]["response"] = json!("<title>Just a moment...</title>");
    let refused = json!({ "status": "error", "message": "could not solve" });

    for answer in [refused, no_cookies, still_up] {
        let fs = flaresolverr(answer.clone(), Duration::ZERO).await;
        let engine = MockEngine::with_sniff(SniffScript::Challenge);
        let app = App::spawn(Some(engine.clone()), Some(fs.uri())).await;
        for _ in 0..2 {
            let (status, body) = app.sniff(PATIENT).await.unwrap();
            assert_eq!(status, 422, "{answer} -> {body}");
        }
        assert_eq!((posts(&fs).await, engine.pauses()), (1, 1), "{answer}");
        assert_eq!(engine.acquired(), 2, "nothing to retry with: {answer}");
    }
}

#[tokio::test]
async fn concurrent_challenges_on_one_site_share_a_delegation() {
    let fs = flaresolverr(solved(), Duration::from_millis(500)).await;
    let hit = SniffScript::Hit {
        url: "https://cdn.vix.example/master.m3u8".into(),
        headers: vec![],
    };
    let engine = MockEngine::with_sniffs(vec![SniffScript::Challenge, SniffScript::Challenge, hit]);
    let app = App::spawn(Some(engine), Some(fs.uri())).await;

    let (a, b) = tokio::join!(app.sniff(PATIENT), app.sniff(PATIENT));
    assert_eq!((a.unwrap().0, b.unwrap().0), (200, 200));
    assert_eq!(posts(&fs).await, 1);
}
