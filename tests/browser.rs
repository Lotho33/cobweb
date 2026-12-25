//! M2a: tier-3 (browser) wiring, driven by the in-memory `MockEngine` — no
//! Chromium. Proves the fast-path -> tier-3 escalation and the /v1/sniff,
//! /v1/eval handlers.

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
    engine: Arc<MockEngine>,
    http: wreq::Client,
}

impl App {
    async fn spawn(engine: MockEngine) -> Self {
        let upstream = MockServer::start().await;
        let jar_dir = tempfile::tempdir().unwrap();
        let cfg = Config::parse(&format!(
            "[server]\nport = 0\nallow_private_targets = true\n[jar]\npath = {:?}\n[egress.direct]\nproxy = \"\"\n",
            jar_dir.path()
        ))
        .unwrap();
        let egress = EgressRegistry::from_config(&cfg).unwrap();
        let jar = Jar::new(jar_dir.path().to_path_buf(), Duration::from_secs(2700), 3);
        let engine = Arc::new(engine);
        let settings = Arc::new(RuntimeSettings::new(SettingsConfig::default()));
        let state = AppState::new(
            cfg,
            egress,
            jar,
            Arc::new(WreqClient::new(true, settings.clone())),
            Some(engine.clone() as Arc<dyn BrowserEngine>),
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
            engine,
            http: wreq::Client::new(),
        }
    }

    /// Mount a plain (no-manifest) page at `/e` so the fast path always escalates.
    async fn plain_page(&self) -> String {
        Mock::given(method("GET"))
            .and(path("/e"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("<html><body>spa shell</body></html>"),
            )
            .mount(&self.upstream)
            .await;
        format!("{}/e", self.upstream.uri())
    }

    async fn post(&self, path: &str, body: Value) -> (u16, Value) {
        let resp = self
            .http
            .post(format!("{}{path}", self.base))
            .json(&body)
            .send()
            .await
            .unwrap();
        (
            resp.status().as_u16(),
            resp.json::<Value>().await.unwrap_or(Value::Null),
        )
    }

    async fn get(&self, path: &str) -> (u16, Value) {
        let resp = self
            .http
            .get(format!("{}{path}", self.base))
            .send()
            .await
            .unwrap();
        (
            resp.status().as_u16(),
            resp.json::<Value>().await.unwrap_or(Value::Null),
        )
    }

    fn jar_files(&self) -> usize {
        std::fs::read_dir(self.jar_dir.path())
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .filter(|e| e.file_name().to_string_lossy().ends_with(".json"))
                    .count()
            })
            .unwrap_or(0)
    }
}

fn hit(url: &str) -> SniffScript {
    SniffScript::Hit {
        url: url.to_string(),
        headers: vec![
            ("user-agent".into(), "Mozilla/5.0 (X11) Chrome/147".into()),
            ("referer".into(), "https://example.com/movie/550".into()),
            ("x-requested-with".into(), "XMLHttpRequest".into()),
        ],
    }
}

#[tokio::test]
async fn fast_path_fails_then_browser_sniff_resolves() {
    let app = App::spawn(MockEngine::with_sniff(hit(
        "https://cdn.example/live/master.m3u8?t=1",
    )))
    .await;
    let url = app.plain_page().await;

    let (status, body) = app.post("/v1/resolve", json!({ "url": url })).await;
    assert_eq!(status, 200, "body: {body}");
    assert_eq!(body["via_tier"], json!("browser"));
    assert_eq!(body["kind"], json!("hls"));
    assert!(body["stream_url"]
        .as_str()
        .unwrap()
        .ends_with("/live/master.m3u8?t=1"));
    // safelisted replay headers came through; hop-by-hop junk did not
    assert_eq!(
        body["headers"]["user-agent"],
        json!("Mozilla/5.0 (X11) Chrome/147")
    );
    assert_eq!(body["headers"]["x-requested-with"], json!("XMLHttpRequest"));

    assert_eq!(app.engine.acquired(), 1);
    assert_eq!(app.jar_files(), 1, "browser solve should persist the jar");
}

#[tokio::test]
async fn browser_challenge_bubbles_up_as_needs_manual_solve() {
    let app = App::spawn(MockEngine::with_sniff(SniffScript::Challenge)).await;
    let url = app.plain_page().await;

    let (status, body) = app.post("/v1/resolve", json!({ "url": url })).await;
    assert_eq!(status, 422, "body: {body}");
    assert_eq!(body["kind"], json!("needs_manual_solve"));
    assert_eq!(body["needs_manual_solve"], json!(true));
    assert_eq!(body["domain"], json!("127.0.0.1"));
}

#[tokio::test]
async fn browser_no_match_is_not_resolved() {
    let app = App::spawn(MockEngine::with_sniff(SniffScript::NoMatch)).await;
    let url = app.plain_page().await;

    let (status, body) = app.post("/v1/resolve", json!({ "url": url })).await;
    assert_eq!(status, 422, "body: {body}");
    assert_eq!(body["kind"], json!("not_resolved"));
    assert!(body["error"]
        .as_str()
        .unwrap()
        .contains("after the browser sniff"));
}

#[tokio::test]
async fn fast_mode_never_touches_the_browser() {
    let app = App::spawn(MockEngine::with_sniff(hit("https://cdn.example/x.m3u8"))).await;
    let url = app.plain_page().await;

    let (status, body) = app
        .post("/v1/resolve", json!({ "url": url, "mode": "fast" }))
        .await;
    assert_eq!(status, 422, "body: {body}");
    assert_eq!(body["kind"], json!("not_resolved"));
    assert_eq!(app.engine.acquired(), 0);
}

#[tokio::test]
async fn sniff_endpoint_returns_intercepted_url_and_headers() {
    let app = App::spawn(MockEngine::with_sniff(hit(
        "https://cdn.example/s/index.m3u8",
    )))
    .await;
    let trigger = app.plain_page().await;

    let (status, body) = app
        .post(
            "/v1/sniff",
            json!({ "trigger_url": trigger, "url_pattern": "m3u8" }),
        )
        .await;
    assert_eq!(status, 200, "body: {body}");
    assert!(body["intercepted_url"]
        .as_str()
        .unwrap()
        .ends_with("/s/index.m3u8"));
    assert_eq!(
        body["headers"]["referer"],
        json!("https://example.com/movie/550")
    );
}

#[tokio::test]
async fn eval_endpoint_returns_result_string() {
    let app =
        App::spawn(MockEngine::with_sniff(SniffScript::NoMatch).eval_result(json!("42"))).await;

    let (status, body) = app
        .post(
            "/v1/eval",
            json!({ "url": "https://example.com/movie/550", "js": "6*7" }),
        )
        .await;
    assert_eq!(status, 200, "body: {body}");
    assert_eq!(body["result"], json!("42"));
}

#[tokio::test]
async fn health_reports_the_mock_engine() {
    let app = App::spawn(MockEngine::default()).await;
    let (status, body) = app.get("/health").await;
    assert_eq!(status, 200);
    assert_eq!(body["engine"], json!("mock"));
    assert_eq!(body["fast_engine"], json!("wreq"));
}

#[tokio::test]
async fn engine_unavailable_is_a_clean_error() {
    let app = App::spawn(MockEngine::unavailable()).await;
    let url = app.plain_page().await;

    let (status, body) = app.post("/v1/resolve", json!({ "url": url })).await;
    assert_eq!(status, 502, "body: {body}");
    assert_eq!(body["kind"], json!("browser"));
}

// ─── /v1/sniff answered from the page's HTML ────────────────────────────────

const PLAYLIST: &str = "#EXTM3U\n#EXTINF:4,\nseg.ts\n";

/// `/watch` frames `/player`, whose HTML names `/live/a.m3u8`. Both the page
/// and the player want a Referer, like a real embed.
async fn embed_pages(app: &App) -> Value {
    for (at, referer, html) in [
        (
            "/watch",
            "https://site.example/".to_string(),
            r#"<iframe src="/player"></iframe>"#,
        ),
        (
            "/player",
            format!("{}/watch", app.upstream.uri()),
            r#"<script>x({file:"/live/a.m3u8?t=1"})</script>"#,
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(at))
            .and(wiremock::matchers::header("referer", referer.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_string(html))
            .mount(&app.upstream)
            .await;
    }
    json!({
        "trigger_url": format!("{}/watch", app.upstream.uri()),
        "url_pattern": "*.m3u8*",
        "referer": "https://site.example/",
    })
}

async fn metrics(app: &App) -> String {
    let r = app.http.get(format!("{}/metrics", app.base)).send().await;
    r.unwrap().text().await.unwrap()
}

#[tokio::test]
async fn sniff_reads_the_manifest_from_an_iframe_without_a_browser() {
    let app = App::spawn(MockEngine::with_sniff(SniffScript::NoMatch)).await;
    let req = embed_pages(&app).await;
    Mock::given(method("GET"))
        .and(path("/live/a.m3u8"))
        .respond_with(ResponseTemplate::new(200).set_body_string(PLAYLIST))
        .mount(&app.upstream)
        .await;

    let (status, body) = app.post("/v1/sniff", req).await;
    assert_eq!(status, 200, "body: {body}");
    let up = app.upstream.uri();
    assert_eq!(
        body["intercepted_url"],
        json!(format!("{up}/live/a.m3u8?t=1"))
    );
    assert_eq!(body["headers"]["referer"], json!(format!("{up}/player")));
    assert_eq!(app.engine.acquired(), 0);
    assert_eq!(
        app.jar_files(),
        0,
        "the fast client's UA must not be pinned"
    );

    // The User-Agent handed back is the one every request really carried.
    for r in app.upstream.received_requests().await.unwrap() {
        assert_eq!(
            body["headers"]["user-agent"],
            json!(r.headers["user-agent"].to_str().unwrap()),
            "{}",
            r.url
        );
        assert_eq!(
            body["headers"]["sec-ch-ua"],
            json!(r.headers["sec-ch-ua"].to_str().unwrap())
        );
    }
    let m = metrics(&app).await;
    assert!(m.contains("cobweb_tier_runs_total{tier=\"fastpath\",outcome=\"resolved\"} 1"));
}

/// Once Chromium has pinned its User-Agent in the jar, plain-HTTP requests must
/// not carry another version's or platform's client hints next to it.
#[tokio::test]
async fn plain_http_requests_name_one_browser_only() {
    let app = App::spawn(MockEngine::with_sniff(SniffScript::Hit {
        url: "https://cdn.example/b.m3u8".into(),
        headers: vec![(
            "user-agent".into(),
            "Mozilla/5.0 (X11; Linux x86_64) Chrome/153.0.0.0 Safari/537.36".into(),
        )],
    }))
    .await;
    let url = app.plain_page().await;
    let (status, _) = app.post("/v1/resolve", json!({ "url": url })).await;
    assert_eq!(status, 200);
    let (status, _) = app.post("/v1/navigate", json!({ "url": url })).await;
    assert_eq!(status, 200);

    let reqs = app.upstream.received_requests().await.unwrap();
    let last = &reqs.last().unwrap().headers;
    assert!(last["user-agent"].to_str().unwrap().contains("Chrome/153"));
    let brands: Vec<_> = last.get_all("sec-ch-ua").iter().collect();
    assert_eq!(brands.len(), 1);
    assert!(brands[0]
        .to_str()
        .unwrap()
        .contains(r#""Chromium";v="153""#));
    assert_eq!(last["sec-ch-ua-platform"], r#""Linux""#);
}

/// A URL that is refused, single-use, or not a playlist goes to the browser.
#[tokio::test]
async fn sniff_falls_back_to_the_browser_when_the_manifest_does_not_play() {
    let ok = || ResponseTemplate::new(200).set_body_string(PLAYLIST);
    for (case, first, then) in [
        (
            "refused",
            ResponseTemplate::new(403),
            ResponseTemplate::new(403),
        ),
        ("single-use", ok(), ResponseTemplate::new(403)),
        (
            "not a playlist",
            ResponseTemplate::new(200).set_body_string("<html>gone</html>"),
            ok(),
        ),
        (
            "too slow",
            ok().set_delay(Duration::from_secs(5)),
            ok().set_delay(Duration::from_secs(5)),
        ),
    ] {
        let app = App::spawn(MockEngine::with_sniff(hit("https://cdn.example/b.m3u8"))).await;
        let mut req = embed_pages(&app).await;
        req["timeout_ms"] = json!(4000);
        Mock::given(path("/live/a.m3u8"))
            .respond_with(first)
            .up_to_n_times(1)
            .mount(&app.upstream)
            .await;
        Mock::given(path("/live/a.m3u8"))
            .respond_with(then)
            .mount(&app.upstream)
            .await;

        let started = std::time::Instant::now();
        let (status, body) = app.post("/v1/sniff", req).await;
        assert_eq!(status, 200, "{case}: {body}");
        assert_eq!(
            body["intercepted_url"],
            json!("https://cdn.example/b.m3u8"),
            "{case}"
        );
        assert_eq!(app.engine.acquired(), 1, "{case}");
        assert!(started.elapsed() < Duration::from_secs(3), "{case}");
        let m = metrics(&app).await;
        assert!(
            m.contains("cobweb_tier_runs_total{tier=\"browser\",outcome=\"resolved\"} 1"),
            "{case}"
        );
    }
}

/// Requests only a page script can build, and pages that need a click, cost
/// no extra HTTP round trip before the browser.
#[tokio::test]
async fn sniff_goes_straight_to_the_browser_when_html_cannot_answer() {
    for extra in [
        json!({ "url_pattern": "*playlist-token*" }),
        json!({ "interact_js": "document.querySelector('button').click()" }),
    ] {
        let app = App::spawn(MockEngine::with_sniff(hit("https://cdn.example/b.m3u8"))).await;
        let mut req = embed_pages(&app).await;
        for (k, v) in extra.as_object().unwrap() {
            req[k] = v.clone();
        }
        let (status, body) = app.post("/v1/sniff", req).await;
        assert_eq!(status, 200, "{extra}: {body}");
        assert_eq!(app.engine.acquired(), 1, "{extra}");
        assert!(app.upstream.received_requests().await.unwrap().is_empty());
    }
}

/// A page type that needed the browser once isn't fetched again before it;
/// other pages of the same host still get their own attempt.
#[tokio::test]
async fn sniff_remembers_which_pages_need_the_browser() {
    let app = App::spawn(MockEngine::with_sniff(hit("https://cdn.example/b.m3u8"))).await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<p>player.js</p>"))
        .mount(&app.upstream)
        .await;
    let mut fetched = Vec::new();
    for page in ["/cast/1", "/cast/2", "/embed/1"] {
        let url = format!("{}{page}", app.upstream.uri());
        let req = json!({ "trigger_url": url, "url_pattern": "*.m3u8*" });
        let (status, body) = app.post("/v1/sniff", req).await;
        assert_eq!(status, 200, "{body}");
        fetched.push(app.upstream.received_requests().await.unwrap().len());
    }
    assert_eq!(fetched, [1, 1, 2]);
}
