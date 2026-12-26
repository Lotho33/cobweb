//! M2b: the hand-rolled CDP client + a real Chromium.
//!
//! The Chromium-driven tests skip themselves when no browser is on PATH (or
//! when `COBWEB_SKIP_BROWSER_TESTS` is set), so `cargo test` stays green on a
//! bare box and on hosted CI runners where a preinstalled headless Chrome
//! can't bring up CDP. The devcontainer runs them for real.

use std::sync::Arc;
use std::time::Duration;

use url::Url;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use cobweb::blocklist::Blocklist;
use cobweb::browser::{BrowserEngine, CdpEngine, ContextOptions};
use cobweb::config::{BlocklistConfig, BrowserConfig};
use cobweb::egress::Egress;
use cobweb::pipeline::build_globset;

/// `[blocklist]` disabled — these tests exercise the CDP layer itself, not
/// tracker blocking.
fn no_blocklist() -> Arc<Blocklist> {
    Arc::new(Blocklist::new(BlocklistConfig::default()))
}

/// Structural guarantee: the CDP layer must never *call* the Runtime domain's
/// `enable` (DESIGN.md §3). Matches the quoted method name as it would appear in
/// a `call("Runtime.enable", …)`, so prose mentioning it is fine. Always runs.
#[test]
fn cdp_layer_never_enables_the_runtime_domain() {
    for (name, src) in [
        ("cdp.rs", include_str!("../src/browser/cdp.rs")),
        (
            "cdp_engine.rs",
            include_str!("../src/browser/cdp_engine.rs"),
        ),
        ("chromium.rs", include_str!("../src/browser/chromium.rs")),
    ] {
        assert!(
            !src.contains(r#""Runtime.enable""#),
            "{name} calls Runtime.enable"
        );
    }
}

fn have_chromium() -> bool {
    // Hosted CI runners (GitHub `ubuntu-latest`) ship `google-chrome-stable` on
    // PATH but its headless launch never brings CDP up in that sandbox. Let CI
    // opt out explicitly rather than fight the runner.
    if std::env::var_os("COBWEB_SKIP_BROWSER_TESTS").is_some() {
        return false;
    }
    std::env::var_os("PATH")
        .map(|paths| {
            std::env::split_paths(&paths).any(|dir| {
                [
                    "chromium",
                    "chromium-browser",
                    "google-chrome",
                    "google-chrome-stable",
                ]
                .iter()
                .any(|b| dir.join(b).is_file())
            })
        })
        .unwrap_or(false)
}

fn headless_cfg() -> BrowserConfig {
    BrowserConfig::default()
}

async fn ctx_opts() -> ContextOptions {
    ContextOptions {
        egress: Egress::direct(),
        seed: None,
        user_agent: None,
        accept_language: None,
        block_resources: true,
        block_trackers: true,
    }
}

/// wiremock's `set_body_string` forces `text/plain`; Chromium then renders the
/// markup as text and no script runs. `set_body_raw` lets us pin `text/html`.
fn html_page(body: &str) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_raw(body.as_bytes().to_vec(), "text/html")
}

#[tokio::test]
async fn sniffs_a_url_a_page_script_fetches() {
    if !have_chromium() {
        eprintln!("skip sniffs_a_url_a_page_script_fetches: no chromium on PATH");
        return;
    }

    let upstream = MockServer::start().await;
    // The page pulls the manifest as a sub-resource — a real network request
    // for the CDP sniff to catch, without depending on headless timer behaviour.
    Mock::given(method("GET"))
        .and(path("/embed"))
        .respond_with(html_page(
            r#"<html><body>player
               <script>new Image().src='/media/master.m3u8';
                       fetch('/media/master.m3u8').catch(function(){});</script>
               </body></html>"#,
        ))
        .mount(&upstream)
        .await;
    Mock::given(method("GET"))
        .and(path("/media/master.m3u8"))
        .respond_with(ResponseTemplate::new(200).set_body_string("#EXTM3U"))
        .mount(&upstream)
        .await;

    let engine = CdpEngine::new(headless_cfg(), 2, 0, true, no_blocklist()); // 0 = no idle reaper
    engine.ensure_ready().await.expect("Chromium should launch");
    let mut cx = engine
        .acquire(ctx_opts().await)
        .await
        .expect("acquire context");

    let trigger = Url::parse(&format!("{}/embed", upstream.uri())).unwrap();
    let patterns = build_globset(&["*.m3u8".to_string()]).unwrap();

    let hit = cx
        .sniff(&trigger, &patterns, Duration::from_secs(20), None, None)
        .await
        .expect("sniff should catch the fetch");
    assert!(
        hit.url.as_str().ends_with("/media/master.m3u8"),
        "got {}",
        hit.url
    );

    cx.close().await;
    engine.shutdown().await;
}

#[tokio::test]
async fn navigate_returns_post_js_dom() {
    if !have_chromium() {
        eprintln!("skip navigate_returns_post_js_dom: no chromium on PATH");
        return;
    }

    let upstream = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/p"))
        .respond_with(html_page(
            r#"<html><body><div id="x">before</div>
               <script>document.getElementById('x').textContent = 'RAN_' + (2 * 21);</script>
               </body></html>"#,
        ))
        .mount(&upstream)
        .await;

    let engine = CdpEngine::new(headless_cfg(), 2, 0, true, no_blocklist()); // 0 = no idle reaper
    let mut cx = engine.acquire(ctx_opts().await).await.expect("acquire");

    let url = Url::parse(&format!("{}/p", upstream.uri())).unwrap();
    let page = cx
        .navigate(
            &url,
            cobweb::browser::WaitFor::Load,
            Duration::from_secs(15),
        )
        .await
        .expect("navigate");

    // "RAN_42" only exists if the script actually executed (the source says
    // "RAN_' + (2 * 21)") and we're reading the live DOM, not raw markup.
    assert!(
        page.html.contains("RAN_42"),
        "DOM was not post-JS: {}",
        page.html
    );
    assert!(!page.html.contains(">before<"));
    assert!(!page.challenge);
    assert_eq!(page.final_url.path(), "/p");

    cx.close().await;
    engine.shutdown().await;
}

#[tokio::test]
async fn eval_runs_in_an_isolated_world() {
    if !have_chromium() {
        eprintln!("skip eval_runs_in_an_isolated_world: no chromium on PATH");
        return;
    }

    let upstream = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/e"))
        .respond_with(html_page("<html><body>hi</body></html>"))
        .mount(&upstream)
        .await;

    let engine = CdpEngine::new(headless_cfg(), 2, 0, true, no_blocklist()); // 0 = no idle reaper
    let mut cx = engine.acquire(ctx_opts().await).await.expect("acquire");
    let url = Url::parse(&format!("{}/e", upstream.uri())).unwrap();

    let v = cx
        .eval(&url, "2 + 40", Duration::from_secs(10))
        .await
        .expect("eval");
    assert_eq!(v.as_i64(), Some(42));

    // webdriver flag is patched by the on-new-document script
    let wd = cx
        .eval(&url, "navigator.webdriver", Duration::from_secs(10))
        .await
        .expect("eval webdriver");
    assert_eq!(wd.as_bool(), Some(false));

    cx.close().await;
    engine.shutdown().await;
}

#[tokio::test]
async fn storage_state_captures_set_cookie() {
    if !have_chromium() {
        eprintln!("skip storage_state_captures_set_cookie: no chromium on PATH");
        return;
    }

    let upstream = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/set"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "sess=abc123; Path=/; Max-Age=3600")
                .set_body_raw(b"<html><body>ok</body></html>".to_vec(), "text/html"),
        )
        .mount(&upstream)
        .await;

    let engine = CdpEngine::new(headless_cfg(), 2, 0, true, no_blocklist());
    let mut cx = engine.acquire(ctx_opts().await).await.expect("acquire");
    let url = Url::parse(&format!("{}/set", upstream.uri())).unwrap();
    cx.navigate(
        &url,
        cobweb::browser::WaitFor::Load,
        Duration::from_secs(15),
    )
    .await
    .expect("navigate");

    let state = cx.storage_state().await.expect("storage_state");
    let sess = state
        .cookies
        .iter()
        .find(|c| c.name == "sess")
        .unwrap_or_else(|| panic!("no `sess` cookie in {:?}", state.cookies));
    assert_eq!(sess.value, "abc123");
    assert!(sess.expires > 0.0, "Max-Age should give a real expiry");

    cx.close().await;
    engine.shutdown().await;
}

// Regression for the browser tier's SSRF guard (Fetch domain): with private
// targets NOT allowed, navigating to the loopback mock must be refused. The
// other tests here run with allow_private_targets = true precisely because of
// this guard — before, they used `false` and silently failed once Chromium
// was present (and skipped without it).
#[tokio::test]
async fn browser_guard_refuses_private_targets() {
    if !have_chromium() {
        eprintln!("skip browser_guard_refuses_private_targets: no chromium on PATH");
        return;
    }
    let upstream = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/p"))
        .respond_with(html_page("<html><body>internal</body></html>"))
        .mount(&upstream)
        .await;

    let engine = CdpEngine::new(headless_cfg(), 2, 0, false, no_blocklist());
    let mut cx = engine.acquire(ctx_opts().await).await.expect("acquire");
    let url = Url::parse(&format!("{}/p", upstream.uri())).unwrap();
    let res = cx
        .navigate(
            &url,
            cobweb::browser::WaitFor::Load,
            Duration::from_secs(15),
        )
        .await;
    assert!(
        res.is_err() || !res.as_ref().unwrap().html.contains("internal"),
        "loopback page loaded with the guard on"
    );
    cx.close().await;
    engine.shutdown().await;
}

// Even when private targets are allowed, a page redirecting to the cloud
// metadata address must not get there (hard-blocked range).
#[tokio::test]
async fn browser_guard_refuses_redirect_to_metadata() {
    if !have_chromium() {
        eprintln!("skip browser_guard_refuses_redirect_to_metadata: no chromium on PATH");
        return;
    }
    let upstream = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/hop"))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("location", "http://169.254.169.254/latest/meta-data/"),
        )
        .mount(&upstream)
        .await;

    let engine = CdpEngine::new(headless_cfg(), 2, 0, true, no_blocklist());
    let mut cx = engine.acquire(ctx_opts().await).await.expect("acquire");
    let url = Url::parse(&format!("{}/hop", upstream.uri())).unwrap();
    let res = cx
        .navigate(
            &url,
            cobweb::browser::WaitFor::Load,
            Duration::from_secs(15),
        )
        .await;
    if let Ok(page) = &res {
        assert_ne!(
            page.final_url.host_str(),
            Some("169.254.169.254"),
            "browser followed the redirect to the metadata address"
        );
    }
    cx.close().await;
    engine.shutdown().await;
}

// A cross-site iframe runs in its own out-of-process target. It is now
// auto-attached *paused* (`waitForDebuggerOnStart: true`) and only resumed
// by the per-context guard once its `Fetch.enable` is in place — this proves
// the resume actually happens (no hung child) and that the child's own
// requests are visible to the sniff through its adopted session.
#[tokio::test]
async fn sniffs_a_manifest_fetched_by_a_cross_site_iframe() {
    if !have_chromium() {
        eprintln!("skip sniffs_a_manifest_fetched_by_a_cross_site_iframe: no chromium on PATH");
        return;
    }

    let upstream = MockServer::start().await;
    let port = upstream.address().port();
    // Outer page on 127.0.0.1, iframe on `localhost` — a different site, so
    // Chromium's site isolation puts it in its own renderer/target.
    Mock::given(method("GET"))
        .and(path("/outer"))
        .respond_with(html_page(&format!(
            r#"<html><body><iframe src="http://localhost:{port}/child"></iframe></body></html>"#
        )))
        .mount(&upstream)
        .await;
    Mock::given(method("GET"))
        .and(path("/child"))
        .respond_with(html_page(
            r#"<html><body><script>fetch('/child/master.m3u8').catch(function(){});</script></body></html>"#,
        ))
        .mount(&upstream)
        .await;
    Mock::given(method("GET"))
        .and(path("/child/master.m3u8"))
        .respond_with(ResponseTemplate::new(200).set_body_string("#EXTM3U"))
        .mount(&upstream)
        .await;

    let engine = CdpEngine::new(headless_cfg(), 2, 0, true, no_blocklist());
    engine.ensure_ready().await.expect("Chromium should launch");
    let mut cx = engine
        .acquire(ctx_opts().await)
        .await
        .expect("acquire context");

    let trigger = Url::parse(&format!("http://127.0.0.1:{port}/outer")).unwrap();
    let patterns = build_globset(&["*.m3u8".to_string()]).unwrap();
    let hit = cx
        .sniff(&trigger, &patterns, Duration::from_secs(20), None, None)
        .await
        .expect("sniff should catch the iframe's fetch");
    assert!(
        hit.url.as_str().ends_with("/child/master.m3u8"),
        "unexpected hit: {}",
        hit.url
    );
    cx.close().await;
    engine.shutdown().await;
}

// Every `direct` context egresses through cobweb's connect-time SSRF proxy
// (`browser/egress_proxy.rs`), loopback included (`<-loopback>`). The proxy
// rewrites plain-http requests with `Connection: close`, which Chromium never
// sends on its own — so seeing it upstream proves the traffic went through
// the proxy rather than straight out of the browser.
#[tokio::test]
async fn direct_browser_traffic_rides_the_egress_proxy() {
    if !have_chromium() {
        eprintln!("skip direct_browser_traffic_rides_the_egress_proxy: no chromium on PATH");
        return;
    }
    use cobweb::browser::WaitFor;

    let upstream = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/p"))
        .respond_with(html_page("<html><body>hi</body></html>"))
        .mount(&upstream)
        .await;

    let engine = CdpEngine::new(headless_cfg(), 1, 0, true, no_blocklist());
    engine.ensure_ready().await.expect("Chromium should launch");
    let mut cx = engine.acquire(ctx_opts().await).await.expect("acquire");
    let url = Url::parse(&format!("{}/p", upstream.uri())).unwrap();
    cx.navigate(&url, WaitFor::Load, Duration::from_secs(15))
        .await
        .expect("navigate");
    cx.close().await;
    engine.shutdown().await;

    let reqs = upstream.received_requests().await.unwrap();
    let page = reqs
        .iter()
        .find(|r| r.url.path() == "/p")
        .expect("page request reached upstream");
    let conn = page
        .headers
        .get("connection")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(conn.eq_ignore_ascii_case("close"), "connection: {conn:?}");
}

/// An embed that answers a plain 403 unless the navigation carries a Referer
/// (as vixcloud does): with `referer` the sniff gets past it and catches the
/// manifest.
#[tokio::test]
async fn sniff_sends_the_referer_it_is_given() {
    if !have_chromium() {
        eprintln!("skip sniff_sends_the_referer_it_is_given: no chromium on PATH");
        return;
    }
    let upstream = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/embed"))
        .and(wiremock::matchers::header_exists("referer"))
        .respond_with(html_page(
            r#"<html><body>player
               <script>fetch('/media/master.m3u8').catch(function(){});</script>
               </body></html>"#,
        ))
        .with_priority(1)
        .mount(&upstream)
        .await;
    Mock::given(method("GET"))
        .and(path("/embed"))
        .respond_with(ResponseTemplate::new(403).set_body_raw(
            b"<html><head><title>Forbidden</title></head><body>403</body></html>".to_vec(),
            "text/html",
        ))
        .mount(&upstream)
        .await;
    Mock::given(method("GET"))
        .and(path("/media/master.m3u8"))
        .respond_with(ResponseTemplate::new(200).set_body_string("#EXTM3U"))
        .mount(&upstream)
        .await;

    let engine = CdpEngine::new(headless_cfg(), 2, 0, true, no_blocklist());
    engine.ensure_ready().await.expect("Chromium should launch");
    let mut cx = engine.acquire(ctx_opts().await).await.expect("acquire");
    let trigger = Url::parse(&format!("{}/embed", upstream.uri())).unwrap();
    let patterns = build_globset(&["*.m3u8".to_string()]).unwrap();
    let referer = format!("{}/", upstream.uri());

    let hit = cx
        .sniff(
            &trigger,
            &patterns,
            Duration::from_secs(20),
            None,
            Some(referer.as_str()),
        )
        .await
        .expect("with a Referer the embed loads and the manifest is caught");
    assert!(
        hit.url.as_str().ends_with("/media/master.m3u8"),
        "got {}",
        hit.url
    );

    cx.close().await;
    engine.shutdown().await;
}

/// A plain 403 of the top document (no Cloudflare markers, no
/// `cf-mitigated`) is the site refusing, not a challenge: `Forbidden`, and
/// well before the sniff timeout. A `cf-mitigated: challenge` 403 stays a
/// `Challenge`.
#[tokio::test]
async fn plain_403_is_forbidden_but_cf_mitigated_is_a_challenge() {
    use cobweb::browser::BrowserError;
    if !have_chromium() {
        eprintln!(
            "skip plain_403_is_forbidden_but_cf_mitigated_is_a_challenge: no chromium on PATH"
        );
        return;
    }
    let upstream = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/plain"))
        .respond_with(ResponseTemplate::new(403).set_body_raw(
            b"<html><head><title>Forbidden</title></head><body>403</body></html>".to_vec(),
            "text/html",
        ))
        .mount(&upstream)
        .await;
    Mock::given(method("GET"))
        .and(path("/cf"))
        .respond_with(
            ResponseTemplate::new(403)
                .insert_header("cf-mitigated", "challenge")
                .set_body_raw(b"<html><body>wait</body></html>".to_vec(), "text/html"),
        )
        .mount(&upstream)
        .await;

    let engine = CdpEngine::new(headless_cfg(), 2, 0, true, no_blocklist());
    engine.ensure_ready().await.expect("Chromium should launch");
    let patterns = build_globset(&["*.m3u8".to_string()]).unwrap();

    let mut cx = engine.acquire(ctx_opts().await).await.expect("acquire");
    let started = std::time::Instant::now();
    let trigger = Url::parse(&format!("{}/plain", upstream.uri())).unwrap();
    let err = cx
        .sniff(&trigger, &patterns, Duration::from_secs(30), None, None)
        .await
        .expect_err("a 403 page never fires the manifest");
    assert!(matches!(err, BrowserError::Forbidden(403)), "got {err:?}");
    assert!(
        started.elapsed() < Duration::from_secs(15),
        "should give up early, took {:?}",
        started.elapsed()
    );
    cx.close().await;

    let mut cx = engine.acquire(ctx_opts().await).await.expect("acquire");
    let trigger = Url::parse(&format!("{}/cf", upstream.uri())).unwrap();
    let started = std::time::Instant::now();
    let timeout = Duration::from_secs(12);
    let err = cx
        .sniff(&trigger, &patterns, timeout, None, None)
        .await
        .expect_err("a challenge page never fires the manifest");
    assert!(matches!(err, BrowserError::Challenge), "got {err:?}");
    // The caller stops listening at its own timeout: tell it before that.
    assert!(
        started.elapsed() < timeout - Duration::from_millis(500),
        "took {:?}",
        started.elapsed()
    );
    cx.close().await;
    engine.shutdown().await;
}

#[tokio::test]
async fn pause_stops_chromium_and_holds_back_new_contexts() {
    if !have_chromium() {
        eprintln!("skip pause_stops_chromium_and_holds_back_new_contexts: no chromium on PATH");
        return;
    }
    let engine = Arc::new(CdpEngine::new(headless_cfg(), 2, 0, true, no_blocklist()));
    let cx = engine.acquire(ctx_opts().await).await.expect("acquire");
    assert!(
        engine.pause(Duration::from_millis(200)).await.is_none(),
        "a live context must not be killed"
    );
    cx.close().await;

    let pause = engine
        .pause(Duration::from_secs(5))
        .await
        .expect("idle engine pauses");
    // Neither entry point may launch Chromium while paused.
    let short = Duration::from_millis(500);
    assert!(tokio::time::timeout(short, engine.ensure_ready())
        .await
        .is_err());
    assert!(
        tokio::time::timeout(short, engine.acquire(ctx_opts().await))
            .await
            .is_err()
    );

    drop(pause);
    let cx = engine.acquire(ctx_opts().await).await.expect("relaunch");
    cx.close().await;
    engine.shutdown().await;
}

/// A page that never yields its main thread can't answer the challenge probe;
/// the sniff must still end at the timeout it was given.
#[tokio::test]
async fn a_stuck_page_does_not_outlast_the_sniff_timeout() {
    if !have_chromium() {
        eprintln!("skip a_stuck_page_does_not_outlast_the_sniff_timeout: no chromium on PATH");
        return;
    }
    let upstream = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(b"<script>for(;;){}</script>".to_vec(), "text/html"),
        )
        .mount(&upstream)
        .await;
    let engine = CdpEngine::new(headless_cfg(), 2, 0, true, no_blocklist());
    engine.ensure_ready().await.expect("Chromium should launch");
    let patterns = build_globset(&["*.m3u8".to_string()]).unwrap();
    let mut cx = engine.acquire(ctx_opts().await).await.expect("acquire");
    let started = std::time::Instant::now();
    let trigger = Url::parse(&upstream.uri()).unwrap();
    cx.sniff(&trigger, &patterns, Duration::from_secs(5), None, None)
        .await
        .expect_err("nothing to find");
    cx.close().await;
    let took = started.elapsed();
    assert!(took < Duration::from_secs(8), "took {took:?}");
}
