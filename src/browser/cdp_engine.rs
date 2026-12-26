//! [`BrowserEngine`] over the hand-rolled [`CdpClient`] (DESIGN.md §3).
//!
//! One Chromium, launched lazily. Each `acquire()` gets its own
//! `Target.createBrowserContext` (separate cookie jar) + one page in it.
//! JS runs in a `Page.createIsolatedWorld` — **`Runtime.enable` is never sent**.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use globset::GlobSet;
use serde_json::{json, Value};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};
use url::Url;

use super::cdp::CdpClient;
use super::chromium::Chromium;
use super::egress_proxy::EgressProxy;
use super::engine::*;
use crate::blocklist::Blocklist;
use crate::config::BrowserConfig;
use crate::fastpath::{looks_like_cloudflare_challenge, StreamKind};
use crate::jar::{Cookie, StorageState};

// Stealth preamble evaluated in every new document (main page and, via
// `adopt_child`, every out-of-process embed frame). It smooths over the
// tells a player script can read from JS in a headless context:
//   * `window.chrome` — headless builds may lack it entirely, and some player
//     scripts read it unguarded and throw; we complete the object instead of
//     replacing it so real keys (loadTimes/csi/app on branded builds) survive.
//   * `document.hasFocus()` — headless windows never have OS focus; real
//     users watching a video do. Stringifies as "[native code]" through a
//     wrapped `Function.prototype.toString`.
//   * `navigator.webdriver` — already false from
//     `--disable-blink-features=AutomationControlled`; force-cleared in case a
//     context flips it anyway.
// WebGL and screen size are not patched here: WebGL comes back via
// `--enable-unsafe-swiftshader` and the screen via the per-context device
// metrics override, so there is no JS surface left to detect.
const CHROME_OBJECT_SHIM_JS: &str = r#"
(() => {
  // Patched functions must stringify like built-ins through every route
  // (`fn.toString()`, `Function.prototype.toString.call(fn)`, and the patched
  // toString itself), so toString is wrapped once and answers from a WeakMap.
  // Method shorthand gives them the native shape too: right `name`, no
  // `prototype`, not constructible.
  const natives = new WeakMap();
  try {
    const toStr = Function.prototype.toString;
    const wrapped = new Proxy(toStr, {
      apply: (t, self, args) =>
        natives.has(self) ? natives.get(self) : Reflect.apply(t, self, args),
    });
    natives.set(wrapped, "function toString() { [native code] }");
    Object.defineProperty(Function.prototype, "toString", {
      value: wrapped, configurable: true, writable: true,
    });
  } catch (e) {}
  const asNative = (name, fn) => {
    natives.set(fn, "function " + name + "() { [native code] }");
    return fn;
  };
  try {
    Object.defineProperty(Document.prototype, "hasFocus", {
      value: asNative("hasFocus", { hasFocus() { return true; } }.hasFocus),
      configurable: true, writable: true,
    });
  } catch (e) {}
  try {
    if (navigator.webdriver) {
      Object.defineProperty(Navigator.prototype, "webdriver",
        { get: () => undefined, configurable: true });
    }
  } catch (e) {}
  try {
    const c = (window.chrome = window.chrome || {});
    if (!c.runtime) c.runtime = {};
    if (!c.app) c.app = {
      isInstalled: false,
      InstallState: { DISABLED: "disabled", INSTALLED: "installed", NOT_INSTALLED: "not_installed" },
      RunningState: { CANNOT_RUN: "cannot_run", READY_TO_RUN: "ready_to_run", RUNNING: "running" },
    };
    if (typeof c.csi !== "function") c.csi = asNative("csi", { csi() { return {}; } }.csi);
    if (typeof c.loadTimes !== "function")
      c.loadTimes = asNative("loadTimes", { loadTimes() { return {}; } }.loadTimes);
  } catch (e) {}
})();
"#;

const BLOCKED_URLS: &[&str] = &[
    // static media we never need for a sniff
    "*.woff",
    "*.woff2",
    "*.ttf",
    "*.otf",
    "*.eot",
    "*.png",
    "*.jpg",
    "*.jpeg",
    "*.gif",
    "*.webp",
    "*.svg",
    "*.ico",
    "*.bmp",
    // video/audio segments: once the manifest URL is sniffed we return, so the
    // player never has to fetch the media — blocking it saves a lot of renderer
    // RAM and bandwidth. The manifests themselves (*.m3u8 / *.mpd) are never
    // listed here. `?*` variants catch tokenised segment URLs.
    "*.ts",
    "*.ts?*",
    "*.m4s",
    "*.m4s?*",
    "*.mp4",
    "*.mp4?*",
    "*.m4v",
    "*.m4v?*",
    "*.webm",
    "*.webm?*",
    "*.aac",
    "*.aac?*",
    "*.mp3",
    "*.mp3?*",
    // ad / analytics / popunder hosts seen in embed-provider traces — blocking
    // them cuts renderer work, memory, and stray popups.
    "*doubleclick.net*",
    "*googlesyndication.com*",
    "*google-analytics.com*",
    "*googletagmanager.com*",
    "*adservice.google.com*",
    "*histats.com*",
    "*popads.net*",
    "*propellerads.com*",
    "*onclickalgo.com*",
    "*rtmark.net*",
    "*spbgc.com*",
    "*bef77.com*",
    "*poptm.com*",
    "*adsterra.com*",
    "*hilltopads.net*",
];

type SharedLaunched = Arc<Mutex<Option<Launched>>>;

/// Params for `Network.enable`. The CDP default keeps up to 10 MB per resource
/// and 100 MB total of response bodies buffered browser-side so `getResponseBody`
/// can serve them; a sniff only ever reads a handful of sub-3 MB bodies.
fn network_enable_params() -> Value {
    json!({
        "maxResourceBufferSize": 2 * 1024 * 1024,
        "maxTotalBufferSize": 8 * 1024 * 1024,
    })
}

pub struct CdpEngine {
    cfg: BrowserConfig,
    max_contexts: usize,
    /// Seconds; 0 disables the reaper. Live-tunable via `PATCH /v1/settings`
    /// (`set_idle_shutdown_secs`) — `Arc` so it can be cloned into the
    /// reaper's spawned task and updated from outside it.
    idle_after_secs: Arc<AtomicU64>,
    launched: SharedLaunched,
    in_use: Arc<AtomicUsize>,
    last_used: Arc<StdMutex<Instant>>,
    sem: Arc<Semaphore>,
    reaper_started: AtomicBool,
    /// `[server].allow_private_targets` — threaded into each context's Fetch-domain
    /// SSRF guard (see `spawn_context_guard`), matching the top-level `ssrf::guard_url`.
    allow_private_targets: bool,
    /// Tracker/ad domains from `[blocklist]` — enforced by the per-context
    /// guard task when a context's `block_trackers` is set.
    blocklist: Arc<Blocklist>,
    /// Connect-time SSRF proxy every `direct`-egress context rides (see
    /// `browser/egress_proxy.rs`). Started on first use.
    egress_proxy: tokio::sync::OnceCell<EgressProxy>,
    /// Live `[settings].dns_servers` for that proxy's lookups; `None` =
    /// system resolver.
    dns_settings: Option<Arc<crate::settings::RuntimeSettings>>,
    /// `ServerConfig::private_proxy_hosts_ok` — for pinning a raw
    /// `proxy_url`'s host (see `acquire`).
    private_proxies: bool,
}

struct Launched {
    chromium: Chromium,
    client: Arc<CdpClient>,
    /// Chromium's own UA with `HeadlessChrome` rewritten to `Chrome` — the
    /// default we pin per context so replayed requests don't shout "bot".
    default_ua: String,
    /// Full 4-part version (`chromium.full_version`) for UA-CH metadata.
    full_version: String,
}

impl CdpEngine {
    pub fn new(
        cfg: BrowserConfig,
        max_contexts: usize,
        idle_shutdown_secs: u64,
        allow_private_targets: bool,
        blocklist: Arc<Blocklist>,
    ) -> Self {
        Self {
            cfg,
            max_contexts: max_contexts.max(1),
            idle_after_secs: Arc::new(AtomicU64::new(idle_shutdown_secs)),
            launched: Arc::new(Mutex::new(None)),
            in_use: Arc::new(AtomicUsize::new(0)),
            last_used: Arc::new(StdMutex::new(Instant::now())),
            sem: Arc::new(Semaphore::new(max_contexts.max(1))),
            reaper_started: AtomicBool::new(false),
            allow_private_targets,
            blocklist,
            egress_proxy: tokio::sync::OnceCell::new(),
            dns_settings: None,
            private_proxies: allow_private_targets,
        }
    }

    /// Whether a caller-supplied raw `proxy_url` may resolve to a private
    /// host (`ServerConfig::private_proxy_hosts_ok`).
    pub fn with_private_proxies(mut self, allow: bool) -> Self {
        self.private_proxies = allow;
        self
    }

    /// Resolve browser egress through the live `[settings].dns_servers`
    /// (same backend as the fast path) instead of the system resolver.
    pub fn with_dns_settings(mut self, settings: Arc<crate::settings::RuntimeSettings>) -> Self {
        self.dns_settings = Some(settings);
        self
    }

    fn touch(&self) {
        *self.last_used.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }

    /// Pushed from `PATCH /v1/settings` (`src/api/settings.rs`) via the
    /// `BrowserEngine` trait. In prewarm mode the reaper never spawns in the
    /// first place (`start_reaper`'s zero-check sees `idle_shutdown_secs = 0`
    /// on Chromium's first — and, for a prewarmed engine, only — launch), so
    /// this has no visible effect there; that's intended, matching prewarm's
    /// existing "never idle-shut-down" contract.
    pub fn set_idle_shutdown_secs(&self, secs: u64) {
        self.idle_after_secs.store(secs, Ordering::SeqCst);
    }

    async fn permit(&self) -> BrowserResult<OwnedSemaphorePermit> {
        self.sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| BrowserError::Unavailable("engine is shutting down".into()))
    }

    async fn launched(&self) -> BrowserResult<(Arc<CdpClient>, String, String)> {
        let mut g = self.launched.lock().await;
        if let Some(l) = g.as_mut() {
            if !l.chromium.is_alive() {
                // Same guard the idle reaper makes: a browser that only stopped
                // answering browser-level calls still serves the contexts it
                // handed out, so SIGKILLing its process group here would kill
                // renderers that are mid-flight. Refuse new work instead and let
                // the next call, once `in_use` drains, do the relaunch. A dead
                // transport is the exception: those contexts are already doomed,
                // and waiting for them would pin a corpse.
                let transport_gone = l.chromium.client.is_closed();
                if self.in_use.load(Ordering::SeqCst) > 0 && !transport_gone {
                    return Err(BrowserError::Unavailable(
                        "browser stopped answering; waiting for in-flight contexts to finish"
                            .into(),
                    ));
                }
                tracing::warn!(
                    "Chromium exited, lost its CDP connection or stopped answering; relaunching"
                );
                if let Some(dead) = g.take() {
                    dead.chromium.kill().await;
                }
            }
        }
        if g.is_none() {
            let chromium = Chromium::launch(&self.cfg, self.max_contexts).await?;
            let client = chromium.client.clone();
            let default_ua = chromium.user_agent.clone();
            let full_version = chromium.full_version.clone();
            tracing::info!(ua = %default_ua, "Chromium + CDP ready");
            *g = Some(Launched {
                chromium,
                client,
                default_ua,
                full_version,
            });
            self.start_reaper(); // only clones an Arc — safe to call holding `g`
        }
        let l = g.as_ref().unwrap();
        Ok((
            l.client.clone(),
            l.default_ua.clone(),
            l.full_version.clone(),
        ))
    }

    /// Spawn (once) the task that tears down Chromium after
    /// `idle_after_secs` with no contexts in use. `idle_after_secs == 0` (at
    /// the moment of this first, lazy call — prewarm forces this) disables it
    /// entirely; otherwise the threshold is re-read from the atomic on every
    /// tick, so a later `PATCH /v1/settings` takes effect live.
    fn start_reaper(&self) {
        if self.idle_after_secs.load(Ordering::SeqCst) == 0
            || self.reaper_started.swap(true, Ordering::SeqCst)
        {
            return;
        }
        let launched = self.launched.clone();
        let in_use = self.in_use.clone();
        let last_used = self.last_used.clone();
        let idle_after_secs = self.idle_after_secs.clone();
        tokio::spawn(async move {
            // Flat poll interval instead of deriving it from the (now
            // live-changeable) threshold — 15s was already the effective cap
            // in the old formula for any realistic threshold.
            let tick = Duration::from_secs(15);
            loop {
                tokio::time::sleep(tick).await;
                let idle_after = Duration::from_secs(idle_after_secs.load(Ordering::SeqCst));
                if idle_after.is_zero() || in_use.load(Ordering::SeqCst) > 0 {
                    continue;
                }
                if last_used
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .elapsed()
                    < idle_after
                {
                    continue;
                }
                let taken = {
                    let mut g = launched.lock().await;
                    // re-check under the lock to avoid killing a starting request
                    let idle_after = Duration::from_secs(idle_after_secs.load(Ordering::SeqCst));
                    if idle_after.is_zero()
                        || in_use.load(Ordering::SeqCst) > 0
                        || last_used
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .elapsed()
                            < idle_after
                    {
                        None
                    } else {
                        g.take()
                    }
                };
                if let Some(l) = taken {
                    tracing::info!("browser idle: tearing down Chromium");
                    l.chromium.kill().await;
                }
            }
        });
    }
}

#[async_trait]
impl BrowserEngine for CdpEngine {
    fn name(&self) -> &'static str {
        "cdp"
    }

    fn set_idle_shutdown_secs(&self, secs: u64) {
        CdpEngine::set_idle_shutdown_secs(self, secs);
    }

    async fn ensure_ready(&self) -> BrowserResult<()> {
        // A cold launch needs a permit, like `acquire`: while the engine is
        // paused (`pause` holds them all) nothing may start Chromium.
        let cold = self.launched.lock().await.is_none();
        let _permit = if cold {
            Some(self.permit().await?)
        } else {
            None
        };
        self.launched().await.map(|_| ())
    }

    async fn pause(&self, wait: Duration) -> Option<EnginePause> {
        // The semaphore is fair: new acquires queue behind this one instead
        // of starving it.
        let all = u32::try_from(self.max_contexts).ok()?;
        let permits = tokio::time::timeout(wait, self.sem.clone().acquire_many_owned(all))
            .await
            .ok()?
            .ok()?;
        self.shutdown().await;
        Some(EnginePause {
            _permits: Some(permits),
        })
    }

    async fn acquire(&self, opts: ContextOptions) -> BrowserResult<Box<dyn BrowserContext>> {
        // Permit first: a request queued behind a `pause` must not launch
        // Chromium, nor keep a handle to the instance `pause` tears down.
        let permit = self.permit().await?;
        self.touch();
        let (client, default_ua, full_version) = self.launched().await?;

        // Per-context proxy: the shared Chromium is launched without one, so a
        // per-request egress (a named profile or a raw proxy_url) is applied
        // here on the browser context. A `direct` context rides cobweb's own
        // connect-time SSRF proxy instead of the box's network, so every
        // name is resolved and vetted exactly once, by the code that then
        // connects (DNS rebinding, WebSockets — see `egress_proxy.rs`).
        //
        // `<-loopback>`: Chromium implicitly *bypasses* any proxy for
        // localhost/loopback targets; this removes that exception so they
        // ride the proxy (and its checks) like everything else.
        let proxy_server = match opts.egress.proxy.as_ref() {
            Some(p) if opts.egress.name.starts_with("raw:") => {
                pinned_proxy_server(p, self.private_proxies, self.dns_settings.as_deref()).await?
            }
            Some(p) => chromium_proxy_server(p)?,
            None => self
                .egress_proxy
                .get_or_try_init(|| {
                    EgressProxy::start(self.allow_private_targets, self.dns_settings.clone())
                })
                .await
                .map_err(|e| BrowserError::Unavailable(format!("egress proxy: {e}")))?
                .url(),
        };
        let ctx_params = json!({
            "disposeOnDetach": true,
            "proxyServer": proxy_server,
            "proxyBypassList": "<-loopback>",
        });
        let bc = client
            .call("Target.createBrowserContext", ctx_params, None)
            .await?;
        let browser_context_id = bc
            .get("browserContextId")
            .and_then(Value::as_str)
            .map(str::to_string);
        // Until `CdpContext` (whose `Drop` tears it down) exists, an error or
        // a dropped future below would leave the context alive in Chromium.
        let mut ctx_guard = DisposeOnDrop(Some((client.clone(), browser_context_id.clone())));
        if let Some(bc) = &browser_context_id {
            // A hostile page must not be able to drop files into the profile.
            // Best effort: the reply is discarded, so a late one must not count
            // as a browser stall (see `CdpClient::call_timeout_best_effort`).
            let _ = client
                .call_timeout_best_effort(
                    "Browser.setDownloadBehavior",
                    json!({ "behavior": "deny", "browserContextId": bc }),
                    None,
                    CLOSE_TIMEOUT,
                )
                .await;
        }

        let mut create_params = json!({ "url": "about:blank" });
        if let Some(bc) = &browser_context_id {
            create_params["browserContextId"] = json!(bc);
        }
        let tgt = client
            .call("Target.createTarget", create_params, None)
            .await?;
        let target_id = tgt
            .get("targetId")
            .and_then(Value::as_str)
            .ok_or_else(|| BrowserError::Cdp("createTarget: no targetId".into()))?
            .to_string();

        let att = client
            .call(
                "Target.attachToTarget",
                json!({ "targetId": target_id, "flatten": true }),
                None,
            )
            .await?;
        let session_id = att
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or_else(|| BrowserError::Cdp("attachToTarget: no sessionId".into()))?
            .to_string();

        self.in_use.fetch_add(1, Ordering::SeqCst);
        ctx_guard.0 = None;

        let mut sessions = std::collections::HashSet::new();
        sessions.insert(session_id.clone());

        let mut cx = CdpContext {
            client,
            session_id,
            target_id,
            browser_context_id,
            frame_id: None,
            block_resources: false,
            block_trackers: false,
            blocklist: self.blocklist.clone(),
            default_ua,
            full_version,
            ua: String::new(),
            in_use: self.in_use.clone(),
            last_used: self.last_used.clone(),
            _permit: permit,
            sessions: Arc::new(StdMutex::new(sessions)),
            fetch_guard: None,
        };
        cx.setup(&opts, self.allow_private_targets).await?;
        Ok(Box::new(cx))
    }

    fn contexts_in_use(&self) -> usize {
        self.in_use.load(Ordering::SeqCst)
    }

    async fn shutdown(&self) {
        if let Some(l) = self.launched.lock().await.take() {
            l.chromium.kill().await;
        }
    }
}

impl Drop for CdpEngine {
    fn drop(&mut self) {
        // Last-resort: a panicking test / abrupt exit must not orphan Chromium.
        if let Ok(mut g) = self.launched.try_lock() {
            if let Some(l) = g.take() {
                l.chromium.kill_sync();
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────

struct CdpContext {
    client: Arc<CdpClient>,
    session_id: String,
    target_id: String,
    browser_context_id: Option<String>,
    frame_id: Option<String>,
    block_resources: bool,
    /// Mirrors `block_resources` but for `[blocklist]`'s tracker/ad domains —
    /// independently flaggable (`ContextOptions::block_trackers`).
    block_trackers: bool,
    /// Shared handle to the live `[blocklist]` snapshot (`CdpEngine::blocklist`).
    blocklist: Arc<Blocklist>,
    /// The launch-flag UA (already clean) — the baseline every frame uses.
    default_ua: String,
    /// Full browser version, for the UA-CH metadata overrides.
    full_version: String,
    /// A jar-pinned UA that differs from `default_ua`, applied via CDP override
    /// to the page and every auto-attached subframe. Empty = use `default_ua`.
    ua: String,
    in_use: Arc<AtomicUsize>,
    last_used: Arc<StdMutex<Instant>>,
    _permit: OwnedSemaphorePermit,
    /// Every CDP session id this context is responsible for — the main page
    /// plus any auto-attached sub-frame — shared with the Fetch-domain SSRF
    /// guard task so it knows which `Fetch.requestPaused` events are ours.
    sessions: Arc<StdMutex<std::collections::HashSet<String>>>,
    /// The background task applying the Fetch-domain SSRF guard (see
    /// `spawn_context_guard`) to every request this context's sessions make.
    /// Aborted on `close()`/`Drop` — it would otherwise outlive the context,
    /// one leaked task per acquired context.
    fetch_guard: Option<tokio::task::JoinHandle<()>>,
}

impl CdpContext {
    fn sid(&self) -> Option<&str> {
        Some(&self.session_id)
    }

    /// `BLOCKED_URLS` (media/asset extensions + the small built-in ad-domain
    /// set) when `block_resources` is set, for `Network.setBlockedURLs`. The
    /// `[blocklist]` tracker domains are *not* in here any more: they're
    /// enforced by the guard task with a hash lookup (see
    /// `src/blocklist.rs`'s module doc for why).
    fn blocked_urls(&self) -> Arc<Vec<String>> {
        if self.block_resources {
            Arc::new(BLOCKED_URLS.iter().map(|s| s.to_string()).collect())
        } else {
            Arc::new(Vec::new())
        }
    }

    async fn call(&self, method: &str, params: Value) -> BrowserResult<Value> {
        self.client.call(method, params, self.sid()).await
    }

    async fn setup(&mut self, opts: &ContextOptions, allow_private: bool) -> BrowserResult<()> {
        self.block_resources = opts.block_resources;
        self.block_trackers = opts.block_trackers;

        // Domain init. Dispatched in this order (the CDP transport writes frames
        // in poll order and Chromium processes a session's queue in order, so
        // `Page.enable` / `Network.enable` still land first) but the round-trips
        // overlap instead of stacking.
        //
        // `Fetch.enable` here is the SSRF guard for everything that happens
        // *inside* this browser context after the entry-point `ssrf::guard_url`
        // has vetted the initial navigation URL: any subresource, redirect, or
        // `fetch()`/`XHR` a page's own JS makes (including the payload a
        // caller passes to `/v1/eval`) goes through Chromium's own network
        // stack and previously bypassed cobweb's SSRF check entirely. Every
        // request is paused (`Fetch.requestPaused`) until `spawn_context_guard`'s
        // background task below vets it and calls `Fetch.continueRequest` /
        // `Fetch.failRequest`.
        // Chromium's `--user-agent` / `--accept-lang` launch flags already pin a
        // clean desktop-Chrome UA on every frame. The jar-pinned UA only
        // replaces it (via the `Emulation` override below) when it differs.
        self.ua = match &opts.user_agent {
            Some(u) if !u.is_empty() && *u != self.default_ua => u.clone(),
            _ => String::new(),
        };

        // Started (and subscribed) *before* anything below can make Chromium
        // pause a request or attach a child target, so no event is missed.
        self.fetch_guard = Some(spawn_context_guard(GuardCtx {
            client: self.client.clone(),
            sessions: self.sessions.clone(),
            allow_private,
            trackers: self
                .block_trackers
                .then(|| self.blocklist.domain_set())
                .filter(|s| !s.is_empty()),
            ua_override: ua_override_params(
                if self.ua.is_empty() {
                    &self.default_ua
                } else {
                    &self.ua
                },
                &self.full_version,
            ),
            blocked_urls: self.blocked_urls(),
        }));

        let (_, _, _, _, tree, _) = tokio::try_join!(
            self.call("Page.enable", json!({})),
            self.call("Network.enable", network_enable_params()),
            self.call(
                "Fetch.enable",
                json!({ "patterns": [{ "urlPattern": "*", "requestStage": "Request" }] }),
            ),
            self.call("Page.setLifecycleEventsEnabled", json!({ "enabled": true })),
            self.call("Page.getFrameTree", json!({})),
            // Every child target (out-of-process cross-site iframe, worker,
            // popup) is attached *paused* and only resumed by the guard task
            // once its own `Fetch.enable` is in place. With
            // `waitForDebuggerOnStart: false` (and no auto-attach at all
            // outside `sniff`) a child ran — and could reach a private
            // address through its own session — before, or entirely without,
            // the SSRF guard.
            self.call("Target.setAutoAttach", auto_attach_params()),
        )?;
        self.frame_id = tree
            .pointer("/frameTree/frame/id")
            .and_then(Value::as_str)
            .map(str::to_string);

        // Everything below only needs the domains enabled above and is mutually
        // independent — run it concurrently too.
        let script_fut = async {
            self.call(
                "Page.addScriptToEvaluateOnNewDocument",
                json!({ "source": CHROME_OBJECT_SHIM_JS }),
            )
            .await
            .map(|_| ())
        };
        let block_fut = async {
            let urls = self.blocked_urls();
            if !urls.is_empty() {
                self.call("Network.setBlockedURLs", json!({ "urls": *urls }))
                    .await
                    .map(|_| ())
            } else {
                Ok(())
            }
        };
        let emulation_fut = async {
            // Always on (not only for a jar-pinned UA): this is where the UA-CH
            // client hints get their "Google Chrome" brands + fullVersionList and
            // the window gets a real 1920×1080 viewport/screen — the headless
            // defaults (Chromium brand, 800×600 screen) are bot tells.
            // Best-effort: a failed override must not abort the sniff.
            let ua_eff = if self.ua.is_empty() {
                self.default_ua.clone()
            } else {
                self.ua.clone()
            };
            if let Err(e) = self
                .call(
                    "Emulation.setUserAgentOverride",
                    ua_override_params(&ua_eff, &self.full_version),
                )
                .await
            {
                tracing::warn!(error = %e, "UA override failed");
            }
            if let Err(e) = self
                .call(
                    "Emulation.setDeviceMetricsOverride",
                    device_metrics_params(),
                )
                .await
            {
                tracing::warn!(error = %e, "device metrics override failed");
            }
            Ok::<(), BrowserError>(())
        };
        let cookie_fut = async {
            if let Some(seed) = &opts.seed {
                let cookies: Vec<Value> = seed.cookies.iter().map(cookie_to_cdp).collect();
                if !cookies.is_empty() {
                    // best-effort; a malformed cookie shouldn't abort the whole sniff
                    if let Err(e) = self
                        .call("Network.setCookies", json!({ "cookies": cookies }))
                        .await
                    {
                        tracing::warn!(error = %e, "seeding cookies failed");
                    }
                }
            }
            Ok::<(), BrowserError>(())
        };
        tokio::try_join!(script_fut, block_fut, emulation_fut, cookie_fut)?;
        Ok(())
    }

    /// Fresh isolated world + `Runtime.evaluate` — no `Runtime.enable`.
    /// `timeout` covers both steps: with the page's main thread stuck, each
    /// one would otherwise wait it out in full.
    async fn iso_eval(&self, expr: &str, timeout: Duration) -> BrowserResult<Value> {
        tokio::time::timeout(timeout, self.iso_eval_steps(expr, timeout))
            .await
            .unwrap_or(Err(BrowserError::Timeout(timeout)))
    }

    async fn iso_eval_steps(&self, expr: &str, timeout: Duration) -> BrowserResult<Value> {
        let frame_id = self
            .frame_id
            .clone()
            .ok_or_else(|| BrowserError::Cdp("no frame id".into()))?;
        let world = self
            .client
            .call_timeout(
                "Page.createIsolatedWorld",
                json!({ "frameId": frame_id, "worldName": "cobweb", "grantUniveralAccess": true }),
                self.sid(),
                timeout.min(Duration::from_secs(5)),
            )
            .await?;
        let ctx_id = world
            .get("executionContextId")
            .and_then(Value::as_i64)
            .ok_or_else(|| {
                BrowserError::Cdp("createIsolatedWorld: no executionContextId".into())
            })?;

        let res = self
            .client
            .call_timeout(
                "Runtime.evaluate",
                json!({
                    "expression": expr,
                    "contextId": ctx_id,
                    "returnByValue": true,
                    "awaitPromise": true,
                }),
                self.sid(),
                timeout,
            )
            .await?;

        if let Some(exc) = res.get("exceptionDetails") {
            return Err(BrowserError::Cdp(format!("eval threw: {exc}")));
        }
        Ok(res.pointer("/result/value").cloned().unwrap_or(Value::Null))
    }

    async fn current_html(&self) -> String {
        self.iso_eval("document.documentElement.outerHTML", Duration::from_secs(5))
            .await
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default()
    }

    /// First 64 KiB of the DOM — enough for the Cloudflare markers (title +
    /// early scripts) without serialising a multi-MB document into a CDP reply.
    /// Used only for the challenge check on the sniff give-up path.
    async fn current_html_head(&self, timeout: Duration) -> String {
        self.iso_eval(
            "document.documentElement.outerHTML.slice(0, 65536)",
            timeout,
        )
        .await
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
    }

    async fn current_url(&self, fallback: &Url) -> Url {
        self.iso_eval("location.href", Duration::from_secs(3))
            .await
            .ok()
            .and_then(|v| v.as_str().and_then(|s| Url::parse(s).ok()))
            .unwrap_or_else(|| fallback.clone())
    }

    /// Drive `Page.navigate` and wait for `wait`. A timeout here is *not* an
    /// error — we return whatever the page is.
    async fn goto(&self, url: &Url, wait: &WaitFor, timeout: Duration) -> BrowserResult<()> {
        let mut ev = self.client.subscribe();
        let nav = self
            .call("Page.navigate", json!({ "url": url.as_str() }))
            .await?;
        if let Some(err) = nav.get("errorText").and_then(Value::as_str) {
            if !err.is_empty() {
                return Err(BrowserError::Cdp(format!("navigate: {err}")));
            }
        }

        let target = match wait {
            WaitFor::Load => "load",
            WaitFor::DomContentLoaded => "DOMContentLoaded",
            WaitFor::NetworkIdle => "networkIdle",
            WaitFor::Selector(_) => "DOMContentLoaded",
        };

        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                tracing::debug!(%url, ?wait, "goto: wait condition not seen before timeout");
                return Ok(());
            }
            match tokio::time::timeout(remaining, ev.recv()).await {
                Ok(Ok(e)) => {
                    if e.session_id.as_deref() == Some(&self.session_id)
                        && e.method == "Page.lifecycleEvent"
                        && e.params.get("name").and_then(Value::as_str) == Some(target)
                    {
                        break;
                    }
                }
                Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => continue,
                Ok(Err(_)) | Err(_) => return Ok(()),
            }
        }

        if let WaitFor::Selector(sel) = wait {
            let js = format!("document.querySelector({}) != null", json!(sel));
            let sel_deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < sel_deadline {
                if matches!(
                    self.iso_eval(&js, Duration::from_secs(3)).await,
                    Ok(Value::Bool(true))
                ) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
        Ok(())
    }

    async fn hit(
        &self,
        trigger: &Url,
        url: Url,
        request_headers: Vec<(String, String)>,
        kind: Option<StreamKind>,
    ) -> SniffHit {
        SniffHit {
            url,
            request_headers,
            final_url: self.current_url(trigger).await,
            kind,
        }
    }

    // `Emulation.setUserAgentOverride` (UA + UA-CH metadata + viewport/screen)
    // happens in `setup` and `adopt_child` instead — always, so the client
    // hints and window metrics stop shouting "headless bot". No
    // `acceptLanguage` override — `--accept-lang` handles that without q
    // mangling.
}

#[async_trait]
impl BrowserContext for CdpContext {
    async fn navigate(
        &mut self,
        url: &Url,
        wait: WaitFor,
        timeout: Duration,
    ) -> BrowserResult<PageLoad> {
        self.goto(url, &wait, timeout).await?;
        let html = self.current_html().await;
        let final_url = self.current_url(url).await;
        let challenge = looks_like_cloudflare_challenge(200, &html, None);
        Ok(PageLoad {
            html,
            final_url,
            challenge,
        })
    }

    async fn sniff(
        &mut self,
        trigger: &Url,
        pattern: &GlobSet,
        timeout: Duration,
        interact_js: Option<&str>,
        referer: Option<&str>,
    ) -> BrowserResult<SniffHit> {
        let mut ev = self.client.subscribe();

        // Cross-origin embed players (an outer page whose real player lives on
        // another origin) run in their own out-of-process target. `setup()`
        // auto-attaches those paused and the guard task instruments each one
        // (Network/Fetch/…) before resuming it, so its *.m3u8 request shows
        // up on this stream under a session in `self.sessions`.
        let mut nav_params = json!({ "url": trigger.as_str() });
        if let Some(r) = referer.filter(|r| !r.is_empty()) {
            nav_params["referrer"] = json!(r);
        }
        let nav = self.call("Page.navigate", nav_params).await?;
        if let Some(err) = nav.get("errorText").and_then(Value::as_str) {
            if !err.is_empty() {
                return Err(BrowserError::Cdp(format!("navigate: {err}")));
            }
        }
        // The top-level frame: its Document responses decide "the page itself
        // refused" (a 403/503 from an ad iframe must not).
        let main_frame = nav
            .get("frameId")
            .and_then(Value::as_str)
            .map(str::to_string);

        // Per-request state, so a mime-type / body match on the *response* can
        // still hand back the URL + replay headers.
        #[derive(Default)]
        struct Req {
            url: Option<Url>,
            headers: Vec<(String, String)>,
            /// From `Network.requestWillBeSentExtraInfo`: the real Cookie /
            /// sec-ch-ua / sec-fetch-* headers Chromium adds after the initial
            /// `requestWillBeSent` (which only carries UA + Referer). Folded
            /// onto `headers` when the hit is built.
            extra_headers: Vec<(String, String)>,
            rtype: String,
            status: i64,
            mime: String,
        }
        let mut reqs: std::collections::HashMap<String, Req> = std::collections::HashMap::new();
        let mut body_reads = 0usize;
        const MAX_BODY_READS: usize = 24;
        const MAX_BODY_BYTES: f64 = 3.0 * 1024.0 * 1024.0;
        // An ad-heavy embed page fires hundreds of requests over the timeout;
        // only a manifest-plausible request is worth a `Req` (with its header
        // vecs). Static sub-resources are skipped and the map is hard-capped.
        const MAX_TRACKED_REQS: usize = 512;

        let deadline = Instant::now() + timeout;
        // Any Document (any frame) that Cloudflare marked as a challenge
        // (`cf-mitigated: challenge` — set on every challenge response, and
        // the only reliable signal for a challenged cross-origin iframe whose
        // DOM we never read).
        let mut cf_mitigated = false;
        // Latest status of the top-level document, and since when it holds.
        // A plain 403/503 there (no challenge markers) is the site refusing —
        // e.g. an embed opened without the Referer it wants — and waiting the
        // full timeout for a stream that will never come is pointless.
        let mut main_doc: Option<(i64, Instant)> = None;
        const FORBIDDEN_GRACE: Duration = Duration::from_secs(6);

        // A URL-pattern match on `requestWillBeSent` is held for a short grace
        // period so that request's `requestWillBeSentExtraInfo` — carrying the
        // real Cookie / sec-ch-ua / sec-fetch-* headers — can land and be merged
        // in. Without it the replay set is just UA + Referer and a
        // Cloudflare-fronted CDN 403s it.
        let mut pending: Option<(String, Url)> = None;
        let mut pending_until = deadline;
        // `requestWillBeSentExtraInfo` normally lands within tens of ms of the
        // match; the loop exits as soon as it does. This is just the ceiling for
        // the case where it never comes (then we replay UA + Referer only).
        const PENDING_GRACE: Duration = Duration::from_millis(400);

        // Early challenge probe. Without this, a page parked on a Cloudflare
        // interstitial (no *.m3u8 request ever fires) is only recognised on the
        // give-up path — after the full `timeout` — by which point the caller's
        // own deadline has usually already elided the `Challenge` signal into a
        // bare "deadline exceeded". Probing the DOM periodically lets us:
        //   * give a *managed* Turnstile a few seconds to clear itself in this
        //     real headed browser (common after the egress IP changes — e.g.
        //     WARP rotating — which invalidates the previous cf_clearance), and
        //   * bail out with `Challenge` fast when it needs a human, so the
        //     caller can prompt a manual solve instead of just timing out.
        const PROBE_EVERY: Duration = Duration::from_millis(2500);
        // Half the caller's time at most: with a short timeout, a fixed 15 s
        // would outlast the caller and the bail-out above never happen.
        let challenge_grace = (timeout / 2).min(Duration::from_secs(15));
        let mut next_probe = Instant::now() + Duration::from_secs(3);
        let mut challenge_since: Option<Instant> = None;

        // Optional page interaction (e.g. clicking a play button that only
        // appears after the page's own XHRs finish). Retried every
        // INTERACT_EVERY until the script returns a truthy value.
        const INTERACT_EVERY: Duration = Duration::from_millis(1500);
        let mut interact_done = interact_js.is_none();
        let mut next_interact = Instant::now() + Duration::from_secs(2);

        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());

            if !interact_done
                && pending.is_none()
                && Instant::now() >= next_interact
                && !remaining.is_zero()
            {
                next_interact = Instant::now() + INTERACT_EVERY;
                if let Some(js) = interact_js {
                    match self.iso_eval(js, remaining.min(PAGE_EVAL_TIMEOUT)).await {
                        Ok(v) => {
                            let truthy = match &v {
                                Value::Null | Value::Bool(false) => false,
                                Value::String(s) => !s.is_empty(),
                                Value::Number(n) => n.as_f64().map(|f| f != 0.0).unwrap_or(true),
                                _ => true,
                            };
                            if truthy {
                                tracing::debug!(result = %v, "sniff: interact_js done");
                                interact_done = true;
                            }
                        }
                        Err(e) => {
                            tracing::debug!(error = %e, "sniff: interact_js failed, will retry")
                        }
                    }
                }
            }

            if Instant::now() >= next_probe && !remaining.is_zero() {
                next_probe = Instant::now() + PROBE_EVERY;
                let head = self
                    .current_html_head(remaining.min(PAGE_EVAL_TIMEOUT))
                    .await;
                if cf_mitigated || looks_like_cloudflare_challenge(200, &head, None) {
                    match challenge_since {
                        None => {
                            challenge_since = Some(Instant::now());
                            tracing::info!(
                                "sniff: Cloudflare interstitial detected, giving the browser {}s to clear it",
                                challenge_grace.as_secs()
                            );
                        }
                        Some(t) if t.elapsed() >= challenge_grace => {
                            tracing::info!(
                                "sniff: interstitial still up after grace — needs a manual solve"
                            );
                            return Err(BrowserError::Challenge);
                        }
                        Some(_) => {}
                    }
                } else {
                    if challenge_since.take().is_some() {
                        tracing::info!("sniff: interstitial cleared on its own, continuing");
                    }
                    if let Some((s @ (403 | 503), since)) = main_doc {
                        if since.elapsed() >= FORBIDDEN_GRACE && pending.is_none() {
                            tracing::info!(
                                status = s,
                                "sniff: page answered a plain {s} (no challenge) — giving up early"
                            );
                            return Err(BrowserError::Forbidden(s as u16));
                        }
                    }
                }
            }

            // Return a held match once its extra-info is in, the grace expires,
            // or the overall deadline is up.
            if let Some((pid, purl)) = &pending {
                let have_extra = reqs
                    .get(pid)
                    .map(|r| !r.extra_headers.is_empty())
                    .unwrap_or(false);
                if have_extra || Instant::now() >= pending_until || remaining.is_zero() {
                    let (base, extra) = reqs
                        .get(pid)
                        .map(|r| (r.headers.clone(), r.extra_headers.clone()))
                        .unwrap_or_default();
                    let purl = purl.clone();
                    tracing::debug!(%purl, extra_info = have_extra, "sniff matched (url pattern)");
                    return Ok(self
                        .hit(trigger, purl, merge_header_lists(base, extra), None)
                        .await);
                }
            }

            if remaining.is_zero() {
                break;
            }

            let mut wait = match &pending {
                Some(_) => pending_until
                    .saturating_duration_since(Instant::now())
                    .min(remaining),
                None => remaining,
            }
            // Never sleep past the next challenge probe, even with no events.
            .min(next_probe.saturating_duration_since(Instant::now()));
            if !interact_done {
                wait = wait.min(next_interact.saturating_duration_since(Instant::now()));
            }
            let e = match tokio::time::timeout(wait, ev.recv()).await {
                Ok(Ok(e)) => e,
                Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(n))) => {
                    tracing::warn!(dropped = n, "sniff event stream lagged");
                    continue;
                }
                // A bare timeout is a probe tick as long as there's time left.
                Err(_) if pending.is_some() || !remaining.is_zero() => continue,
                _ => break,
            };

            // Accept events from any of our sessions (or session-less events).
            if let Some(sid) = &e.session_id {
                if !self
                    .sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains(sid)
                {
                    continue;
                }
            }

            let req_id = e
                .params
                .get("requestId")
                .and_then(Value::as_str)
                .map(str::to_string);

            match e.method.as_str() {
                "Network.requestWillBeSent" => {
                    let Some(url_s) = e.params.pointer("/request/url").and_then(Value::as_str)
                    else {
                        continue;
                    };
                    tracing::trace!(url = %url_s, "sniff saw request");
                    let Ok(url) = Url::parse(url_s) else { continue };
                    let rtype = e.params.get("type").and_then(Value::as_str).unwrap_or("");
                    let hit = glob_hit(pattern, &url);
                    let trackable = req_id.is_some()
                        && req_type_trackable(rtype)
                        && (reqs.contains_key(req_id.as_deref().unwrap_or_default())
                            || reqs.len() < MAX_TRACKED_REQS);
                    // An ad-heavy embed page fires hundreds of requests over the
                    // timeout; the overwhelming majority are `Image`/`Font`/
                    // `Script`/etc, filtered out by `trackable` above. Building
                    // the header map (one alloc + clone per header) is wasted
                    // work for those — only pay for it on an actual match or a
                    // request worth tracking.
                    if !hit && !trackable {
                        continue;
                    }
                    let headers = header_map(e.params.pointer("/request/headers"));

                    if hit {
                        // Hold the match briefly so its requestWillBeSentExtraInfo
                        // (real Cookie / sec-ch-ua / sec-fetch-*) can be merged in.
                        if pending.is_none() {
                            if let Some(id) = &req_id {
                                let r = reqs.entry(id.clone()).or_default();
                                r.rtype = rtype.into();
                                r.url = Some(url.clone());
                                r.headers = headers;
                                pending = Some((id.clone(), url));
                                pending_until = Instant::now() + PENDING_GRACE;
                                continue;
                            }
                        }
                        tracing::debug!(%url, "sniff matched (url pattern)");
                        return Ok(self.hit(trigger, url, headers, None).await);
                    }
                    if let Some(id) = req_id {
                        let r = reqs.entry(id).or_default();
                        r.rtype = rtype.into();
                        r.url = Some(url);
                        r.headers = headers;
                    }
                }

                "Network.requestWillBeSentExtraInfo" => {
                    if let Some(id) = req_id {
                        if reqs.contains_key(&id) || reqs.len() < MAX_TRACKED_REQS {
                            let hdrs = header_map(e.params.pointer("/headers"));
                            if !hdrs.is_empty() {
                                reqs.entry(id).or_default().extra_headers = hdrs;
                            }
                        }
                    }
                }

                "Network.responseReceived" => {
                    let mime = e
                        .params
                        .pointer("/response/mimeType")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let url_s = e
                        .params
                        .pointer("/response/url")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let rtype = e.params.get("type").and_then(Value::as_str).unwrap_or("");
                    let status = e
                        .params
                        .pointer("/response/status")
                        .and_then(Value::as_i64)
                        .unwrap_or(0);
                    if rtype == "Document" {
                        let headers = e.params.pointer("/response/headers");
                        if header_ci(headers, "cf-mitigated")
                            .is_some_and(|v| v.eq_ignore_ascii_case("challenge"))
                        {
                            cf_mitigated = true;
                        }
                        let frame = e.params.get("frameId").and_then(Value::as_str);
                        // Main page events carry our own (flattened) session
                        // id; OOPIF targets have theirs.
                        if e.session_id.as_deref().is_none_or(|s| s == self.session_id)
                            && main_frame.is_some()
                            && frame == main_frame.as_deref()
                        {
                            main_doc = match main_doc {
                                Some((s, t)) if s == status => Some((s, t)),
                                _ => Some((status, Instant::now())),
                            };
                        }
                    }

                    if let Some(id) = &req_id {
                        if reqs.contains_key(id) || reqs.len() < MAX_TRACKED_REQS {
                            let r = reqs.entry(id.clone()).or_default();
                            r.status = status;
                            r.mime = mime.clone();
                            if !rtype.is_empty() {
                                r.rtype = rtype.into();
                            }
                            if r.url.is_none() {
                                r.url = Url::parse(url_s).ok();
                            }
                        }
                    }

                    // (2) manifest content-type — some CDNs: /playlist/<id>?… (no ext)
                    if is_manifest_mime(&mime) {
                        let taken = req_id.as_ref().and_then(|i| reqs.remove(i));
                        let (url, headers) = match taken {
                            Some(r) => (
                                r.url.unwrap_or_else(|| trigger.clone()),
                                merge_header_lists(r.headers, r.extra_headers),
                            ),
                            None => (
                                Url::parse(url_s).unwrap_or_else(|_| trigger.clone()),
                                Vec::new(),
                            ),
                        };
                        tracing::debug!(%url, %mime, "sniff matched (mime type)");
                        let kind = if mime.to_ascii_lowercase().contains("dash") {
                            StreamKind::Dash
                        } else {
                            StreamKind::Hls
                        };
                        return Ok(self.hit(trigger, url, headers, Some(kind)).await);
                    }

                    // (1b) glob match only visible at response time (redirects)
                    if let Ok(url) = Url::parse(url_s) {
                        if glob_hit(pattern, &url) {
                            let headers = req_id
                                .as_ref()
                                .and_then(|i| reqs.remove(i))
                                .map(|r| merge_header_lists(r.headers, r.extra_headers))
                                .unwrap_or_default();
                            tracing::debug!(%url, "sniff matched (url pattern, response)");
                            return Ok(self.hit(trigger, url, headers, None).await);
                        }
                    }
                }

                // (3) body sniff — after the body is complete. Gated so we only
                //     ever read a handful of small XHR/fetch/document bodies.
                "Network.loadingFinished" => {
                    let Some(id) = req_id else { continue };
                    let enc_len = e
                        .params
                        .get("encodedDataLength")
                        .and_then(Value::as_f64)
                        .unwrap_or(0.0);
                    let (rtype, status, mime) = match reqs.get(&id) {
                        Some(r) => (r.rtype.clone(), r.status, r.mime.clone()),
                        None => continue,
                    };
                    let worth = body_worth_type(&rtype)
                        && (200..300).contains(&status)
                        && enc_len > 0.0
                        && enc_len < MAX_BODY_BYTES
                        && !is_manifest_mime(&mime)
                        && body_reads < MAX_BODY_READS;
                    if !worth {
                        continue;
                    }
                    body_reads += 1;

                    // Short: awaited inline, it holds up the sniff loop.
                    let got = self
                        .client
                        .call_timeout(
                            "Network.getResponseBody",
                            json!({ "requestId": id }),
                            e.session_id.as_deref(),
                            Duration::from_secs(3),
                        )
                        .await;
                    let Ok(got) = got else { continue };
                    let raw = got.get("body").and_then(Value::as_str).unwrap_or("");
                    // `body_is_manifest` only inspects the document head
                    // (`#EXTM3U` / `<MPD…urn:mpeg:dash`), so decode/copy just the
                    // prefix — not a body that can be MB (× MAX_BODY_READS).
                    let text = if got.get("base64Encoded").and_then(Value::as_bool) == Some(true) {
                        use base64::Engine;
                        let n = raw.len().min(24 * 1024) / 4 * 4; // whole base64 quanta
                        base64::engine::general_purpose::STANDARD
                            .decode(&raw[..n])
                            .map(|b| String::from_utf8_lossy(&b).into_owned())
                            .unwrap_or_default()
                    } else {
                        let mut n = raw.len().min(16 * 1024);
                        while !raw.is_char_boundary(n) {
                            n -= 1;
                        }
                        raw[..n].to_string()
                    };

                    if body_is_manifest(&text) {
                        if let Some(r) = reqs.remove(&id) {
                            let url = r.url.unwrap_or_else(|| trigger.clone());
                            tracing::debug!(%url, "sniff matched (body)");
                            let headers = merge_header_lists(r.headers, r.extra_headers);
                            let kind = if text.trim_start().starts_with("#EXTM3U") {
                                StreamKind::Hls
                            } else {
                                StreamKind::Dash
                            };
                            return Ok(self.hit(trigger, url, headers, Some(kind)).await);
                        }
                    }
                }
                _ => {}
            }
        }

        // Nothing matched — challenge or just a dud?
        let html = self.current_html_head(Duration::from_secs(1)).await;
        let session_count = self
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        tracing::debug!(sessions = session_count, "sniff gave up with no match");
        if cf_mitigated || looks_like_cloudflare_challenge(200, &html, None) {
            Err(BrowserError::Challenge)
        } else if let Some((s @ (403 | 503), _)) = main_doc {
            Err(BrowserError::Forbidden(s as u16))
        } else {
            Err(BrowserError::NoMatch)
        }
    }

    async fn eval(&mut self, url: &Url, js: &str, timeout: Duration) -> BrowserResult<Value> {
        self.goto(url, &WaitFor::Load, timeout).await?;
        self.iso_eval(js, timeout).await
    }

    fn user_agent(&self) -> String {
        if self.ua.is_empty() {
            self.default_ua.clone()
        } else {
            self.ua.clone()
        }
    }

    async fn storage_state(&mut self) -> BrowserResult<StorageState> {
        let mut params = json!({});
        if let Some(bc) = &self.browser_context_id {
            params["browserContextId"] = json!(bc);
        }
        // `browserContextId` is only valid on the browser target (no sessionId).
        let got = self.client.call("Storage.getCookies", params, None).await?;
        let cookies = got
            .get("cookies")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(cdp_to_cookie).collect())
            .unwrap_or_default();
        Ok(StorageState::from_cookies(cookies))
    }

    async fn close(self: Box<Self>) {
        // Short timeouts: a wedged browser must not hold the request (and its
        // permit) for a minute here; the watchdog in `CdpClient` relaunches it.
        let _ = self
            .client
            .call_timeout(
                "Target.closeTarget",
                json!({ "targetId": self.target_id }),
                None,
                CLOSE_TIMEOUT,
            )
            .await;
        if let Some(bc) = &self.browser_context_id {
            let _ = self
                .client
                .call_timeout(
                    "Target.disposeBrowserContext",
                    json!({ "browserContextId": bc }),
                    None,
                    CLOSE_TIMEOUT,
                )
                .await;
        }
        // `in_use` / `last_used` bookkeeping happens in `Drop` so it stays
        // correct even if `close()` is never reached (a panic unwinds past it).
    }
}

const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Longest a sniff waits on one script in the page (never past its deadline).
const PAGE_EVAL_TIMEOUT: Duration = Duration::from_secs(5);

/// Disposes a browser context (and so its targets) on drop unless disarmed.
struct DisposeOnDrop(Option<(Arc<CdpClient>, Option<String>)>);

impl Drop for DisposeOnDrop {
    fn drop(&mut self) {
        if let Some((client, Some(bc))) = self.0.take() {
            client.notify(
                "Target.disposeBrowserContext",
                json!({ "browserContextId": bc }),
                None,
            );
        }
    }
}

impl Drop for CdpContext {
    fn drop(&mut self) {
        // The Fetch-domain SSRF guard task (see `spawn_context_guard`) is
        // per-context: without this it would outlive the context it was
        // guarding, one leaked task per acquired context (a real per-request
        // leak, unlike the engine-wide idle reaper). `close()` runs before
        // `Drop` in the normal path (it consumes `self: Box<Self>`, whose
        // fields still drop at the end of that call), so this covers both the
        // explicit-close and the panic-safety-net path below.
        if let Some(h) = self.fetch_guard.take() {
            h.abort();
        }
        // Safety net for the panic path: `close()` normally closes the target
        // gracefully; if we got here without it, fire-and-forget the teardown so
        // Chromium doesn't keep the renderer, and — crucially — release the
        // `in_use` slot so the idle reaper isn't wedged at a phantom count.
        self.client.notify(
            "Target.closeTarget",
            json!({ "targetId": self.target_id }),
            None,
        );
        if let Some(bc) = &self.browser_context_id {
            self.client.notify(
                "Target.disposeBrowserContext",
                json!({ "browserContextId": bc }),
                None,
            );
        }
        self.in_use.fetch_sub(1, Ordering::SeqCst);
        if let Ok(mut t) = self.last_used.lock() {
            *t = Instant::now();
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Fetch-domain SSRF guard + child-target instrumentation
// ─────────────────────────────────────────────────────────────────────────────

/// How the SSRF guard should dispose of one intercepted `Fetch.requestPaused`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FetchDecision {
    Allow,
    Block(&'static str),
}

/// Vet one request URL the browser is about to make — the cheap, early
/// layer of the browser's SSRF defence: `[blocklist]` tracker domains,
/// `localhost` names and literal non-global IPs are failed right here,
/// before Chromium opens a connection. Host *names* are not resolved here:
/// every context egresses through a proxy (cobweb's own connect-time
/// checking `egress_proxy` for `direct`, the operator's/caller's proxy
/// otherwise), and a lookup here would only be a second, raceable opinion
/// on the critical path of every request.
///
/// Schemes cobweb's top-level entry points never see (`data:`, `blob:`,
/// `chrome-extension:`, …) are legitimate here and are left alone.
fn fetch_guard_decision(
    url_s: &str,
    allow_private: bool,
    trackers: Option<&crate::blocklist::DomainSet>,
) -> FetchDecision {
    let Ok(url) = Url::parse(url_s) else {
        // An unparsable "URL" can't be an SSRF vector via cobweb's own network
        // stack either way — let Chromium's own handling deal with it.
        return FetchDecision::Allow;
    };
    match url.scheme() {
        "http" | "https" | "ws" | "wss" => {}
        // data:/blob:/chrome-extension:/about:/... never hit the network as an
        // arbitrary host the way http(s) does.
        _ => return FetchDecision::Allow,
    }
    let Some(host) = url.host_str() else {
        return FetchDecision::Allow;
    };
    let bare = crate::ssrf::strip_brackets(host);
    if let Some(set) = trackers {
        if crate::blocklist::host_is_blocked(set, bare) {
            return FetchDecision::Block("blocklisted tracker/ad domain");
        }
    }
    // Trailing dot stripped, as in `ssrf::redirect_block_reason`.
    let lower = bare.trim_end_matches('.').to_ascii_lowercase();
    if !allow_private && (lower == "localhost" || lower.ends_with(".localhost")) {
        return FetchDecision::Block("localhost");
    }
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        if let Some(r) = crate::ssrf::block_reason(ip, allow_private) {
            return FetchDecision::Block(r);
        }
    }
    FetchDecision::Allow
}

/// A caller-supplied raw proxy URL with its host replaced by the address it
/// was vetted to. `ssrf::guard_egress` checked the name earlier, but Chromium
/// would resolve it again on its own — a rebinding record could flip it to
/// an internal address in between. Pinning the vetted IP closes that.
async fn pinned_proxy_server(
    proxy: &Url,
    allow_private: bool,
    settings: Option<&crate::settings::RuntimeSettings>,
) -> BrowserResult<String> {
    let host = proxy.host_str().unwrap_or_default();
    let port = proxy.port_or_known_default().unwrap_or(1080);
    let addrs = crate::ssrf::vetted_socket_addrs(host, port, allow_private, settings)
        .await
        .map_err(|e| BrowserError::Unavailable(format!("proxy_url refused: {e}")))?;
    let mut pinned = proxy.clone();
    let _ = pinned.set_ip_host(addrs[0].ip());
    chromium_proxy_server(&pinned)
}

/// An egress proxy URL in the form Chromium's `proxyServer` accepts. Chromium
/// knows no `socks5h`/`socks4a` (it already resolves names at a SOCKS5 proxy,
/// and fails every navigation with ERR_NO_SUPPORTED_PROXIES on the `h` form)
/// and ignores userinfo, so a proxy that needs credentials is refused here
/// instead of failing later with a 407 or a refused SOCKS handshake.
fn chromium_proxy_server(proxy: &Url) -> BrowserResult<String> {
    if !proxy.username().is_empty() || proxy.password().is_some() {
        return Err(BrowserError::Unavailable(
            "the browser tier can't use a proxy that needs credentials".into(),
        ));
    }
    let scheme = match proxy.scheme() {
        "socks5h" => "socks5",
        "socks4a" => "socks4",
        s => s,
    };
    let host = proxy.host_str().unwrap_or_default();
    Ok(match proxy.port_or_known_default() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    })
}

/// `Target.setAutoAttach` params used for the page and, recursively, every
/// adopted child: attach children *paused* so they can be instrumented
/// before they run.
fn auto_attach_params() -> Value {
    json!({ "autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true })
}

/// Everything the per-context guard task needs, cloned out of `CdpContext`.
struct GuardCtx {
    client: Arc<CdpClient>,
    sessions: Arc<StdMutex<std::collections::HashSet<String>>>,
    allow_private: bool,
    /// `[blocklist]` domains when the context's `block_trackers` is set.
    trackers: Option<Arc<crate::blocklist::DomainSet>>,
    /// UA + UA-CH client-hints metadata for `Emulation.setUserAgentOverride`,
    /// applied to every child target (same value the page session got).
    ua_override: Value,
    /// `Network.setBlockedURLs` list (static `BLOCKED_URLS` or empty).
    blocked_urls: Arc<Vec<String>>,
}

impl GuardCtx {
    fn owns(&self, sid: &str) -> bool {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(sid)
    }
}

/// Spawn the per-context background task that
///
/// * answers every `Fetch.requestPaused` belonging to one of the context's
///   sessions (SSRF guard + `[blocklist]` tracker blocking), and
/// * adopts every child target auto-attached under one of them: popups are
///   closed, anything else (cross-site iframe, worker) is registered in
///   `sessions`, instrumented (`Fetch.enable` first) and only then resumed.
///
/// This is what closes the SSRF gap `ssrf::guard_url` leaves open once a
/// browser context exists: that guard only vets the *entry-point* URL, never
/// a sub-resource, a redirect, or a `fetch()`/XHR/WebSocket a page's own JS
/// (including `/v1/eval`'s payload) makes afterwards.
///
/// Reads the client's dedicated control channel, which carries only these
/// two event kinds, so a busy page's `Network.*` flood can't make it lag.
fn spawn_context_guard(g: GuardCtx) -> tokio::task::JoinHandle<()> {
    let mut ev = g.client.subscribe_control();
    let g = Arc::new(g);
    tokio::spawn(async move {
        loop {
            let e = match ev.recv().await {
                Ok(e) => e,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                    tracing::warn!(dropped = n, "browser guard: control stream lagged");
                    continue;
                }
                Err(_) => break, // CDP connection gone
            };
            let Some(sid) = e.session_id.clone() else {
                continue;
            };
            if !g.owns(&sid) {
                continue;
            }
            match e.method.as_str() {
                "Fetch.requestPaused" => {
                    let Some(request_id) = e
                        .params
                        .get("requestId")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                    else {
                        continue;
                    };
                    let url_s = e
                        .params
                        .pointer("/request/url")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    // The decision is synchronous (no DNS); only the CDP
                    // round-trip answering it is awaited, off this loop.
                    let decision =
                        fetch_guard_decision(&url_s, g.allow_private, g.trackers.as_deref());
                    let client = g.client.clone();
                    tokio::spawn(async move {
                        answer_paused(&client, &sid, request_id, &url_s, decision).await;
                    });
                }
                "Target.attachedToTarget" => {
                    let g = g.clone();
                    let params = e.params.clone();
                    tokio::spawn(async move { adopt_child(&g, &params).await });
                }
                _ => {}
            }
        }
    })
}

async fn answer_paused(
    client: &CdpClient,
    sid: &str,
    request_id: String,
    url_s: &str,
    decision: FetchDecision,
) {
    match decision {
        FetchDecision::Block(reason) => {
            tracing::debug!(
                url = %crate::util::redact_url_str(url_s),
                reason,
                "browser: blocking a request"
            );
            let _ = client
                .call_timeout(
                    "Fetch.failRequest",
                    json!({ "requestId": request_id, "errorReason": "BlockedByClient" }),
                    Some(sid),
                    Duration::from_secs(5),
                )
                .await;
        }
        FetchDecision::Allow => {
            let _ = client
                .call_timeout(
                    "Fetch.continueRequest",
                    json!({ "requestId": request_id }),
                    Some(sid),
                    Duration::from_secs(5),
                )
                .await;
        }
    }
}

/// Handle one `Target.attachedToTarget` under a session we own.
async fn adopt_child(g: &GuardCtx, params: &Value) {
    let ttype = params
        .pointer("/targetInfo/type")
        .and_then(Value::as_str)
        .unwrap_or("");
    if ttype == "page" || ttype == "tab" {
        // Popups / new tabs (ad popunders): never wanted, burn RAM, and would
        // otherwise run un-guarded. Close instead of instrumenting.
        if let Some(tid) = params
            .pointer("/targetInfo/targetId")
            .and_then(Value::as_str)
        {
            tracing::debug!(tid, "browser: closing popup target");
            let _ = g
                .client
                .call_timeout(
                    "Target.closeTarget",
                    json!({ "targetId": tid }),
                    None,
                    Duration::from_secs(2),
                )
                .await;
        }
        return;
    }
    let Some(child) = params.get("sessionId").and_then(Value::as_str) else {
        return;
    };
    // Registered before anything else so the guard recognises the child's
    // `Fetch.requestPaused` events as soon as they can arrive.
    g.sessions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(child.to_string());
    let s = Some(child);
    let c = &g.client;
    // Fetch first and awaited: this is the one that must be in place before
    // the child is resumed. The rest is best-effort (not every child type
    // supports every domain — e.g. no `Page` on a worker).
    let _ = c
        .call(
            "Fetch.enable",
            json!({ "patterns": [{ "urlPattern": "*", "requestStage": "Request" }] }),
            s,
        )
        .await;
    let ua_fut = async {
        let _ = c
            .call("Emulation.setUserAgentOverride", g.ua_override.clone(), s)
            .await;
    };
    let blocked_fut = async {
        if !g.blocked_urls.is_empty() {
            let _ = c
                .call(
                    "Network.setBlockedURLs",
                    json!({ "urls": *g.blocked_urls }),
                    s,
                )
                .await;
        }
    };
    let _ = tokio::join!(
        c.call("Network.enable", network_enable_params(), s),
        c.call("Page.enable", json!({}), s),
        c.call(
            "Page.addScriptToEvaluateOnNewDocument",
            json!({ "source": CHROME_OBJECT_SHIM_JS }),
            s,
        ),
        c.call("Target.setAutoAttach", auto_attach_params(), s),
        ua_fut,
        blocked_fut,
    );
    // Paused by `waitForDebuggerOnStart` — resume (does NOT enable Runtime events).
    let _ = c
        .call("Runtime.runIfWaitingForDebugger", json!({}), s)
        .await;
}

/// Does `url` match the caller's glob set (path, full URL, or last segment)?
fn glob_hit(pattern: &GlobSet, url: &Url) -> bool {
    if pattern.is_empty() {
        return false;
    }
    pattern.is_match(url.path())
        || pattern.is_match(url.as_str())
        || url
            .path_segments()
            .and_then(|mut s| s.next_back())
            .map(|f| pattern.is_match(f))
            .unwrap_or(false)
}

/// HLS / DASH manifest content types (some CDNs serve the playlist from
/// `/playlist/<id>?…` with no extension, so URL globbing alone misses it).
fn is_manifest_mime(mime: &str) -> bool {
    let m = mime
        .split(';')
        .next()
        .unwrap_or(mime)
        .trim()
        .to_ascii_lowercase();
    matches!(
        m.as_str(),
        "application/vnd.apple.mpegurl"
            | "application/x-mpegurl"
            | "application/mpegurl"
            | "audio/mpegurl"
            | "audio/x-mpegurl"
            | "application/dash+xml"
            | "video/vnd.mpeg.dash.mpd"
    )
}

/// Resource types that could plausibly be — or redirect to — a stream manifest.
/// Static sub-resources never are, so the per-sniff request map skips them.
fn req_type_trackable(t: &str) -> bool {
    !matches!(
        t,
        "Image" | "Font" | "Stylesheet" | "Script" | "Ping" | "CSPViolationReport"
    )
}

/// Resource types whose body is cheap and plausibly a manifest.
fn body_worth_type(t: &str) -> bool {
    matches!(
        t,
        "XHR" | "Fetch" | "Document" | "Other" | "Manifest" | "Prefetch" | "TextTrack"
    )
}

/// Does a decoded response body look like an HLS or DASH manifest?
fn body_is_manifest(s: &str) -> bool {
    let head = s.trim_start();
    head.starts_with("#EXTM3U") || (head.contains("<MPD") && head.contains("urn:mpeg:dash"))
}

/// `base` with `overlay` folded on top: an overlay entry replaces a `base`
/// entry whose name matches case-insensitively, otherwise it is appended. Used
/// to merge `requestWillBeSentExtraInfo` headers (real Cookie / sec-ch-ua /
/// sec-fetch-*) onto the sparse `requestWillBeSent` set.
fn merge_header_lists(
    mut base: Vec<(String, String)>,
    overlay: Vec<(String, String)>,
) -> Vec<(String, String)> {
    for (k, v) in overlay {
        match base.iter_mut().find(|(bk, _)| bk.eq_ignore_ascii_case(&k)) {
            Some(slot) => slot.1 = v,
            None => base.push((k, v)),
        }
    }
    base
}

/// CDP headers object -> `Vec<(name, value)>`.
/// Case-insensitive lookup in a CDP header object (`{"Name": "value"}`).
fn header_ci<'a>(v: Option<&'a Value>, name: &str) -> Option<&'a str> {
    v.and_then(Value::as_object)?
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .and_then(|(_, v)| v.as_str())
}

fn header_map(v: Option<&Value>) -> Vec<(String, String)> {
    v.and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string()))
                .collect()
        })
        .unwrap_or_default()
}

fn cookie_to_cdp(c: &Cookie) -> Value {
    let mut v = json!({
        "name": c.name,
        "value": c.value,
        "domain": c.domain,
        "path": c.path,
        "secure": c.secure,
        "httpOnly": c.http_only,
    });
    if c.expires >= 0.0 {
        v["expires"] = json!(c.expires);
    }
    // Firefox reports a cookie with no SameSite as "None" (what a Byparr
    // delegate hands back), and Chromium silently drops None without Secure.
    if let Some(ss) = c.same_site.as_ref().filter(|s| c.secure || *s != "None") {
        v["sameSite"] = json!(ss);
    }
    v
}

fn cdp_to_cookie(v: &Value) -> Option<Cookie> {
    Some(Cookie {
        name: v.get("name")?.as_str()?.to_string(),
        value: v.get("value")?.as_str()?.to_string(),
        domain: v
            .get("domain")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        path: v
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or("/")
            .to_string(),
        expires: v.get("expires").and_then(Value::as_f64).unwrap_or(-1.0),
        http_only: v.get("httpOnly").and_then(Value::as_bool).unwrap_or(false),
        secure: v.get("secure").and_then(Value::as_bool).unwrap_or(false),
        same_site: v
            .get("sameSite")
            .and_then(Value::as_str)
            .map(str::to_string),
    })
}

/// `Emulation.setUserAgentOverride` params: UA string plus the `userAgentMetadata`
/// a branded desktop Chrome of this version would advertise. Without the
/// metadata the sec-ch-ua / `navigator.userAgentData` surface keeps Chromium's
/// headless defaults — a "Chromium" brand list and an empty `fullVersionList`
/// against a "Chrome/…" UA string, which is exactly the mismatch bot checks
/// look for.
fn ua_override_params(ua: &str, full_version: &str) -> Value {
    // A UA a FlareSolverr delegate earned its cookies with may be Firefox's
    // (Byparr runs Camoufox), which sends no client hints: without metadata
    // Chromium sends none either.
    if !ua.contains("Chrome/") {
        return json!({ "userAgent": ua });
    }
    let major = full_version.split('.').next().unwrap_or(full_version);
    let (arch, bitness) = match std::env::consts::ARCH {
        "aarch64" => ("arm", "64"),
        "arm" => ("arm", "32"),
        _ => ("x86", "64"),
    };
    let (grease, grease_major, order) = grease_brand(major.parse().unwrap_or(0));
    let list = |gv: String, v: &str| {
        let mut l = [Value::Null, Value::Null, Value::Null];
        l[order[0]] = json!({ "brand": grease, "version": gv });
        l[order[1]] = json!({ "brand": "Chromium", "version": v });
        l[order[2]] = json!({ "brand": "Google Chrome", "version": v });
        Value::Array(l.into())
    };
    json!({
        "userAgent": ua,
        "userAgentMetadata": {
            "brands": list(grease_major.to_string(), major),
            "fullVersionList": list(format!("{grease_major}.0.0.0"), full_version),
            "fullVersion": full_version,
            "platform": "Linux",
            "platformVersion": kernel_version(),
            "architecture": arch,
            "bitness": bitness,
            "model": "",
            "mobile": false,
            "wow64": false,
        }
    })
}

/// Chromium's GREASE brand for a major version (`GetGreasedUserAgentBrandVersion`
/// in `components/embedder_support/user_agent_utils.cc`): the fake brand's
/// name, its version and the position of the three brands all rotate with the
/// major. A fixed "Not/A)Brand" v8 is only right for some majors, and a
/// GREASE that disagrees with the version is itself a tell.
/// Returns (brand, version, [grease, chromium, chrome] indices).
pub(crate) fn grease_brand(seed: usize) -> (String, &'static str, [usize; 3]) {
    const CHARS: [char; 11] = [' ', '(', ':', '-', '.', '/', ')', ';', '=', '?', '_'];
    const VERSIONS: [&str; 3] = ["8", "99", "24"];
    const ORDERS: [[usize; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let brand = format!(
        "Not{}A{}Brand",
        CHARS[seed % CHARS.len()],
        CHARS[(seed + 1) % CHARS.len()]
    );
    (
        brand,
        VERSIONS[seed % VERSIONS.len()],
        ORDERS[seed % ORDERS.len()],
    )
}

/// Kernel version for the `sec-ch-ua-platform-version` hint (real desktop
/// Chrome exposes it). Falls back to a plausible LTS version if /proc is
/// unreadable (non-Linux container builds).
fn kernel_version() -> String {
    let raw = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let v = raw
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .take(3)
        .collect::<Vec<_>>()
        .join(".");
    if v.is_empty() {
        "6.8.0".to_string()
    } else {
        v
    }
}

/// `Emulation.setDeviceMetricsOverride` params: the headless default window
/// (800×600) and a mismatched `window.screen` are bot tells; pin a common
/// desktop resolution, consistent with the `--window-size` launch flag.
fn device_metrics_params() -> Value {
    json!({
        "width": 1920,
        "height": 1080,
        "deviceScaleFactor": 1,
        "mobile": false,
        "screenWidth": 1920,
        "screenHeight": 1080,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use serde_json::json;
    use url::Url;

    use crate::browser::engine::BrowserEngine;
    use crate::config::BlocklistConfig;
    use crate::egress::Egress;

    use super::{
        chromium_proxy_server, fetch_guard_decision, merge_header_lists, Blocklist, BrowserConfig,
        CdpEngine, ContextOptions, FetchDecision,
    };

    #[test]
    fn same_site_none_is_kept_only_on_secure_cookies() {
        let same_site = |ss: &str, secure| {
            let mut c = crate::jar::Cookie::new("a", "b", "example.com");
            c.same_site = Some(ss.into());
            c.secure = secure;
            super::cookie_to_cdp(&c)["sameSite"].clone()
        };
        assert!(same_site("None", false).is_null());
        assert_eq!(same_site("None", true), "None");
        assert_eq!(same_site("Lax", false), "Lax");
    }

    #[test]
    fn only_a_chrome_ua_carries_client_hints() {
        let hints =
            |ua| super::ua_override_params(ua, "147.0.7727.55")["userAgentMetadata"].is_object();
        assert!(hints(
            "Mozilla/5.0 (X11; Linux x86_64) Chrome/147.0.0.0 Safari/537.36"
        ));
        assert!(!hints(
            "Mozilla/5.0 (X11; Linux x86_64; rv:135.0) Gecko/20100101 Firefox/135.0"
        ));
    }

    #[test]
    fn ua_ch_grease_matches_real_chrome() {
        // Header values captured from real desktop Chrome 120 and 131.
        let brands = |major: &str| {
            let v = super::ua_override_params("Chrome/x", &format!("{major}.0.1.2"));
            v["userAgentMetadata"]["brands"]
                .as_array()
                .unwrap()
                .iter()
                .map(|b| {
                    format!(
                        "{}/{}",
                        b["brand"].as_str().unwrap(),
                        b["version"].as_str().unwrap()
                    )
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            brands("120"),
            ["Not_A Brand/8", "Chromium/120", "Google Chrome/120"]
        );
        assert_eq!(
            brands("131"),
            ["Google Chrome/131", "Chromium/131", "Not_A Brand/24"]
        );
        let v = super::ua_override_params("Chrome/x", "131.0.1.2");
        assert_eq!(
            v["userAgentMetadata"]["fullVersionList"][2]["version"],
            "24.0.0.0"
        );
    }

    #[test]
    fn chromium_proxy_server_maps_schemes_and_refuses_credentials() {
        let cp = |u: &str| chromium_proxy_server(&Url::parse(u).unwrap());
        assert_eq!(
            cp("socks5h://127.0.0.1:40000").unwrap(),
            "socks5://127.0.0.1:40000"
        );
        assert_eq!(cp("socks4a://[::1]:1080/").unwrap(), "socks4://[::1]:1080");
        assert_eq!(
            cp("http://proxy.lan:3128").unwrap(),
            "http://proxy.lan:3128"
        );
        assert!(cp("socks5://user:pw@mullvad:1080").is_err());
    }

    fn pair(k: &str, v: &str) -> (String, String) {
        (k.to_string(), v.to_string())
    }

    // `fetch_guard_decision` is the pure decision logic behind the Fetch-domain
    // SSRF guard (C1: cobweb's own network stack re-checking every request a
    // browser context makes, not just the entry-point navigation URL). It's
    // deliberately factored out so it's testable without a real Chromium.
    #[test]
    fn fetch_guard_blocks_literal_private_and_metadata_addresses() {
        for url in [
            "http://127.0.0.1:8096/",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5:6379",
            "http://[::1]/",
            "http://localhost./",
            "ws://a.localhost.:9222/",
        ] {
            assert!(
                matches!(
                    fetch_guard_decision(url, false, None),
                    FetchDecision::Block(_)
                ),
                "{url} should be blocked"
            );
        }
    }

    #[test]
    fn fetch_guard_blocks_literal_private_even_on_a_proxied_egress() {
        // Mirrors ssrf::guard_url: the literal-IP check is unconditional
        // regardless of is_direct.
        assert!(matches!(
            fetch_guard_decision("http://127.0.0.1/", false, None),
            FetchDecision::Block(_)
        ));
    }

    #[test]
    fn fetch_guard_allows_public_addresses() {
        assert_eq!(
            fetch_guard_decision("https://1.1.1.1/", false, None),
            FetchDecision::Allow
        );
        // A hostname on a proxied egress is left to the proxy (no DNS here,
        // so this stays hermetic).
        assert_eq!(
            fetch_guard_decision("https://example.com/", false, None),
            FetchDecision::Allow
        );
    }

    #[test]
    fn fetch_guard_blocks_blocklisted_trackers_before_any_dns() {
        let set: crate::blocklist::DomainSet = ["ads.example.com"].into_iter().collect();
        assert!(matches!(
            fetch_guard_decision("https://x.ads.example.com/p.js", false, Some(&set)),
            FetchDecision::Block(_)
        ));
        assert_eq!(
            fetch_guard_decision("https://cdn.example.com/p.js", false, Some(&set)),
            FetchDecision::Allow
        );
    }

    #[test]
    fn fetch_guard_allows_non_http_schemes_untouched() {
        for url in [
            "data:text/plain,hi",
            "blob:https://example.com/abc",
            "about:blank",
        ] {
            assert_eq!(fetch_guard_decision(url, false, None), FetchDecision::Allow);
        }
    }

    #[test]
    fn fetch_guard_respects_allow_private_targets() {
        assert_eq!(
            fetch_guard_decision("http://10.0.0.5/", true, None),
            FetchDecision::Allow
        );
        // ...but never the always-bogus ranges, same as ssrf::block_reason.
        assert!(matches!(
            fetch_guard_decision("http://169.254.169.254/", true, None),
            FetchDecision::Block(_)
        ));
    }

    #[test]
    fn overlay_replaces_case_insensitively_and_appends_new() {
        // base = the sparse requestWillBeSent set; overlay = requestWillBeSentExtraInfo.
        let base = vec![
            pair("User-Agent", "chrome"),
            pair("Referer", "https://example.org/embed/1"),
        ];
        let overlay = vec![
            pair("referer", "https://example.org/embed/1"), // dup, different case
            pair("cookie", "__cf_bm=abc"),
            pair("sec-fetch-site", "same-origin"),
        ];
        let merged = merge_header_lists(base, overlay);

        // referer not duplicated
        assert_eq!(
            merged
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("referer"))
                .count(),
            1
        );
        // cookie + sec-fetch-site folded in
        assert!(merged
            .iter()
            .any(|(k, v)| k == "cookie" && v == "__cf_bm=abc"));
        assert!(merged
            .iter()
            .any(|(k, v)| k == "sec-fetch-site" && v == "same-origin"));
        // UA untouched
        assert!(merged
            .iter()
            .any(|(k, v)| k == "User-Agent" && v == "chrome"));
    }

    /// Test double for Chromium: answers the launch handshake — the first frame
    /// is always `Browser.getVersion`, id 1 — then stays alive reading its fd 3
    /// without ever replying, i.e. a live-but-wedged browser. It refuses a
    /// second launch (marker file) so a test that *does* tear it down mid-run
    /// fails fast instead of waiting out a 30 s `createBrowserContext`.
    fn fake_browser(dir: &std::path::Path) -> String {
        use std::os::unix::fs::PermissionsExt;
        let bin = dir.join("fake-chromium");
        std::fs::write(
            &bin,
            r#"#!/bin/bash
if [ "$1" = "--version" ]; then echo "Chromium 153.0.0.0"; exit 0; fi
marker="$(dirname "$0")/launched"
if [ -e "$marker" ]; then exit 1; fi
: > "$marker"
read -r -u 3 -d '' frame || exit 0
printf '{"id":1,"result":{"version":"153.0.0.0","protocolVersion":"1.3","product":"Chrome"}}\0' >&4
while read -r -u 3 -d '' _; do :; done
"#,
        )
        .unwrap();
        let mut perms = std::fs::metadata(&bin).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&bin, perms).unwrap();
        bin.display().to_string()
    }

    fn ctx_opts() -> ContextOptions {
        ContextOptions {
            egress: Egress::direct(),
            seed: None,
            user_agent: None,
            accept_language: None,
            block_resources: true,
            block_trackers: false,
        }
    }

    /// A browser that stopped answering browser-level calls is wedged, but its
    /// process is alive and still serving the contexts already handed out —
    /// `launched()` must not SIGKILL that process group out from under them
    /// (the idle reaper has always made this `in_use` check; `launched()` did
    /// not).
    #[tokio::test]
    async fn wedged_browser_survives_its_in_flight_contexts() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = BrowserConfig {
            chromium_path: fake_browser(dir.path()),
            no_sandbox: true,
            ..BrowserConfig::default()
        };
        let engine = CdpEngine::new(
            cfg,
            1,
            0, // no idle reaper: `launched()` is the only teardown path here
            true,
            std::sync::Arc::new(Blocklist::new(BlocklistConfig::default())),
        );
        engine.ensure_ready().await.expect("fake Chromium launches");
        let client = {
            let g = engine.launched.lock().await;
            g.as_ref().unwrap().client.clone()
        };
        // What `acquire` records when it hands a context out.
        engine.in_use.fetch_add(1, Ordering::SeqCst);

        // Three browser-level calls that never answer: wedged, not dead.
        for _ in 0..3 {
            let err = client
                .call_timeout(
                    "Target.createBrowserContext",
                    json!({}),
                    None,
                    Duration::from_millis(200),
                )
                .await
                .expect_err("a silent peer must time out");
            assert!(err.to_string().contains("timed out"), "{err}");
        }
        assert!(client.is_wedged());
        assert!(!client.is_closed(), "the double is alive; only wedged");

        // The regression: a live browser killed while a context is in flight.
        assert!(
            engine.acquire(ctx_opts()).await.is_err(),
            "a wedged browser must not be handed out"
        );
        assert!(
            !client.is_closed(),
            "a live browser was SIGKILLed with a context in flight"
        );

        // Once the contexts drain, the next call tears it down as before.
        engine.in_use.fetch_sub(1, Ordering::SeqCst);
        assert!(engine.ensure_ready().await.is_err()); // the double refuses launch #2
        for _ in 0..100 {
            if client.is_closed() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            client.is_closed(),
            "the drained browser was never torn down"
        );
    }
}
