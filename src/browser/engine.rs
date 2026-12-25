//! The browser engine seam (DESIGN.md §3 "CDP client strategy", §8).
//!
//! `resolve()` and `/v1/sniff` depend only on these traits. The default (and
//! only shipping) impl is the hand-rolled CDP client (`browser/cdp.rs`, M2b)
//! which **never sends `Runtime.enable`**; `MockEngine` backs the tests. A
//! `chromiumoxide`-backed fallback was evaluated during design (DESIGN.md §3)
//! but never implemented — this trait is the seam a future one would slot
//! into, not a promise that one already exists.

use std::time::Duration;

use async_trait::async_trait;
use globset::GlobSet;
use url::Url;

use crate::egress::Egress;
use crate::jar::StorageState;

#[derive(Debug, thiserror::Error)]
pub enum BrowserError {
    /// Engine could not start (no Chromium binary, spawn failed, …).
    #[error("browser engine unavailable: {0}")]
    Unavailable(String),
    /// Navigation or sniff exceeded its deadline with no result.
    #[error("browser timed out after {0:?}")]
    Timeout(Duration),
    /// Landed on a Cloudflare / managed-challenge interstitial.
    #[error("landed on a challenge page")]
    Challenge,
    /// The top-level document answered 403/503 with no sign of a Cloudflare
    /// challenge (no interstitial markers, no `cf-mitigated: challenge`): the
    /// site itself refused — e.g. an embed that wants a Referer. Not
    /// something a challenge solver can fix.
    #[error("page answered HTTP {0} (not a challenge)")]
    Forbidden(u16),
    /// Navigation finished but nothing matched `url_pattern`.
    #[error("no request matched the pattern")]
    NoMatch,
    /// Anything from the CDP transport itself.
    #[error("cdp: {0}")]
    Cdp(String),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

pub type BrowserResult<T> = Result<T, BrowserError>;

/// How long `navigate` should wait before returning the page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WaitFor {
    /// `Page.loadEventFired`.
    Load,
    /// `Page.domContentEventFired`.
    DomContentLoaded,
    /// ~500 ms with no in-flight requests.
    NetworkIdle,
    /// A CSS selector appears in the DOM.
    Selector(String),
}

/// What a context is seeded with on acquire.
#[derive(Debug, Clone)]
pub struct ContextOptions {
    pub egress: Egress,
    pub seed: Option<StorageState>,
    pub user_agent: Option<String>,
    pub accept_language: Option<String>,
    /// Block image/font/media/stylesheet requests (cheaper sniffs).
    pub block_resources: bool,
    /// Block tracker/ad domains from `[blocklist]` (independent of
    /// `block_resources` — see `src/blocklist.rs`). A no-op if `[blocklist]`
    /// isn't `enabled` or has no patterns loaded yet.
    pub block_trackers: bool,
}

/// A loaded page (post-JS DOM).
#[derive(Debug, Clone)]
pub struct PageLoad {
    pub html: String,
    pub final_url: Url,
    pub challenge: bool,
}

/// A network hit that matched `url_pattern` during a sniff.
#[derive(Debug, Clone)]
pub struct SniffHit {
    pub url: Url,
    /// Request headers Chromium sent for the matched request — replay these to
    /// fetch the stream (auth, referer, cookie, UA).
    pub request_headers: Vec<(String, String)>,
    pub final_url: Url,
    /// Set when the match came from the response MIME type or body (a
    /// manifest URL without an extension); `None` means "infer from `url`".
    pub kind: Option<crate::fastpath::StreamKind>,
}

#[async_trait]
pub trait BrowserEngine: Send + Sync {
    /// Name for `/health` (`"cdp"`, `"mock"`).
    fn name(&self) -> &'static str;

    /// Lazily launch (first call) or no-op. Cheap after the first success.
    async fn ensure_ready(&self) -> BrowserResult<()>;

    /// Acquire an isolated context; blocks on the context semaphore.
    async fn acquire(&self, opts: ContextOptions) -> BrowserResult<Box<dyn BrowserContext>>;

    /// For `/health`.
    fn contexts_in_use(&self) -> usize;

    /// Tear down Chromium (idle shutdown / process exit).
    async fn shutdown(&self);

    /// Live-update the idle-shutdown threshold (seconds; 0 disables it),
    /// pushed from `PATCH /v1/settings` (`src/settings.rs`). Default no-op —
    /// only `CdpEngine` has a reaper to tune; `MockEngine` doesn't need one.
    fn set_idle_shutdown_secs(&self, _secs: u64) {}

    /// Stop the browser and keep it stopped until the returned guard drops:
    /// waits up to `wait` for live contexts to finish, and holds back new
    /// ones. Taken around a FlareSolverr delegation so two heavyweight
    /// browsers never share the box. `None` = still busy after `wait`.
    async fn pause(&self, _wait: Duration) -> Option<EnginePause> {
        Some(EnginePause::default())
    }
}

/// Held while a [`BrowserEngine`] is paused; dropping it lets the browser
/// relaunch (lazily, on the next acquire).
#[derive(Default)]
pub struct EnginePause {
    /// Every context permit of the engine; released on drop.
    pub(crate) _permits: Option<tokio::sync::OwnedSemaphorePermit>,
}

#[async_trait]
pub trait BrowserContext: Send {
    /// Navigate and return the page once `wait` is satisfied.
    async fn navigate(
        &mut self,
        url: &Url,
        wait: WaitFor,
        timeout: Duration,
    ) -> BrowserResult<PageLoad>;

    /// Navigate to `trigger` (sending `referer` as the navigation's Referer,
    /// if given), then resolve when a request/response URL matches `pattern`.
    /// `Err(Challenge)` if it lands on a challenge first, `Err(Forbidden)` if
    /// the page itself refuses with a plain 403/503.
    /// **Must not enable the `Runtime` domain.**
    async fn sniff(
        &mut self,
        trigger: &Url,
        pattern: &GlobSet,
        timeout: Duration,
        interact_js: Option<&str>,
        referer: Option<&str>,
    ) -> BrowserResult<SniffHit>;

    /// Run `js` in a fresh `Page.createIsolatedWorld`; returns the JSON result.
    async fn eval(
        &mut self,
        url: &Url,
        js: &str,
        timeout: Duration,
    ) -> BrowserResult<serde_json::Value>;

    /// Cookies + storage for jar writeback.
    async fn storage_state(&mut self) -> BrowserResult<StorageState>;

    /// The effective User-Agent this context is sending (for FlareSolverr's
    /// `solution.userAgent`). Empty if unknown.
    fn user_agent(&self) -> String;

    /// Release the context (jar writeback is the caller's job via
    /// `storage_state` before this).
    async fn close(self: Box<Self>);
}
