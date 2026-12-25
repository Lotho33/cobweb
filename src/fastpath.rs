//! Tier 2 — the fast path (DESIGN.md §2).
//!
//! An impersonated HTTP GET with the jar's cookies attached, sent through the
//! request's egress. If the response carries a stream URL (regex/known-pattern
//! sniff on the player HTML) we're done in ~10 MB and never touch a browser.
//! A Cloudflare challenge or a "needs JS" page escalates.
//!
//! The client is behind the [`FastClient`] trait so `wreq` can be swapped for
//! `impit` without touching the pipeline (DESIGN.md §14.1).

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures_util::StreamExt;
use url::Url;

use crate::egress::Egress;
use crate::error::{CobwebError, Result};
use crate::jar::Cookie;
use crate::settings::RuntimeSettings;
use crate::util::BoundedMap;

/// The User-Agent [`WreqClient`] sends on its own (set by its emulation
/// profile, checked by a test): what a caller must replay when a stream was
/// found without a jar-pinned one.
pub const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36";

/// The `sec-ch-ua*` headers Chrome sends with `ua`, or `None` if `ua` isn't a
/// Chromium one. The emulation profile has its own fixed set, so a jar-pinned
/// User-Agent needs these or the request names two browsers at once.
pub fn client_hints(ua: &str) -> Option<[(String, String); 3]> {
    let major: usize = ua
        .split_once("Chrome/")?
        .1
        .split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()?;
    let platform = [
        ("Android", "Android"),
        ("Windows", "Windows"),
        ("Macintosh", "macOS"),
        ("CrOS", "Chrome OS"),
        ("Linux", "Linux"),
    ]
    .iter()
    .find(|(token, _)| ua.contains(token))?
    .1;
    let (grease, grease_major, order) = crate::browser::cdp_engine::grease_brand(major);
    let mut brands = [const { String::new() }; 3];
    brands[order[0]] = format!("\"{grease}\";v=\"{grease_major}\"");
    brands[order[1]] = format!("\"Chromium\";v=\"{major}\"");
    brands[order[2]] = format!("\"Google Chrome\";v=\"{major}\"");
    let mobile = if ua.contains("Mobile") { "?1" } else { "?0" };
    Some([
        ("sec-ch-ua".into(), brands.join(", ")),
        ("sec-ch-ua-mobile".into(), mobile.into()),
        ("sec-ch-ua-platform".into(), format!("\"{platform}\"")),
    ])
}

/// What the pipeline hands the client for one fetch.
pub struct FetchRequest<'a> {
    pub url: &'a Url,
    pub egress: &'a Egress,
    pub user_agent: Option<&'a str>,
    pub accept_language: Option<&'a str>,
    /// Pre-built `Cookie:` header value from the jar (already domain-filtered).
    pub cookie_header: Option<&'a str>,
    pub extra_headers: &'a [(String, String)],
    pub timeout: Duration,
}

pub struct FetchResponse {
    pub status: u16,
    pub final_url: Url,
    pub headers: Vec<(String, String)>,
    pub body: String,
    /// Parsed from every `Set-Cookie` on the response.
    pub set_cookies: Vec<Cookie>,
}

impl FetchResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[async_trait]
pub trait FastClient: Send + Sync {
    async fn fetch(&self, req: FetchRequest<'_>) -> Result<FetchResponse>;
    /// Identifier for logs / `/health` (`"wreq"`, `"impit"`, `"mock"`).
    fn engine(&self) -> &'static str;
    /// A raw streaming `wreq::Client` for the `/v1/fetch` proxy — shares this
    /// client's per-egress connection pool. Only the real `wreq` engine
    /// implements it.
    fn raw_client(&self, _egress: &Egress) -> Result<wreq::Client> {
        Err(CobwebError::NotImplemented(
            "raw fetch client not available for this fast engine",
        ))
    }
    /// Drop the cached streaming client of `egress` so the next
    /// [`raw_client`](Self::raw_client) dials fresh connections. Used when the
    /// caller saw a request stall: retrying on the same pooled HTTP/2
    /// connection would stall again.
    fn reset_raw_client(&self, _egress: &Egress) {}
}

// ─────────────────────────────────────────────────────────────────────────────
// wreq implementation
// ─────────────────────────────────────────────────────────────────────────────

/// `wreq`-backed client. Holds one `wreq::Client` per `(egress, kind)` —
/// building one sets up a TLS/H2 fingerprint and a proxy connector, both worth
/// reusing across requests.
pub struct WreqClient {
    /// Capped at [`CLIENT_CACHE_CAP`]: the key includes the egress's jar key,
    /// which for a caller-supplied `proxy_url` is distinct per proxy — an
    /// unbounded map let a caller cycling through proxy URLs pile up whole
    /// clients (TLS context + connection pool each) forever.
    /// Each entry carries when it was built (see `reset_raw_client`).
    cache: Mutex<BoundedMap<String, (wreq::Client, Instant)>>,
    /// Passed to the per-client [`crate::ssrf::GuardedResolver`].
    allow_private_targets: bool,
    /// `[server].allow_private_proxies`: a raw request `proxy_url`'s host may
    /// be private too (see `with_private_proxies`).
    private_proxies: bool,
    /// Shared with every cached client's `GuardedResolver` so a live
    /// `[settings].dns_servers` change (`GET/PATCH /v1/settings`) takes
    /// effect immediately, without rebuilding any cached `wreq::Client`.
    settings: Arc<RuntimeSettings>,
}

/// Max cached `wreq::Client`s (named profiles × 2 kinds, plus recent raw
/// proxies). An evicted client is simply rebuilt on next use.
const CLIENT_CACHE_CAP: usize = 64;

/// A client younger than this is not rebuilt by `reset_raw_client`: several
/// requests stalled on the same connection ask for a reset at once, and the
/// first rebuild already serves them all.
const CLIENT_RESET_MIN_AGE: Duration = Duration::from_secs(3);

/// How a cached `wreq::Client` should be tuned.
#[derive(Clone, Copy)]
enum ClientKind {
    /// Buffer-and-sniff fast path (`FastClient::fetch`): caller sets a
    /// per-request total timeout, body capped at 8 MiB.
    FastPath,
    /// Streaming `/v1/fetch` proxy: connect + read-inactivity guards only.
    Stream,
}

impl WreqClient {
    pub fn new(allow_private_targets: bool, settings: Arc<RuntimeSettings>) -> Self {
        Self {
            cache: Mutex::new(BoundedMap::new(CLIENT_CACHE_CAP)),
            allow_private_targets,
            private_proxies: false,
            settings,
        }
    }

    /// Mirror `[server].allow_private_proxies`: also let a caller-supplied
    /// raw `proxy_url` resolve to a private address (hard-blocked ranges
    /// still refused).
    pub fn with_private_proxies(mut self, allow: bool) -> Self {
        self.private_proxies = allow;
        self
    }

    fn client_for(&self, egress: &Egress, kind: ClientKind) -> Result<wreq::Client> {
        let key = Self::cache_key(egress, kind);
        if let Some((c, _)) = self
            .cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
        {
            return Ok(c.clone());
        }

        let mut builder = wreq::Client::builder()
            // Every request impersonates a current desktop Chrome — the only
            // profile actually pinned anywhere else in cobweb (the browser
            // tier's own UA/launch flags). A per-jar-entry `fingerprint_id`
            // was speculatively wired through the jar and this call for a
            // future per-domain impersonation profile, but nothing ever wrote
            // one and this was the only reader — removed rather than kept as
            // a field that promised behaviour the code didn't have.
            .emulation(wreq_util::Profile::Chrome147)
            // SSRF guard: resolve + vet every address, re-run on each redirect.
            .dns_resolver({
                let r = crate::ssrf::GuardedResolver::new(
                    self.allow_private_targets,
                    self.settings.clone(),
                );
                // `wreq` resolves the proxy host through this same resolver;
                // an operator-configured profile's proxy is trusted (see
                // `GuardedResolver`'s doc), a raw request `proxy_url` is not.
                match egress.proxy.as_ref().and_then(|p| p.host_str()) {
                    Some(h) if !egress.name.starts_with("raw:") || self.private_proxies => {
                        r.trusting_proxy_host(h)
                    }
                    _ => r,
                }
            })
            // Keep sockets to the same origin warm across the repeated calls a
            // single resolve makes (player HTML, then the manifest probe).
            .pool_idle_timeout(Duration::from_secs(90))
            .pool_max_idle_per_host(8)
            .tcp_keepalive(Duration::from_secs(60))
            // Redirect hops to IP literals never reach the resolver above:
            // vetted by the redirect policy instead (see ssrf::redirect_policy).
            .redirect(crate::ssrf::redirect_policy(self.allow_private_targets));

        builder = match kind {
            // Fast path: the caller sets a per-request total timeout and the
            // body is hard-capped at 8 MiB, so a client-wide timeout would only
            // get in the way.
            ClientKind::FastPath => builder,
            // Stream: a total timeout truncates a healthy long download; guard
            // the two things that actually indicate a stuck upstream instead.
            ClientKind::Stream => builder
                .connect_timeout(Duration::from_secs(15))
                .read_timeout(Duration::from_secs(60)),
        };

        if let Some(proxy_url) = &egress.proxy {
            let proxy = wreq::Proxy::all(proxy_url.as_str()).map_err(|e| {
                CobwebError::Config(format!(
                    "bad proxy {}: {e}",
                    crate::util::redact_url_credentials(proxy_url)
                ))
            })?;
            builder = builder.proxy(proxy);
        } else {
            // Named `direct` must never inherit an ambient HTTP(S)_PROXY env.
            builder = builder.no_proxy();
        }

        let client = builder
            .build()
            .map_err(|e| CobwebError::Other(anyhow::anyhow!("build wreq client: {e}")))?;
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, (client.clone(), Instant::now()));
        Ok(client)
    }

    /// Keyed on the full proxy URL (credentials included — in-memory only),
    /// not `jar_key()`: two raw `proxy_url`s for the same host:port with
    /// different credentials used to share one cached client, so the second
    /// caller silently rode the first one's proxy login.
    fn cache_key(egress: &Egress, kind: ClientKind) -> String {
        let kind_tag = match kind {
            ClientKind::FastPath => "fp",
            ClientKind::Stream => "st",
        };
        format!(
            "{}|{kind_tag}",
            egress.proxy.as_ref().map_or("direct", |p| p.as_str())
        )
    }
}

#[async_trait]
impl FastClient for WreqClient {
    fn engine(&self) -> &'static str {
        "wreq"
    }

    /// Streaming client for `/v1/fetch`: no total request timeout (would
    /// truncate a long segment / progressive file mid-stream), just connect +
    /// read-inactivity guards. Shares the per-egress pool with the fast path.
    fn raw_client(&self, egress: &Egress) -> Result<wreq::Client> {
        self.client_for(egress, ClientKind::Stream)
    }

    /// Requests already running keep their (cloned) client; only new ones get
    /// the fresh pool, and the old connections close once those finish.
    fn reset_raw_client(&self, egress: &Egress) {
        let key = Self::cache_key(egress, ClientKind::Stream);
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache
            .get(&key)
            .is_some_and(|(_, built)| built.elapsed() >= CLIENT_RESET_MIN_AGE)
        {
            cache.remove(&key);
            tracing::info!(egress = %egress.name, "fetch: stalled connection reported, streaming client rebuilt");
        }
    }

    async fn fetch(&self, req: FetchRequest<'_>) -> Result<FetchResponse> {
        let client = self.client_for(req.egress, ClientKind::FastPath)?;

        let mut rb = client.get(req.url.as_str()).timeout(req.timeout);
        if let Some(ua) = req.user_agent {
            rb = rb.header("user-agent", ua);
            for (k, v) in client_hints(ua).into_iter().flatten() {
                rb = rb.header(k, v);
            }
        }
        if let Some(al) = req.accept_language {
            rb = rb.header("accept-language", al);
        }
        if let Some(ch) = req.cookie_header {
            rb = rb.header("cookie", ch);
        }
        for (k, v) in req.extra_headers {
            rb = rb.header(k.as_str(), v.as_str());
        }

        let resp = rb
            .send()
            .await
            .map_err(|e| crate::util::upstream_error("GET", req.url, e))?;

        let status = resp.status().as_u16();
        // wreq's `Response` exposes the final URI (post-redirect) as `uri()`.
        let final_url = Url::parse(&resp.uri().to_string()).unwrap_or_else(|_| req.url.clone());

        let mut headers = Vec::with_capacity(resp.headers().len());
        let mut set_cookies = Vec::new();
        for (name, value) in resp.headers().iter() {
            let v = value.to_str().unwrap_or("").to_string();
            if name.as_str().eq_ignore_ascii_case("set-cookie") {
                if let Some(c) = parse_set_cookie(&v, &final_url) {
                    set_cookies.push(c);
                }
            }
            headers.push((name.as_str().to_string(), v));
        }

        // Bound the body: the fast path only ever wants player HTML / a JSON
        // blob (kilobytes), then runs regexes over the whole thing and may echo
        // it back on /v1/navigate. An unbounded `resp.text()` let a hostile or
        // misconfigured upstream drive memory. Reject a declared oversize
        // Content-Length up front, and hard-cap the streamed read for the
        // chunked / lying case.
        const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
        let content_length = resp.content_length();
        if let Some(len) = content_length {
            if len as usize > MAX_BODY_BYTES {
                return Err(CobwebError::Upstream(format!(
                    "body of {} is {len} bytes, over the {MAX_BODY_BYTES}-byte fast-path cap",
                    crate::util::redact_url_query(req.url)
                )));
            }
        }
        let mut stream = resp.bytes_stream();
        let mut buf: Vec<u8> = match content_length {
            Some(len) if (len as usize) <= MAX_BODY_BYTES => Vec::with_capacity(len as usize),
            _ => Vec::new(),
        };
        while let Some(chunk) = stream.next().await {
            let chunk =
                chunk.map_err(|e| crate::util::upstream_error("read body of", req.url, e))?;
            if buf.len() + chunk.len() > MAX_BODY_BYTES {
                return Err(CobwebError::Upstream(format!(
                    "body of {} exceeded the {MAX_BODY_BYTES}-byte fast-path cap",
                    crate::util::redact_url_query(req.url)
                )));
            }
            buf.extend_from_slice(&chunk);
        }
        // Move the buffer straight into the String when it's valid UTF-8 (the
        // common case: player HTML / JSON) — no second copy.
        let body = match String::from_utf8(buf) {
            Ok(s) => s,
            Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
        };

        Ok(FetchResponse {
            status,
            final_url,
            headers,
            body,
            set_cookies,
        })
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Set-Cookie parsing (enough for cf_clearance ttl extraction, not RFC-complete)
// ─────────────────────────────────────────────────────────────────────────────

/// Parse one `Set-Cookie` for a response from `request_url`. `None` for a
/// malformed cookie, or (RFC 6265 §5.3) one whose `Domain` attribute doesn't
/// cover the responding host or is a public suffix — a site must not be able
/// to plant cookies for someone else's domain in the jar.
pub fn parse_set_cookie(header: &str, request_url: &Url) -> Option<Cookie> {
    let mut parts = header.split(';');
    let first = parts.next()?.trim();
    let (name, value) = first.split_once('=')?;
    let host = request_url
        .host_str()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let mut c = Cookie::new(name.trim(), value.trim(), "");
    c.domain = host.clone();

    let mut max_age: Option<i64> = None;
    let mut expires: Option<f64> = None;
    for attr in parts {
        let attr = attr.trim();
        let (k, v) = match attr.split_once('=') {
            Some((k, v)) => (k.trim().to_ascii_lowercase(), v.trim().to_string()),
            None => (attr.to_ascii_lowercase(), String::new()),
        };
        match k.as_str() {
            "domain" if !v.is_empty() => {
                let d = v.trim_start_matches('.').to_ascii_lowercase();
                let covers_host = host == d || host.ends_with(&format!(".{d}"));
                let is_public_suffix = psl::suffix_str(&d) == Some(d.as_str());
                if !covers_host || is_public_suffix {
                    return None;
                }
                c.domain = d;
            }
            "path" if !v.is_empty() => c.path = v,
            "secure" => c.secure = true,
            "httponly" => c.http_only = true,
            "samesite" if !v.is_empty() => c.same_site = Some(v),
            "max-age" => max_age = v.parse().ok(),
            "expires" => expires = parse_cookie_date(&v),
            _ => {}
        }
    }

    // Max-Age wins over Expires (RFC 6265 §5.3 step 3). Expires used to be
    // ignored outright, so such a cookie was treated as a never-expiring
    // session cookie.
    if let Some(secs) = max_age {
        let now = chrono::Utc::now().timestamp() as f64;
        c.expires = if secs <= 0 { 1.0 } else { now + secs as f64 };
    } else if let Some(at) = expires {
        c.expires = at.max(1.0);
    }
    Some(c)
}

/// The common `Expires` date shapes: RFC 1123 (`Wed, 21 Oct 2015 07:28:00
/// GMT`) and the Netscape dashed form (`Wed, 21-Oct-2015 07:28:00 GMT`).
fn parse_cookie_date(v: &str) -> Option<f64> {
    let v = v.trim();
    chrono::DateTime::parse_from_rfc2822(v)
        .map(|d| d.timestamp())
        .or_else(|_| {
            chrono::NaiveDateTime::parse_from_str(v, "%a, %d-%b-%Y %H:%M:%S GMT")
                .map(|d| d.and_utc().timestamp())
        })
        .ok()
        .map(|t| t as f64)
}

/// `Max-Age` of a named cookie among a batch, as a TTL hint in seconds.
pub fn ttl_hint_from(cookies: &[Cookie], name: &str) -> Option<u64> {
    let now = chrono::Utc::now().timestamp() as f64;
    cookies
        .iter()
        .find(|c| c.name == name && c.expires > now)
        .map(|c| crate::jar::clamp_ttl_secs((c.expires - now).max(0.0) as u64))
}

// ─────────────────────────────────────────────────────────────────────────────
// Challenge detection + stream-URL sniffers
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum StreamKind {
    Hls,
    Dash,
    Progressive,
}

impl StreamKind {
    pub fn from_url(u: &Url) -> Option<Self> {
        let path = u.path().to_ascii_lowercase();
        if path.ends_with(".m3u8") {
            Some(Self::Hls)
        } else if path.ends_with(".mpd") {
            Some(Self::Dash)
        } else if path.ends_with(".mp4") || path.ends_with(".webm") {
            Some(Self::Progressive)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone)]
pub struct StreamHit {
    pub url: Url,
    pub kind: StreamKind,
}

/// True if `body` (or a challenge status) looks like a Cloudflare interstitial.
pub fn looks_like_cloudflare_challenge(
    status: u16,
    body: &str,
    server_header: Option<&str>,
) -> bool {
    let cf_server = server_header
        .map(|s| s.to_ascii_lowercase().contains("cloudflare"))
        .unwrap_or(false);
    // Only markers of the interstitial itself. A Turnstile widget, or the
    // `/cdn-cgi/challenge-platform/scripts/…` bot-management script that
    // Cloudflare injects into ordinary pages, is no reason to give up a sniff.
    let markers = [
        "<title>just a moment",
        "cf-browser-verification",
        "cf_chl_opt",
        "_cf_chl_",
    ];
    // The interstitial markers are always in the document head (title + first
    // scripts); a real challenge page is a few KB. Cap the scan+lowercase alloc
    // instead of copying a body that can be up to MAX_BODY_BYTES.
    let mut end = body.len().min(64 * 1024);
    while end > 0 && !body.is_char_boundary(end) {
        end -= 1;
    }
    let lc = body[..end].to_ascii_lowercase();
    let has_marker = markers.iter().any(|m| lc.contains(m));
    has_marker || ((status == 403 || status == 503) && cf_server && lc.contains("challenge"))
}

/// Look for an HLS/DASH URL in a player page: inside the scripts
/// [`decoded_scripts`] can read, then as written.
pub fn sniff_stream_url(body: &str, base: &Url) -> Option<StreamHit> {
    // Decoded first: a packed script's raw text can look like a URL whose
    // words are still dictionary indices (`//C.D/E.m3u8`).
    // Packers get nested (packed inside packed, or base64 of packed).
    let mut texts = decoded_scripts(body);
    for _ in 0..2 {
        if let Some(hit) = texts.iter().find_map(|t| sniff_plain(t, base)) {
            return Some(hit);
        }
        texts = texts.iter().flat_map(|t| decoded_scripts(t)).collect();
    }
    sniff_plain(body, base)
}

/// Caps on [`decoded_scripts`]: the page chooses its input, and a packer's
/// dictionary can expand a small script a thousandfold.
const MAX_DECODED: usize = 16;
const MAX_DECODED_BYTES: usize = 1024 * 1024;

/// Plain text of the two encodings player pages wrap their config in, undone
/// without running any script: `eval(function(p,a,c,k,e,d){…}('…',62,9,'…'))`
/// (the "Dean Edwards" packer) and `atob("…")` literals.
fn decoded_scripts(body: &str) -> Vec<String> {
    use base64::{alphabet, engine::GeneralPurpose, engine::GeneralPurposeConfig, Engine};
    use once_cell_regex::*;

    let mut out = Vec::new();
    if body.contains(".split('|')") || body.contains(".split(\"|\")") {
        out.extend(
            PACKED
                .get()
                .captures_iter(body)
                .take(MAX_DECODED)
                .filter_map(|c| {
                    let quoted = |a: usize, b: usize| c.get(a).or(c.get(b)).map(|m| m.as_str());
                    unpack(
                        &unescape_js(quoted(1, 2)?),
                        c[3].parse().ok()?,
                        &unescape_js(quoted(4, 5)?),
                    )
                }),
        );
    }
    if body.contains("atob") {
        // As lenient as `atob()`: padding is optional.
        let b64 = GeneralPurpose::new(
            &alphabet::STANDARD,
            GeneralPurposeConfig::new()
                .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
        );
        out.extend(
            ATOB.get()
                .captures_iter(body)
                .take(MAX_DECODED)
                .filter_map(|c| b64.decode(&c[1]).ok())
                .filter_map(|b| String::from_utf8(b).ok()),
        );
    }
    out
}

/// Undo the packer: every word of `payload` is an index, in base `radix`, into
/// the `|`-separated `dict`. An empty entry stands for the word itself.
fn unpack(payload: &str, radix: usize, dict: &str) -> Option<String> {
    if !(2..=62).contains(&radix) {
        return None;
    }
    let dict: Vec<&str> = dict.split('|').collect();
    let index = |word: &str| {
        word.bytes().try_fold(0usize, |n, b| {
            let digit = match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'z' => b - b'a' + 10,
                b'A'..=b'Z' => b - b'A' + 36,
                _ => return None,
            } as usize;
            (digit < radix).then_some(())?;
            n.checked_mul(radix)?.checked_add(digit)
        })
    };
    let mut out = String::with_capacity(payload.len() * 2);
    let mut last = 0;
    for m in once_cell_regex::WORD.get().find_iter(payload) {
        let word = m.as_str();
        out.push_str(&payload[last..m.start()]);
        out.push_str(
            index(word)
                .and_then(|i| dict.get(i))
                .filter(|w| !w.is_empty())
                .unwrap_or(&word),
        );
        last = m.end();
        if out.len() > MAX_DECODED_BYTES {
            return None;
        }
    }
    out.push_str(&payload[last..]);
    Some(out)
}

/// Drop the backslashes of a JS string literal (`\'`, `\\`, `\/`).
fn unescape_js(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some('n' | 'r' | 't') => out.push(' '),
                Some(e) => out.push(e),
                None => {}
            },
            c => out.push(c),
        }
    }
    out
}

/// Explicit player-config keys first (least likely to be a decoy), then any
/// bare `*.m3u8`/`*.mpd`.
fn sniff_plain(body: &str, base: &Url) -> Option<StreamHit> {
    use once_cell_regex::*;

    for re in [KEYED_SOURCE.get(), BARE_MANIFEST.get()] {
        for caps in re.captures_iter(body) {
            let raw = caps
                .name("u")
                .or_else(|| caps.get(1))
                .map(|m| m.as_str())
                .unwrap_or_default()
                .trim()
                .trim_matches(|c| c == '"' || c == '\'' || c == '\\');
            if raw.is_empty() {
                continue;
            }
            // Unescape the two things that actually show up in inlined JSON/JS.
            let cleaned = raw
                .replace("\\/", "/")
                .replace("\\u002F", "/")
                .replace("\\u002f", "/");
            let Ok(resolved) = base.join(&cleaned) else {
                continue;
            };
            if let Some(kind) = StreamKind::from_url(&resolved) {
                return Some(StreamHit {
                    url: resolved,
                    kind,
                });
            }
        }
    }
    None
}

/// `http(s)` iframe targets of a page, in document order, deduplicated and
/// capped at `max`. Lazy-load attributes (`data-src`) count too: that's where
/// click-to-play pages park the real player.
pub fn iframe_urls(body: &str, base: &Url, max: usize) -> Vec<Url> {
    use once_cell_regex::*;

    let mut out: Vec<Url> = Vec::new();
    for tag in IFRAME_TAG.get().find_iter(body) {
        for caps in IFRAME_SRC.get().captures_iter(tag.as_str()) {
            if out.len() >= max {
                return out;
            }
            let raw = caps
                .get(1)
                .or_else(|| caps.get(2))
                .map_or("", |m| m.as_str())
                .trim();
            if raw.is_empty() {
                continue;
            }
            let Ok(mut u) = base.join(&raw.replace("&amp;", "&")) else {
                continue;
            };
            u.set_fragment(None);
            if matches!(u.scheme(), "http" | "https") && !out.contains(&u) {
                out.push(u);
            }
        }
    }
    out
}

/// Tiny lazily-compiled regex holder so we don't pull `once_cell`/`lazy_static`
/// just for this. `OnceLock` is in std.
mod once_cell_regex {
    use regex::Regex;
    use std::sync::OnceLock;

    pub struct LazyRe(OnceLock<Regex>, &'static str);
    impl LazyRe {
        pub const fn new(pat: &'static str) -> Self {
            Self(OnceLock::new(), pat)
        }
        pub fn get(&self) -> &Regex {
            self.0
                .get_or_init(|| Regex::new(self.1).expect("static regex"))
        }
    }

    /// `"file": "....m3u8..."`, `source: '...mpd...'`, `hls: "..."`, `src="..."`.
    pub static KEYED_SOURCE: LazyRe = LazyRe::new(
        r#"(?i)(?:"?(?:file|source|src|hls|dash|url|playlist|manifest)"?\s*[:=]\s*)["'](?P<u>[^"'<>\s]+?\.(?:m3u8|mpd)(?:\?[^"'<>\s]*)?)["']"#,
    );

    /// `}('payload',radix,count,'a|b|c'.split('|')` — the packer's arguments.
    pub static PACKED: LazyRe = LazyRe::new(
        r#"\}\s*\(\s*(?:'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)")\s*,\s*(\d{1,2})\s*,\s*\d+\s*,\s*(?:'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)")\s*\.split\("#,
    );
    pub static WORD: LazyRe = LazyRe::new(r"(?-u:\w)+");
    pub static ATOB: LazyRe = LazyRe::new(r#"\batob\(\s*["']([A-Za-z0-9+/]{12,}={0,2})["']"#);

    pub static IFRAME_TAG: LazyRe = LazyRe::new(r"(?i)<iframe\s[^>]*>");

    /// `src="…"`, `data-src='…'`, `data-lazy-src="…"` inside an iframe tag.
    pub static IFRAME_SRC: LazyRe =
        LazyRe::new(r#"(?i)\s(?:data-(?:lazy-)?)?src\s*=\s*(?:"([^"]*)"|'([^']*)')"#);

    /// Any bare occurrence of an absolute or root-relative manifest URL.
    pub static BARE_MANIFEST: LazyRe =
        LazyRe::new(r#"(?i)((?:https?:)?/{1,2}[^"'<>\s\\]+?\.(?:m3u8|mpd)(?:\?[^"'<>\s\\]*)?)"#);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Url {
        Url::parse("https://example.com/embed/movie/123").unwrap()
    }

    #[test]
    fn sniffs_packed_and_base64_scripts() {
        use base64::Engine;
        let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
        let base = Url::parse("https://p.example/e/1").unwrap();
        let find = |body: &str| sniff_stream_url(body, &base).map(|h| h.url.to_string());

        // Same shape as the reference packer's output, base 62: `A` is 36.
        let mut words: Vec<String> = (0..36).map(|i| format!("w{i}")).collect();
        words[29].clear(); // `t` stands for itself
        let packed = format!(
            r#"eval(function(p,a,c,k,e,d){{while(c--){{}}return p}}('0 1={{A:"B://C.D/E.F?t=G"}};1.H(\'I\')',62,45,'{}|file|https|cdn|example|v||abc|play|it'.split('|'),0,{{}}))"#,
            words.join("|")
        );
        let packed = packed.replace("E.F?t=G", "E.m3u8?t=G");
        assert_eq!(
            find(&packed).as_deref(),
            Some("https://cdn.example/v.m3u8?t=abc")
        );

        let url = "https://cdn.example/b.m3u8?x=1";
        assert_eq!(
            find(&format!(
                r#"play(atob("{}"))"#,
                b64(url).trim_end_matches('=')
            ))
            .as_deref(),
            Some(url)
        );
        // Nested: base64 of a packed script.
        assert!(find(&format!("eval(atob('{}'))", b64(&packed))).is_some());
        // Nothing usable, nothing found; an expansion bomb is dropped.
        assert!(find("eval(atob('AAAAAAAAAAAAAAAA')); x.split('|')").is_none());
        let bomb = format!(
            "}}('{}',2,1,'{}'.split('|')",
            "0 ".repeat(50_000),
            "a".repeat(50_000)
        );
        assert!(decoded_scripts(&bomb).is_empty());
    }

    #[test]
    fn client_hints_agree_with_the_user_agent() {
        // Same brands, order and GREASE the emulation profile sends for 147.
        let h = client_hints(DEFAULT_USER_AGENT).unwrap();
        assert_eq!(
            h[0].1,
            r#""Google Chrome";v="147", "Not.A/Brand";v="8", "Chromium";v="147""#
        );
        assert_eq!(h[2].1, r#""macOS""#);
        let h = client_hints(
            "Mozilla/5.0 (Linux; Android 10; K) Chrome/140.0.0.0 Mobile Safari/537.36",
        );
        let h = h.unwrap();
        assert_eq!((h[1].1.as_str(), h[2].1.as_str()), ("?1", r#""Android""#));
        assert!(client_hints("Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Firefox/140.0").is_none());
    }

    #[test]
    fn sniffs_keyed_player_config() {
        let html = r#"<script>var player = {"file":"https://cdn.example.com/hls/master.m3u8?token=abc","type":"hls"};</script>"#;
        let hit = sniff_stream_url(html, &base()).unwrap();
        assert_eq!(hit.kind, StreamKind::Hls);
        assert_eq!(
            hit.url.as_str(),
            "https://cdn.example.com/hls/master.m3u8?token=abc"
        );
    }

    #[test]
    fn sniffs_escaped_json_slashes() {
        let html = r#"{"sources":[{"src":"https:\/\/x.example\/v\/out.m3u8"}]}"#;
        let hit = sniff_stream_url(html, &base()).unwrap();
        assert_eq!(hit.url.as_str(), "https://x.example/v/out.m3u8");
    }

    #[test]
    fn sniffs_root_relative_manifest() {
        let html = r#"<video-js data-setup='{"sources":[{"src":"/live/stream.mpd"}]}'></video-js>"#;
        let hit = sniff_stream_url(html, &base()).unwrap();
        assert_eq!(hit.kind, StreamKind::Dash);
        assert_eq!(hit.url.as_str(), "https://example.com/live/stream.mpd");
    }

    #[test]
    fn iframe_urls_resolves_filters_and_caps() {
        let html = r#"<iframe src="about:blank" data-src="//player.example/e/1?a=1&amp;b=2"></iframe>
            <IFRAME width=1 SRC='/local#t'></IFRAME><iframe src="/local"></iframe>
            <iframe srcdoc="<p>x</p>"></iframe><iframe src="javascript:void(0)"></iframe>
            <img src="/not-a-frame"><iframe src="https://third.example/"></iframe>"#;
        let urls = |max| -> Vec<String> {
            iframe_urls(html, &base(), max)
                .iter()
                .map(|u| u.to_string())
                .collect()
        };
        assert_eq!(
            urls(8),
            [
                "https://player.example/e/1?a=1&b=2",
                "https://example.com/local",
                "https://third.example/",
            ]
        );
        assert_eq!(urls(1).len(), 1);
    }

    #[test]
    fn no_false_positive_on_plain_html() {
        let html = "<html><body>nothing to see, watch.mp4x not a stream</body></html>";
        assert!(sniff_stream_url(html, &base()).is_none());
    }

    #[test]
    fn detects_cloudflare_interstitial() {
        assert!(looks_like_cloudflare_challenge(
            403,
            "<title>Just a moment...</title><div class=\"cf-browser-verification\">",
            Some("cloudflare")
        ));
        assert!(!looks_like_cloudflare_challenge(
            200,
            "<html>normal page</html>",
            Some("nginx")
        ));
        // A page that merely embeds Turnstile / CF's bot script is not a wall.
        assert!(!looks_like_cloudflare_challenge(
            200,
            "<script src=\"/cdn-cgi/challenge-platform/scripts/jsd/main.js\"></script>\
             <div class=\"cf-turnstile\"></div><p>Just a moment, loading…</p>",
            Some("cloudflare"),
        ));
    }

    #[test]
    fn set_cookie_for_a_foreign_domain_or_public_suffix_is_rejected() {
        let url = Url::parse("https://evil.example.net/").unwrap();
        assert!(parse_set_cookie("a=1; Domain=victim.com", &url).is_none());
        assert!(parse_set_cookie("a=1; Domain=net", &url).is_none());
        let ok = parse_set_cookie("a=1; Domain=.example.net", &url).unwrap();
        assert_eq!(ok.domain, "example.net");
    }

    #[test]
    fn set_cookie_expires_is_honoured_and_max_age_wins() {
        let url = Url::parse("https://example.com/").unwrap();
        let c = parse_set_cookie("a=1; Expires=Wed, 21 Oct 2015 07:28:00 GMT", &url).unwrap();
        assert_eq!(c.expires, 1445412480.0);
        let c = parse_set_cookie("a=1; expires=Wed, 21-Oct-2015 07:28:00 GMT", &url).unwrap();
        assert_eq!(c.expires, 1445412480.0);
        let c = parse_set_cookie(
            "a=1; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Max-Age=100",
            &url,
        )
        .unwrap();
        assert!(c.expires > 1445412480.0);
    }

    #[test]
    fn parses_set_cookie_with_max_age() {
        let url = Url::parse("https://example.com/").unwrap();
        let c = parse_set_cookie(
            "cf_clearance=abcdef; path=/; domain=.example.com; Max-Age=2700; Secure; HttpOnly; SameSite=None",
            &url,
        )
        .unwrap();
        assert_eq!(c.name, "cf_clearance");
        assert_eq!(c.domain, "example.com");
        assert!(c.secure && c.http_only);
        let ttl = ttl_hint_from(&[c], "cf_clearance").unwrap();
        assert!((2600..=2700).contains(&ttl));
    }
}
