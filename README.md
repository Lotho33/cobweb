# cobweb

A small, self-hosted **headless-browser fetch sidecar**. Given a web page an
operator is authorised to access, cobweb resolves the playable HLS/DASH stream
URL behind the player and hands it back with the headers/cookies needed to fetch
it — so a media player can stream it directly.

It is the companion service for [mycelium](https://github.com/Lotho33/mycelium),
which calls it over plain HTTP. It can also be used on its own.

> **Please read [DISCLAIMER.md](DISCLAIMER.md).** cobweb ships no content
> sources and no site-specific scrapers. Use it only against services you are
> entitled to access.

> Renamed from `hypha`. The old `HYPHA_CONFIG` env var is still honoured;
> Prometheus metrics are now `cobweb_*`.

## How it works

Requests go through tiers, cheapest first:

1. **Fast path** — an impersonated HTTP GET (`wreq` / BoringSSL) with the
   per-domain cookie jar attached. If the player HTML already contains the
   manifest URL, that's the whole request: ~10 MB resident, no browser.
   If it doesn't, the page's iframes are fetched the same way (two levels
   deep) before giving up on plain HTTP. Two common script encodings (the
   `eval(function(p,a,c,k,e,d)…)` packer and `atob("…")`) are read too,
   without running any script. `/v1/sniff` starts here too when
   its pattern names a manifest (`*.m3u8*`, `*.mpd`) and no `interact_js` is
   given; the URL is returned only if it downloads as a real playlist, twice.
2. **Browser sniff** — a single headless Chromium, driven over the DevTools
   protocol, watches the network for the `*.m3u8` / `*.mpd` the page
   requests. Used only when the fast path can't see the URL.
3. **FlareSolverr delegate** *(optional, build with `--features
   flaresolverr`)* — hand a hard page to an external, separately-run
   FlareSolverr instance and retry the sniff with the cookies it returns.
   Point `[flaresolverr].endpoint` at it; unset by default. Its browser has
   no SSRF guard of its own: run it on an isolated container network, not
   the host's. cobweb stops its own Chromium while the delegate works, so
   the two never use memory at the same time; other browser requests queue
   meanwhile. It serves `/v1/resolve` and `/v1/sniff`, one page at a time, and
   finishes even if the caller has stopped waiting: the cookies are saved, so
   the next attempt can use them. After a failure a site is left alone for 5
   minutes. It handles full-page challenges, not a Turnstile widget inside a
   page that otherwise loads.

If every tier fails on a challenge, cobweb returns a structured
`needs_manual_solve` error — it has no interactive solve capability of its
own (dropped entirely; it isn't cobweb's job to defeat a site's anti-bot
protection by hand). A caller can react to that however it wants, e.g. by
pointing at a FlareSolverr instance.

Supporting pieces:

- **Persistent cookie jar** — one file per `(registrable domain, egress)`, so a
  session established once is reused by later automated calls until it expires.
- **Modular egress** — named VPN/proxy profiles chosen per request; no always-on
  global tunnel. Fail-closed if the chosen proxy is unreachable.
- **FlareSolverr-compatible API** *(optional, `--features flaresolverr`)* —
  cobweb can also *speak* the FlareSolverr v1 request format, so tools that
  already have a FlareSolverr client can use it without changes. It is only
  a wire format: requests run through the same headless browser as above,
  and a challenge page comes back as an error, not solved.

See **[DESIGN.md](DESIGN.md)** for the full rationale.

## Configuration

Copy `config.example.toml`, set `COBWEB_CONFIG` to its path. Every knob is
documented inline. Set `[server].api_key` (or `COBWEB_API_KEY`): without it the
API is unauthenticated. `[server].bind` defaults to `127.0.0.1`; only bind a
routable address with a key, behind a trusted reverse proxy or on a private
container network. Requests carrying an `Origin` header (i.e. from a browser)
are always refused.

## Building / testing

No host toolchain needed — on the host the `Makefile` runs cargo in the
devcontainer's compose service (same image and cache volumes as VS Code):

```sh
make test     # cargo test   (in-container)
make check    # cargo clippy --all-targets
make run      # cargo run -- --config config.dev.toml   → http://localhost:8191
```

Or open the folder in the devcontainer (`.devcontainer/`).

### Smoke test

```sh
curl -s localhost:8191/health | jq
curl -s localhost:8191/v1/resolve \
  -H 'content-type: application/json' \
  -d '{"url":"https://<a-page-you-can-access>","mode":"auto"}' | jq
```

## Features (Cargo)

| feature | default | what |
|---|:---:|---|
| `flaresolverr` | — | opt-in: FS-compatible API (`POST /v1`) + outbound delegate |
| `ytdlp` | — | opt-in: shell out to a `yt-dlp` binary for hosts it handles |

Nothing optional is compiled by default (`cargo build`, `docker build .`).
The published `ghcr.io` image is built with `FEATURES=flaresolverr`, so
existing deployments keep the delegate; build your own with
`docker build --build-arg FEATURES="" .` to leave it out.

## License

MIT — see [LICENSE](LICENSE). Third-party components and their licenses are
listed in [NOTICE](NOTICE).
