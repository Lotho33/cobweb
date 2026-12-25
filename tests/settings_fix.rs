//! Regression probe for concurrent `PATCH /v1/settings`: the handler applies
//! the patch and *then* pushes the snapshot into `Jar`/`CdpEngine`. If those
//! two steps can interleave, a slow patch can push a stale snapshot last and
//! leave the `Jar` on an old TTL for the life of the process while
//! `GET /v1/settings` and `settings.json` say otherwise.

use std::path::PathBuf;

use serde_json::Value;
use tokio::net::TcpListener;

use cobweb::config::Config;
use cobweb::state::AppState;

struct App {
    base: String,
    /// Kept so the probe can read the `Jar` the server is actually using.
    state: AppState,
    state_path: PathBuf,
    _dir: tempfile::TempDir,
    http: wreq::Client,
}

impl App {
    async fn spawn() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config::parse(&format!(
            r#"
            [server]
            port = 0
            browser_engine = "none"
            allow_private_targets = true
            [jar]
            path = {jar_path:?}
            [egress.direct]
            proxy = ""
            [settings]
            state_path = {state_path:?}
            "#,
            jar_path = dir.path().join("jar"),
            state_path = dir.path().join("settings.json"),
        ))
        .unwrap();

        let state = AppState::from_config(cfg).unwrap();
        let state_path = dir.path().join("settings.json");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = state.clone();
        tokio::spawn(async move {
            let _ = cobweb::serve_on(serving, listener).await;
        });
        Self {
            base: format!("http://{addr}"),
            state,
            state_path,
            _dir: dir,
            http: wreq::Client::new(),
        }
    }

    async fn live_ttl(&self) -> u64 {
        let body = self
            .http
            .get(format!("{}/v1/settings", self.base))
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap();
        body["jar_default_ttl_secs"].as_u64().unwrap()
    }

    fn persisted_ttl(&self) -> u64 {
        let body: Value =
            serde_json::from_slice(&std::fs::read(&self.state_path).unwrap()).unwrap();
        body["jar_default_ttl_secs"].as_u64().unwrap()
    }

    fn jar_ttl(&self) -> u64 {
        self.state.jar.default_ttl().as_secs()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_settings_patch_keeps_jar_in_sync_with_settings() {
    let app = App::spawn().await;
    const TTLS: [u64; 4] = [1000, 2000, 3000, 4000];
    const ROUNDS: usize = 100;

    let mut desynced = 0usize;
    let mut first: Option<(usize, u64, u64, u64)> = None;

    for round in 0..ROUNDS {
        let mut tasks = Vec::with_capacity(TTLS.len());
        for ttl in TTLS {
            let http = app.http.clone();
            let base = app.base.clone();
            tasks.push(tokio::spawn(async move {
                let _ = http
                    .patch(format!("{base}/v1/settings"))
                    .json(&serde_json::json!({ "jar_default_ttl_secs": ttl }))
                    .send()
                    .await;
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }

        let (live, jar, persisted) = (app.live_ttl().await, app.jar_ttl(), app.persisted_ttl());
        if jar != live || persisted != live {
            desynced += 1;
            if first.is_none() {
                first = Some((round, jar, live, persisted));
            }
        }
    }

    assert_eq!(
        desynced, 0,
        "Jar TTL diverged from GET /v1/settings + settings.json in {desynced}/{ROUNDS} rounds; \
         first (round, jar, live, persisted) = {first:?}"
    );
}
