//! Regression: `add_source` counted the existing sources, released the lock,
//! and pushed after the network fetch without re-checking — so N concurrent
//! `POST /v1/blocklist/sources` all passed the documented `MAX_SOURCES` (32)
//! cap and every one of them stored a source.

use std::sync::Arc;

use async_trait::async_trait;
use cobweb::blocklist::Blocklist;
use cobweb::config::BlocklistConfig;
use cobweb::fastpath::{FastClient, FetchRequest, FetchResponse};
use cobweb::Result;

/// Documented cap on `[blocklist]` sources (`src/blocklist.rs`).
const MAX_SOURCES: usize = 32;

/// A fast client whose fetches are slow enough that every concurrent
/// `add_source` is still in flight while the others run their pre-fetch check.
struct SlowFast;

#[async_trait]
impl FastClient for SlowFast {
    async fn fetch(&self, req: FetchRequest<'_>) -> Result<FetchResponse> {
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        Ok(FetchResponse {
            status: 200,
            final_url: req.url.clone(),
            headers: Vec::new(),
            body: format!("0.0.0.0 host{}.example.com\n", req.url),
            set_cookies: Vec::new(),
        })
    }
    fn engine(&self) -> &'static str {
        "slow-fake"
    }
}

fn cfg() -> BlocklistConfig {
    BlocklistConfig {
        state_path: tempfile::NamedTempFile::new().unwrap().path().to_path_buf(),
        refresh_interval_secs: 86_400,
        extra_domains: Vec::new(),
        allow_domains: Vec::new(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_add_source_respects_the_max_sources_cap() {
    let fast: Arc<dyn FastClient> = Arc::new(SlowFast);
    let bl = Arc::new(Blocklist::new(cfg()));

    let mut handles = Vec::new();
    for i in 0..40 {
        let bl = bl.clone();
        let fast = fast.clone();
        handles.push(tokio::spawn(async move {
            bl.add_source(format!("http://fixture{}.invalid/hosts.txt", i), &fast)
                .await
        }));
    }

    let mut stored = 0;
    for h in handles {
        match h.await.unwrap() {
            Ok(_) => stored += 1,
            Err(e) => assert_eq!(e.kind(), "conflict", "unexpected error: {e}"),
        }
    }

    assert!(stored < 40, "the {MAX_SOURCES} cap was never enforced");
    assert_eq!(stored, MAX_SOURCES, "the cap must be reached exactly");
    assert_eq!(bl.status().await.sources.len(), MAX_SOURCES);
}
