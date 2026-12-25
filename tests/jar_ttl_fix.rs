//! Regression: a jar entry that a tier just re-solved must not be stale the
//! instant it is written.
//!
//! `persist_success` / the FlareSolverr merge refresh `ttl_hint_secs` from the
//! new `cf_clearance` `Max-Age` but start from a row whose `created` is the
//! *first* solve, so `expiry()` (= created + ttl) can already be in the past:
//! the freshly-obtained clearance is reported as dead, `get_fresh` returns
//! `None`, and every following request goes cookieless into another solve.

use std::time::Duration;

use cobweb::egress::Egress;
use cobweb::jar::{Cookie, Jar, JarEntry, StorageState};

const DOMAIN: &str = "example.com";
const TTL: u64 = 900; // cf_clearance Max-Age

fn clearance(value: &str, expires_unix: f64) -> Cookie {
    let mut c = Cookie::new("cf_clearance", value, DOMAIN);
    c.expires = expires_unix;
    c
}

fn jar(dir: &tempfile::TempDir) -> Jar {
    Jar::new(dir.path().to_path_buf(), Duration::from_secs(2700), 3)
}

/// Tier 3b merge (pipeline.rs): `load` — not `get_fresh` — picks up the row
/// that is already past its TTL, a rotated clearance is merged in, the TTL hint
/// is refreshed from the new `Max-Age`, and the solve is recorded as a success.
#[tokio::test]
async fn res_solved_clearance_is_not_stale() {
    let dir = tempfile::tempdir().unwrap();
    let jar = jar(&dir);
    let egress = Egress::direct();
    let now_unix = chrono::Utc::now().timestamp() as f64;

    // First solve 20 min ago with `Max-Age=900`: its TTL is long gone.
    let mut first = JarEntry::new(DOMAIN, egress.jar_key(), TTL);
    first.created = chrono::Utc::now() - chrono::Duration::minutes(20);
    first.storage_state = StorageState::from_cookies(vec![clearance("old", now_unix - 1_200.0)]);
    jar.save(&first).await.unwrap();
    assert!(jar.get_fresh(DOMAIN, &egress).await.is_none());

    let mut entry = jar.load(DOMAIN, &egress).await.unwrap();
    entry
        .storage_state
        .merge_from(vec![clearance("rotated", now_unix + TTL as f64)]);
    entry.ttl_hint_secs = TTL;
    jar.note_success(entry).await.unwrap();

    let stored = jar.load(DOMAIN, &egress).await.unwrap();
    assert!(
        stored
            .storage_state
            .cookies
            .iter()
            .any(|c| c.name == "cf_clearance" && c.value == "rotated" && c.is_live(now_unix)),
        "the re-solved clearance must be stored and still live"
    );
    assert!(stored.last_ok.is_some(), "a success must stamp last_ok");
    assert_eq!(stored.fail_streak, 0);
    assert!(
        !jar.is_stale(&stored),
        "an entry carrying a clearance valid for another {}s must not be stale",
        TTL
    );
    assert!(
        jar.get_fresh(DOMAIN, &egress).await.is_some(),
        "a just-solved jar must be reusable by the next request"
    );
}

/// `GET /v1/jar` must not report a live entry as expired: the "re-solve by"
/// countdown has to be at least as far out as the cookie itself.
#[tokio::test]
async fn jar_summary_expiry_follows_the_success() {
    let dir = tempfile::tempdir().unwrap();
    let jar = jar(&dir);
    let egress = Egress::direct();
    let now_unix = chrono::Utc::now().timestamp() as f64;

    let mut entry = JarEntry::new(DOMAIN, egress.jar_key(), TTL);
    entry.created = chrono::Utc::now() - chrono::Duration::minutes(20);
    entry.storage_state =
        StorageState::from_cookies(vec![clearance("rotated", now_unix + TTL as f64)]);
    jar.note_success(entry).await.unwrap();

    let summaries = jar.list().await;
    assert_eq!(summaries.len(), 1);
    let s = &summaries[0];
    assert!(
        !s.stale,
        "a successful, cookie-live entry must not be listed stale"
    );
    assert!(
        s.expires_at > chrono::Utc::now(),
        "expires_at is {} — in the past while the clearance is live",
        s.expires_at
    );
}
