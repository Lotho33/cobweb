//! Regression tests for out-of-range `PATCH /v1/settings` values.
//!
//! Every knob has a documented ceiling, and it is applied in both directions:
//! when a patch is applied (`RuntimeSettings::apply`) and when a previously
//! persisted document is loaded (`RuntimeSettings::new`). Without it, one
//! `PATCH {"idle_shutdown_secs": u64::MAX}` disables the Chromium idle reaper
//! for good and survives a restart, and `GET /v1/settings` reports a
//! `nav_timeout_ms` that every consumer clamps away downstream.

use std::time::Duration;

use cobweb::api::dto::MAX_TIMEOUT_MS;
use cobweb::config::SettingsConfig;
use cobweb::settings::{RuntimeSettings, SettingsPatch, MAX_IDLE_SHUTDOWN_SECS};

fn cfg_in(dir: &tempfile::TempDir) -> SettingsConfig {
    SettingsConfig {
        state_path: dir.path().join("settings.json"),
    }
}

#[tokio::test]
async fn patch_clamps_out_of_range_timeout_and_idle_shutdown() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = cfg_in(&dir);
    let s = RuntimeSettings::new(cfg.clone());

    let view = s
        .apply(SettingsPatch {
            nav_timeout_ms: Some(u64::MAX),
            idle_shutdown_secs: Some(u64::MAX),
            ..Default::default()
        })
        .await
        .unwrap();

    // The reported value must be the one actually in force: every consumer
    // clamps `nav_timeout_ms` to [MIN_TIMEOUT_MS, MAX_TIMEOUT_MS] via
    // `api::dto::clamp_timeout_ms`.
    assert_eq!(view.nav_timeout_ms, MAX_TIMEOUT_MS);
    // And an unbounded idle threshold must not disable the Chromium reaper.
    assert_eq!(view.idle_shutdown_secs, MAX_IDLE_SHUTDOWN_SECS);
    assert_eq!(s.nav_timeout_ms(), MAX_TIMEOUT_MS);
    assert_eq!(s.idle_shutdown_secs(), MAX_IDLE_SHUTDOWN_SECS);

    // The clamp — not the raw value — is what lands on disk.
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(cfg.state_path).unwrap()).unwrap();
    assert_eq!(doc["nav_timeout_ms"], serde_json::json!(MAX_TIMEOUT_MS));
    assert_eq!(
        doc["idle_shutdown_secs"],
        serde_json::json!(MAX_IDLE_SHUTDOWN_SECS)
    );
}

#[tokio::test]
async fn persisted_out_of_range_document_is_clamped_on_load() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = cfg_in(&dir);
    std::fs::write(
        &cfg.state_path,
        r#"{"nav_timeout_ms":18446744073709551615,"idle_shutdown_secs":18446744073709551615}"#,
    )
    .unwrap();

    let s = RuntimeSettings::new(cfg);
    assert_eq!(s.nav_timeout_ms(), MAX_TIMEOUT_MS);
    assert_eq!(s.idle_shutdown_secs(), MAX_IDLE_SHUTDOWN_SECS);
}

#[tokio::test]
async fn in_range_values_are_stored_verbatim() {
    let dir = tempfile::tempdir().unwrap();
    let s = RuntimeSettings::new(cfg_in(&dir));

    let view = s
        .apply(SettingsPatch {
            nav_timeout_ms: Some(45_000),
            idle_shutdown_secs: Some(120),
            ..Default::default()
        })
        .await
        .unwrap();

    assert_eq!(view.nav_timeout_ms, 45_000);
    assert_eq!(view.idle_shutdown_secs, 120);
}

#[test]
fn request_budget_does_not_overflow_on_extreme_timeouts() {
    for timeout in [
        Duration::from_secs(30),
        Duration::from_secs(u64::MAX / 2 - 15),
        Duration::from_secs(u64::MAX / 2),
        Duration::from_secs(u64::MAX),
        Duration::from_nanos(u64::MAX),
    ] {
        let budget = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            cobweb::pipeline::request_budget(timeout)
        }))
        .unwrap_or_else(|_| panic!("request_budget({timeout:?}) overflowed"));
        // The budget must still cover the step's own timeout, or
        // `tokio::time::timeout` would fire before the step it is wrapping.
        assert!(budget >= timeout, "budget {budget:?} < timeout {timeout:?}");
    }
}
