//! Regression: the wedge counter must only be charged by browser-level calls
//! that hand their error back to the caller. `acquire()` fires
//! `Browser.setDownloadBehavior` with the result deliberately discarded
//! (`let _ = …`); under load that call can time out without anything having
//! gone wrong, and three of them in a row used to mark a live Chromium as
//! wedged — which `launched()` then answered with a SIGKILL of the whole
//! process group.
//!
//! The peer below stands in for Chromium's `--remote-debugging-pipe` fds 3/4
//! with two `duplex` pairs (one for commands, one for events): it reads and
//! throws every frame away without replying or closing, so the client sees a
//! browser that is alive and reading but never answers.

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tokio::io::AsyncReadExt;

use cobweb::browser::cdp::CdpClient;

/// A call that times out and propagates the error to its caller.
async fn timing_out(client: &CdpClient) {
    let err = client
        .call_timeout(
            "Target.createBrowserContext",
            json!({}),
            None,
            Duration::from_millis(150),
        )
        .await
        .expect_err("a silent peer must time out");
    assert!(err.to_string().contains("timed out"), "{err}");
}

/// Same, for a command whose reply is discarded by the caller.
async fn timing_out_discarded(client: &CdpClient) {
    let _ = client
        .call_timeout_best_effort(
            "Browser.setDownloadBehavior",
            json!({ "behavior": "deny" }),
            None,
            Duration::from_millis(150),
        )
        .await;
}

fn silent_peer() -> Arc<CdpClient> {
    let (client_cmds, peer_cmds) = tokio::io::duplex(1 << 16);
    let (client_evts, peer_evts) = tokio::io::duplex(1 << 16);
    let client = CdpClient::from_transport(client_evts, client_cmds);
    tokio::spawn(async move {
        // Both peer ends stay open: dropping either would give the client an
        // EOF, i.e. a *closed* browser instead of a wedged one.
        let mut peer_cmds = peer_cmds;
        let _keep_peer_evts_open = peer_evts;
        let mut byte = [0u8; 1];
        loop {
            // Drain one NUL-terminated frame at a time and drop it.
            let mut frame = Vec::new();
            loop {
                match peer_cmds.read(&mut byte).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
                if byte[0] == 0 {
                    break;
                }
                frame.push(byte[0]);
            }
            let _ = frame;
        }
    });
    client
}

#[tokio::test]
async fn three_browser_level_timeouts_wedge_a_live_browser() {
    let client = silent_peer();
    for _ in 0..3 {
        timing_out(&client).await;
    }
    assert!(client.is_wedged(), "three unanswered browser-level calls");
    assert!(!client.is_closed(), "the peer is alive: wedged, not dead");
}

#[tokio::test]
async fn discarded_result_timeouts_do_not_count_towards_the_wedge() {
    let client = silent_peer();
    // Two calls that really do propagate their error.
    for _ in 0..2 {
        timing_out(&client).await;
    }
    // The `Browser.setDownloadBehavior` calls that time out under load.
    for _ in 0..3 {
        timing_out_discarded(&client).await;
    }
    assert!(
        !client.is_wedged(),
        "a discarded call timing out must not push a live browser to the wedge limit"
    );
    // The limit still bites for the calls that do propagate.
    timing_out(&client).await;
    assert!(client.is_wedged());
    assert!(!client.is_closed());
}
