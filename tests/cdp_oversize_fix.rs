//! Regression: one inbound frame over the reader's 64 MiB cap used to kill the
//! *whole* CDP connection. `read_message` returned `Err`, the reader task broke
//! out of its loop, set `closed` and failed every pending call with
//! "cdp connection closed" — so a single `/v1/eval` whose `Runtime.evaluate`
//! answers `'A'.repeat(70_000_000)` (or an uncapped `document.documentElement
//! .outerHTML`) took down every other context on the sidecar, and `launched()`
//! then SIGKILLed and relaunched Chromium over it.
//!
//! An oversize frame is now dropped per frame — the bytes up to the next NUL
//! are discarded and the loop continues, so the transport stays up and the
//! caller that triggered it simply waits out its own timeout.
//!
//! The peer below stands in for Chromium's `--remote-debugging-pipe` fds 3/4
//! with two `duplex` pairs (one for commands, one for events) and answers each
//! frame with the `id` it was asked; in the failing case the first reply is a
//! 65 MiB frame instead of a normal one.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use cobweb::browser::cdp::CdpClient;

/// One frame *over* the reader's 64 MiB `MAX_MESSAGE_BYTES` cap.
const OVERSIZE_REPLY: usize = 65 * 1024 * 1024;

/// Read one NUL-terminated frame, terminator stripped. `None` on EOF.
async fn read_frame<R: AsyncReadExt + Unpin>(rd: &mut R) -> Option<Vec<u8>> {
    let mut frame = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match rd.read(&mut byte).await {
            Ok(0) | Err(_) => return None,
            Ok(_) => {}
        }
        if byte[0] == 0 {
            return Some(frame);
        }
        frame.push(byte[0]);
    }
}

/// A fake Chromium answering every command with its own `id`. With
/// `oversize_first`, the first reply is a 65 MiB frame — what a
/// `Runtime.evaluate` with `returnByValue` sends back for a 70 MB string.
fn fake_chromium(oversize_first: bool) -> Arc<CdpClient> {
    let (client_cmds, peer_cmds) = tokio::io::duplex(1 << 16);
    let (client_evts, peer_evts) = tokio::io::duplex(1 << 16);
    let client = CdpClient::from_transport(client_evts, client_cmds);
    tokio::spawn(async move {
        let mut peer_cmds = peer_cmds;
        let mut peer_evts = peer_evts;
        let mut oversized = oversize_first;
        while let Some(frame) = read_frame(&mut peer_cmds).await {
            let id = serde_json::from_slice::<Value>(&frame)
                .ok()
                .and_then(|v| v.get("id").and_then(Value::as_u64))
                .unwrap_or(0);
            let out = if oversized {
                oversized = false;
                let mut big = Vec::with_capacity(OVERSIZE_REPLY + 64);
                big.extend_from_slice(format!(r#"{{"id":{id},"result":{{"v":""#).as_bytes());
                big.extend(std::iter::repeat_n(b'A', OVERSIZE_REPLY));
                big.extend_from_slice(br#""}}"#);
                big.push(0);
                big
            } else {
                let mut ok = json!({ "id": id, "result": { "ok": true } })
                    .to_string()
                    .into_bytes();
                ok.push(0);
                ok
            };
            // Replies travel back on the *other* duplex end: `peer_cmds` is
            // the client's write sink, `peer_evts` its read source.
            if peer_evts.write_all(&out).await.is_err() {
                return;
            }
        }
    });
    client
}

async fn browser_call(client: &CdpClient) -> cobweb::browser::engine::BrowserResult<Value> {
    client
        .call_timeout(
            "Target.createBrowserContext",
            json!({}),
            None,
            Duration::from_secs(5),
        )
        .await
}

#[tokio::test]
async fn one_oversized_frame_does_not_kill_the_connection() {
    let client = fake_chromium(true);
    // Two calls in flight; whichever one the peer answers with the 65 MiB
    // frame is the one that loses its reply.
    let (a, b) = tokio::join!(browser_call(&client), browser_call(&client));

    assert!(
        !client.is_closed(),
        "one oversize frame must not close the transport for everyone else"
    );
    let (answered, lost) = if a.is_ok() { (&a, &b) } else { (&b, &a) };
    assert!(
        answered.is_ok(),
        "the other in-flight call must survive, got {:?} / {:?}",
        a.as_ref().err().map(|e| e.to_string()),
        b.as_ref().err().map(|e| e.to_string())
    );
    let msg = lost
        .as_ref()
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(
        msg.contains("timed out"),
        "the caller that lost its reply waits out its own timeout, not a dead connection: {msg}"
    );
}

/// Control: with the same harness and normal replies both calls succeed, so a
/// failure above is the cap and not the peer.
#[tokio::test]
async fn control_two_normal_calls_both_succeed() {
    let client = fake_chromium(false);
    let (a, b) = tokio::join!(browser_call(&client), browser_call(&client));
    assert!(a.is_ok(), "{:?}", a.as_ref().err().map(|e| e.to_string()));
    assert!(b.is_ok(), "{:?}", b.as_ref().err().map(|e| e.to_string()));
    assert!(!client.is_closed());
}
