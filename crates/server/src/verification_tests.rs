//! Relay regression tests. The original cases exercised failures on the relay
//! before the Member guard (commit 051301d); they are now regressions.
use super::*;

/// R01: admission and subscription happen under one hub lock, so pending joins cannot overshoot.
#[test]
fn r01_joins_never_exceed_member_cap() {
    for (route, cap) in [("ab".repeat(32), MAX_MEMBERS), ("ab".to_string(), MAX_IN_BUCKET)] {
        let cfg = Cfg::local();
        let members: Vec<_> = (0..cap).map(|_| join(&cfg, &route, true).unwrap().0).collect();
        assert!(matches!(join(&cfg, &route, true), Err(StatusCode::FORBIDDEN)));
        assert_eq!(members[0].room.tx.receiver_count(), cap);
        drop(members);
        assert!(!cfg.hub.lock().unwrap().contains_key(&route), "last member removes the route");
    }
}

/// A full room refuses the 65th socket, and takes the next one as soon as a member's socket is gone: leaving the room's view is not enough,
/// the slot is the socket.
#[test]
fn a_full_room_takes_a_socket_again_once_one_is_released() {
    let cfg = Cfg::local();
    let route = "cd".repeat(32);
    // 64 is the protocol's bound on a room (W7), written out: the cap must be that number, not whatever the constant says
    let mut members: Vec<_> = (0..64).map(|i| join(&cfg, &route, true).unwrap_or_else(|_| panic!("socket {} refused", i + 1)).0).collect();
    assert!(matches!(join(&cfg, &route, true), Err(StatusCode::FORBIDDEN)), "the 65th socket is refused");
    drop(members.pop());
    let (late, _) = join(&cfg, &route, true).expect("a released slot is taken again");
    assert_eq!(late.room.tx.receiver_count(), 64);
    assert!(matches!(join(&cfg, &route, true), Err(StatusCode::FORBIDDEN)), "and the room is full again");
}

/// R02: a join that holds its Arc is already subscribed, so the last leaver cannot remove the
/// route under it, and the next join meets the same channel.
#[test]
fn r02_last_leaver_cannot_orphan_a_join() {
    let cfg = Cfg::local();
    let route = "ab".repeat(32);
    let (original, _) = join(&cfg, &route, true).unwrap();
    let (pending, _) = join(&cfg, &route, true).unwrap();
    drop(original);
    assert!(cfg.hub.lock().unwrap().contains_key(&route));
    let (next, _) = join(&cfg, &route, true).unwrap();
    assert!(Arc::ptr_eq(&pending.room, &next.room));
    assert_eq!(next.room.locals.load(Ordering::SeqCst), 2);
}

/// R03: the WebSocket handler runs (join, `locals += 1`, subscribe, bridges spawned), then the
/// HTTP connection is cancelled before the upgrade completes. The duplex pipe is too small for the
/// 101 response and the client never reads, so the upgrade cannot complete; `conn.abort()` makes
/// it fail. Dropping the callback drops its Member, which releases everything.
#[tokio::test]
async fn r03_failed_upgrade_releases_locals_route_and_bridge() {
    use tokio::io::AsyncWriteExt;
    let bridge = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = bridge.local_addr().unwrap().port();
    let cfg = Cfg { hub: Arc::default(), peers: Arc::new(vec![Peer { host: "127.0.0.1".into(), port, token: "t".into() }]), accept: None, proxy: None };
    let route = "cd".repeat(32);

    let (mut client, server_io) = tokio::io::duplex(16);
    let svc = hyper_util::service::TowerToHyperService::new(router(cfg.clone()));
    let conn = tokio::spawn(hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(server_io), svc).with_upgrades());
    let req = format!("GET /ws/{route} HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n");
    let writer = tokio::spawn(async move { client.write_all(req.as_bytes()).await.unwrap(); client });

    let room = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(r) = cfg.hub.lock().unwrap().get(&route).filter(|r| r.locals.load(Ordering::SeqCst) == 1).cloned() {
                return r;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("handler ran");
    let _client = writer.await.unwrap(); // kept open and never read
    conn.abort();
    let _ = conn.await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    assert_eq!(room.locals.load(Ordering::SeqCst), 0, "local count released");
    assert_eq!(room.tx.receiver_count(), 0);
    assert!(!cfg.hub.lock().unwrap().contains_key(&route), "route removed");
    // The bridge spawned by the handler may dial once; after that it sees no local member and
    // stops (it rechecks after its 3 s back-off).
    if let Ok(Ok((s, _))) = tokio::time::timeout(Duration::from_secs(5), bridge.accept()).await {
        drop(s);
    }
    assert!(tokio::time::timeout(Duration::from_secs(5), bridge.accept()).await.is_err(), "no redial");
}

/// R04 (property): within one 1-second window the relay forwards 30 frames from a member and
/// closes the connection on the 31st, which is never forwarded.
#[tokio::test]
async fn r04_rate_limit_closes_on_the_31st_frame() {
    use futures_util::{SinkExt, StreamExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { super::serve(listener, router(Cfg::local()), std::future::pending()).await.unwrap() });
    let url = format!("ws://{addr}/ws/{}", "ef".repeat(32));
    let (mut rx, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    // The relay's window opens when the sender's connection starts, so time from before it.
    let started = Instant::now();
    let (mut tx, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    for i in 0..31u32 {
        let mut f = vec![0u8; FRAME];
        f[..4].copy_from_slice(&i.to_be_bytes()); // distinct nonces: the relay drops repeats
        tx.send(TMessage::Binary(f.into())).await.unwrap();
    }
    assert!(started.elapsed() < Duration::from_secs(1), "all 31 frames sent inside one window");
    let mut got = vec![];
    while let Ok(Some(Ok(TMessage::Binary(b)))) = tokio::time::timeout(Duration::from_millis(500), rx.next()).await {
        got.push(u32::from_be_bytes(b[..4].try_into().unwrap()));
    }
    assert_eq!(got, (0..30).collect::<Vec<_>>(), "exactly the first 30 forwarded");
    let closed = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match tx.next().await {
                None | Some(Err(_)) | Some(Ok(TMessage::Close(_))) => return true,
                Some(Ok(_)) => {}
            }
        }
    })
    .await;
    assert_eq!(closed, Ok(true), "sender's connection closed");
}

async fn serve(cfg: Cfg) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { super::serve(listener, router(cfg), std::future::pending()).await.unwrap() });
    addr
}

async fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !cond() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
}

fn peer_cfg(port: u16) -> Cfg {
    Cfg { peers: Arc::new(vec![Peer { host: "127.0.0.1".into(), port, token: "t".into() }]), ..Cfg::local() }
}

/// R09: `join` starts a bridge only for peers with no bridge task, decided under the hub lock.
/// Deterministic part: no task has cleared the flag, so a rejoin starts nothing.
#[test]
fn r09_rejoin_does_not_start_a_second_bridge() {
    let cfg = peer_cfg(9); // never dialed: no task is spawned here
    let route = "ab".repeat(32);
    let (a, start) = join(&cfg, &route, true).unwrap();
    assert_eq!(start, vec![0]);
    let (b, start) = join(&cfg, &route, true).unwrap();
    assert!(start.is_empty());
    let bridge_rx = a.room.tx.subscribe(); // a connected bridge keeps the room alive
    drop((a, b));
    let (_c, start) = join(&cfg, &route, true).unwrap();
    assert!(start.is_empty(), "the old task still owns the peer until it stops under the lock");
    drop(bridge_rx);
}

/// R09 on the network (was a counterexample at 4bedb7d): the only member leaves and another
/// joins inside the bridge's check interval; the far server still sees one bridge.
#[tokio::test]
async fn r09_churn_keeps_one_bridge_to_the_same_peer() {
    let far = Cfg { accept: Some(Arc::new("t".into())), ..Cfg::local() };
    let far_addr = serve(far.clone()).await;
    let near = peer_cfg(far_addr.port());
    let near_addr = serve(near.clone()).await;
    let route = "ab".repeat(32);
    let url = format!("ws://{near_addr}/ws/{route}");
    let bridges = || far.hub.lock().unwrap().get(&route).map_or(0, |r| r.tx.receiver_count());

    let (mut a, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    wait_for("first bridge", || bridges() == 1).await;
    let locals = || near.hub.lock().unwrap().get(&route).map_or(0, |r| r.locals.load(Ordering::SeqCst));
    a.close(None).await.unwrap();
    wait_for("member gone", || locals() == 0).await;
    let (_b, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(bridges(), 1, "one bridge for one room and one peer");
}

/// R10 (was a counterexample at 4bedb7d): a peer accepts TCP and never answers the handshake.
/// When the only member leaves, the stalled dial is dropped and the connection closed.
#[tokio::test]
async fn r10_stalled_bridge_ends_when_the_room_empties() {
    use tokio::io::AsyncReadExt;
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let near = peer_cfg(silent.local_addr().unwrap().port());
    let near_addr = serve(near.clone()).await;
    let route = "ab".repeat(32);
    let (mut a, _) = tokio_tungstenite::connect_async(format!("ws://{near_addr}/ws/{route}")).await.unwrap();
    let (mut s, _) = tokio::time::timeout(Duration::from_secs(5), silent.accept()).await.unwrap().unwrap();
    let room = near.hub.lock().unwrap().get(&route).cloned().unwrap();
    a.close(None).await.unwrap();

    let mut buf = vec![0; 4096];
    let closed = tokio::time::timeout(Duration::from_secs(3), async {
        while s.read(&mut buf).await.unwrap_or(0) > 0 {}
    })
    .await;
    assert!(closed.is_ok(), "bridge connection closed within 3 s of the room emptying");
    wait_for("bridge task stopped", || !room.bridged[0].load(Ordering::SeqCst)).await;
    assert!(!near.hub.lock().unwrap().contains_key(&route));
}

/// R06 (audit item 3; was a counterexample: the cache keyed on the 12-byte nonce, so a different
/// frame reusing a seen nonce was dropped as a duplicate). Two different frames with the same
/// nonce both pass; an identical duplicate of each is dropped.
#[test]
fn r06_dedup_keys_on_the_whole_frame() {
    let cfg = Cfg::local();
    let (m, _) = join(&cfg, &"ab".repeat(32), true).unwrap();
    let a = vec![7u8; FRAME];
    let mut b = vec![9u8; FRAME];
    b[..12].copy_from_slice(&a[..12]);
    assert!(m.room.fresh(&a));
    assert!(m.room.fresh(&b), "a different frame with a seen nonce passes");
    assert!(!m.room.fresh(&a), "an identical duplicate is dropped");
    assert!(!m.room.fresh(&b), "an identical duplicate is dropped");
}

/// R06: the cache holds the last SEEN distinct frames. Past that the oldest digest is evicted,
/// and a duplicate of it passes again: the relay bounds memory, the clients refuse the replay.
#[test]
fn r06_dedup_cache_is_bounded_and_evicts_oldest_first() {
    let cfg = Cfg::local();
    let (m, _) = join(&cfg, &"ab".repeat(32), true).unwrap();
    let frame = |i: usize| {
        let mut f = vec![0u8; FRAME];
        f[FRAME - 8..].copy_from_slice(&(i as u64).to_be_bytes());
        f
    };
    for i in 0..=SEEN {
        assert!(m.room.fresh(&frame(i)), "frame {i} is new");
    }
    {
        let s = m.room.seen.lock().unwrap();
        assert_eq!((s.0.len(), s.1.len()), (SEEN, SEEN));
    }
    assert!(!m.room.fresh(&frame(SEEN)), "the newest is still remembered");
    assert!(!m.room.fresh(&frame(1)), "the oldest kept is still remembered");
    assert!(m.room.fresh(&frame(0)), "the evicted one passes again");
}

/// R11: a member that stops reading. Once its socket buffers are full, its relay task waits
/// inside `sink.send`, the only place in `relay` where it does not poll its broadcast receiver.
/// Below the channel's 4 096 frames of backlog nothing else ends it: it keeps its place for as
/// long as traffic stays low. Observed here as: frames are queued for it and it is still a member.
/// The relay must release it within the send deadline of the last progress its socket made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r11_stalled_reader_is_dropped_within_the_send_deadline() {
    use futures_util::SinkExt;
    let cfg = Cfg { accept: Some(Arc::new("t".into())), ..Cfg::local() };
    let addr = serve(cfg.clone()).await;
    let route = "5a".repeat(32);
    // The slow reader: a small receive buffer, the handshake, then never read again.
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(4096).unwrap();
    let stream = sock.connect(addr).await.unwrap();
    let (_slow, _) = tokio_tungstenite::client_async(format!("ws://{addr}/ws/{route}"), stream).await.unwrap();
    // Frames come over a bridge connection (2 000 frames/s allowed), which reads nothing back.
    let (mut flood, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/bridge/{route}?token=t")).await.unwrap();
    let room = cfg.hub.lock().unwrap().get(&route).cloned().expect("route open");
    wait_for("both subscribed", || room.tx.receiver_count() == 2).await;
    // 3 000 distinct frames in three windows: fewer than the channel holds, so no lag.
    for w in 0..3u64 {
        for i in 0..1000u64 {
            let mut f = vec![0u8; FRAME];
            f[..8].copy_from_slice(&(w * 1000 + i).to_be_bytes());
            flood.send(TMessage::Binary(f.into())).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(1100)).await;
    }
    // Let the last frames in flight settle into the socket buffers.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let queued = room.tx.len();
    assert!(queued > 0 && queued < 4096, "frames queued for the slow reader, below lag: {queued}");
    assert_eq!(room.tx.receiver_count(), 2, "the slow reader and the bridge are subscribed");
    assert_eq!(room.locals.load(Ordering::SeqCst), 1, "the slow reader is the only local member");
    // The stall began before this point, so the send in progress times out within SEND_IO from now,
    // unless the socket accepts something more first: that is progress and restarts the deadline.
    // The queue is therefore watched, not assumed to be still. The member released must be the slow
    // reader (the only local one); a released bridge would also lower the receiver count.
    let stalled = Instant::now();
    let mut last_progress = (queued, Instant::now());
    let released = tokio::time::timeout(SEND_IO * 2 + Duration::from_secs(5), async {
        loop {
            let n = room.tx.len();
            if n != last_progress.0 {
                last_progress = (n, Instant::now());
            }
            if room.locals.load(Ordering::SeqCst) == 0 {
                return last_progress.1.elapsed();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    let idle = released.unwrap_or_else(|_| panic!("stalled reader still a member {:?} after the stall was observed ({queued} frames waiting)", stalled.elapsed()));
    assert!(idle <= SEND_IO + Duration::from_secs(2), "released {idle:?} after its last progress, past the send deadline {SEND_IO:?}");
    // The bridge connection stays; the release of the slow reader reaches the subscription count too.
    wait_for("the slow reader's subscription to end", || room.tx.receiver_count() == 1).await;
}

/// R12: how long a connection may take to deliver its request head, enforced while the head is
/// read (a timeout in a route handler would start only after it). See HEADER_TIMEOUT for when it
/// starts.
const HEAD_DEADLINE: Duration = HEADER_TIMEOUT;

/// Reads and discards until the relay closes `s`; the time it took from `from`, or None if it
/// was still open at `limit`.
async fn closed_by_relay(s: &mut tokio::net::tcp::OwnedReadHalf, from: Instant, limit: Duration) -> Option<Duration> {
    use tokio::io::AsyncReadExt;
    let mut b = [0u8; 4096];
    tokio::time::timeout(limit.saturating_sub(from.elapsed()), async {
        while matches!(s.read(&mut b).await, Ok(n) if n > 0) {}
    })
    .await
    .ok()
    .map(|_| from.elapsed())
}

/// R12a: a connection that sends nothing is closed within the head deadline.
#[tokio::test]
async fn r12a_silent_connection_is_closed() {
    let addr = serve(Cfg::local()).await;
    let t = Instant::now();
    let (mut r, _w) = tokio::net::TcpStream::connect(addr).await.unwrap().into_split();
    let took = closed_by_relay(&mut r, t, HEAD_DEADLINE + Duration::from_secs(3)).await;
    assert!(took.is_some(), "silent connection still open {:?} after connecting", t.elapsed());
}

/// R12b: an incomplete request head is closed within the head deadline.
#[tokio::test]
async fn r12b_incomplete_head_is_closed() {
    use tokio::io::AsyncWriteExt;
    let addr = serve(Cfg::local()).await;
    let t = Instant::now();
    let (mut r, mut w) = tokio::net::TcpStream::connect(addr).await.unwrap().into_split();
    w.write_all(format!("GET /ws/{} HTTP/1.1\r\nHost: x\r\n", "ab".repeat(32)).as_bytes()).await.unwrap();
    let took = closed_by_relay(&mut r, t, HEAD_DEADLINE + Duration::from_secs(3)).await;
    assert!(took.is_some(), "incomplete head still open {:?} after connecting", t.elapsed());
}

/// R12c: a head trickled one header line a second cannot extend the deadline.
#[tokio::test]
async fn r12c_trickled_head_cannot_extend_the_deadline() {
    use tokio::io::AsyncWriteExt;
    let addr = serve(Cfg::local()).await;
    let t = Instant::now();
    let (mut r, mut w) = tokio::net::TcpStream::connect(addr).await.unwrap().into_split();
    let trickle = tokio::spawn(async move {
        let mut sent = 0u32;
        if w.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n").await.is_err() {
            return sent;
        }
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if w.write_all(format!("X-{sent}: 1\r\n").as_bytes()).await.is_err() {
                return sent;
            }
            sent += 1;
        }
    });
    let took = closed_by_relay(&mut r, t, HEAD_DEADLINE + Duration::from_secs(3)).await;
    trickle.abort();
    assert!(took.is_some(), "trickled head still open {:?} after connecting", t.elapsed());
}

/// R12d: a complete request whose head arrives in pieces within the deadline is served.
#[tokio::test]
async fn r12d_head_completed_within_the_deadline_is_served() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let addr = serve(Cfg::local()).await;
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    for piece in ["GET / HTT", "P/1.1\r\nHost: x\r\n", "Connection: close\r\n\r\n"] {
        s.write_all(piece.as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let mut head = [0u8; 12];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut head)).await.expect("response").unwrap();
    assert_eq!(&head, b"HTTP/1.1 200");
}

/// R12e: an upgraded WebSocket is not closed by the head deadline: frames still pass after it.
#[tokio::test]
async fn r12e_upgraded_websocket_outlives_the_head_deadline() {
    use futures_util::{SinkExt, StreamExt};
    let addr = serve(Cfg::local()).await;
    let url = format!("ws://{addr}/ws/{}", "ce".repeat(32));
    let (mut a, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    let (mut b, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    tokio::time::sleep(HEAD_DEADLINE + Duration::from_secs(3)).await;
    let mut f = vec![0u8; FRAME];
    f[0] = 7;
    a.send(TMessage::Binary(f.clone().into())).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(3), b.next()).await.expect("frame within 3 s");
    assert!(matches!(got, Some(Ok(TMessage::Binary(x))) if x[..] == f[..]), "the frame passes after the deadline");
}

/// R12f: keep-alive. After a first request served on the connection, an incomplete second head
/// is closed within the head deadline.
#[tokio::test]
async fn r12f_incomplete_second_head_on_a_kept_connection_is_closed() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let addr = serve(Cfg::local()).await;
    let (mut r, mut w) = tokio::net::TcpStream::connect(addr).await.unwrap().into_split();
    w.write_all(b"GET /style.css HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
    // Read the whole first response: its head, then the body by Content-Length.
    let mut got = vec![];
    let mut b = [0u8; 4096];
    let body_len = loop {
        let n = tokio::time::timeout(Duration::from_secs(5), r.read(&mut b)).await.expect("first response").unwrap();
        assert!(n > 0, "closed before the first response");
        got.extend_from_slice(&b[..n]);
        if let Some(e) = got.windows(4).position(|x| x == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&got[..e]).to_ascii_lowercase();
            assert!(head.starts_with("http/1.1 200"), "first request served: {head}");
            let len: usize = head.lines().find_map(|l| l.strip_prefix("content-length:")).expect("content-length").trim().parse().unwrap();
            break len + e + 4;
        }
    };
    while got.len() < body_len {
        let n = tokio::time::timeout(Duration::from_secs(5), r.read(&mut b)).await.expect("first body").unwrap();
        assert!(n > 0, "closed during the first body");
        got.extend_from_slice(&b[..n]);
    }
    let t = Instant::now();
    w.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n").await.unwrap();
    let took = closed_by_relay(&mut r, t, HEAD_DEADLINE + Duration::from_secs(3)).await;
    assert!(took.is_some(), "incomplete second head still open {:?} after it started", t.elapsed());
}

/// R12g: shutdown with a request still in progress. The handler never returns, so graceful
/// shutdown cannot finish it; after the 5 s grace its connection task must be gone (handler
/// dropped, socket closed) before `serve` returns, not merely scheduled for cancellation. `serve`
/// runs in this test's own task and nothing yields between its return and the checks.
#[tokio::test]
async fn r12g_shutdown_releases_blocked_requests_before_returning() {
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicBool, Ordering};
    struct Flag(Arc<AtomicBool>);
    impl Drop for Flag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let dropped = Arc::new(AtomicBool::new(false));
    let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
    let started = Arc::new(std::sync::Mutex::new(Some(started_tx)));
    let d = dropped.clone();
    let app = Router::new().route(
        "/block",
        get(move || {
            let flag = Flag(d.clone());
            let started = started.lock().unwrap().take();
            async move {
                let _flag = flag;
                if let Some(s) = started {
                    let _ = s.send(());
                }
                std::future::pending::<()>().await
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    client.write_all(b"GET /block HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    let t = std::sync::Arc::new(std::sync::Mutex::new(None::<Instant>));
    let t2 = t.clone();
    let stop = async move {
        let _ = started_rx.await;
        *t2.lock().unwrap() = Some(Instant::now());
    };
    super::serve(listener, app, stop).await.unwrap();
    let handler_dropped = dropped.load(Ordering::SeqCst);
    let took = t.lock().unwrap().expect("request started").elapsed();
    // Blocks the only runtime thread: a task merely scheduled for abort cannot run meanwhile.
    std::thread::sleep(Duration::from_millis(100));
    client.set_nonblocking(true).unwrap();
    let mut b = [0u8; 64];
    let socket = client.read(&mut b);
    assert!(handler_dropped, "blocked handler still alive when serve returned ({took:?} after shutdown)");
    assert!(matches!(socket, Ok(0)) || matches!(&socket, Err(e) if e.kind() != std::io::ErrorKind::WouldBlock), "client socket still open when serve returned: {socket:?}");
    assert!(took >= Duration::from_secs(5) && took < Duration::from_secs(7), "shutdown took {took:?}, expected the 5 s grace");
}
