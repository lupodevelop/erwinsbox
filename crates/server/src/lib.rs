//! Blind relay. Rooms live only in memory and vanish when the last member leaves.
//! The server sees: a route (room id hash, or a crowd bucket), fixed-size opaque frames, timing.
//! No logs, no disk.
//!
//! usage: erwinsbox-server [addr] [--onion [--onion-socks PORT]] [--bridge http://peer[:port]#token]...
//!                          [--accept-bridges token] [--proxy host:port]
//!
//! `--onion` hosts from your own device: it starts a private Tor with a fresh onion service
//! (no port forwarding, nobody learns your IP), prints the address, and on Ctrl-C stops Tor and
//! deletes its keys, so the address never works again. `--onion-socks` also opens a SOCKS port
//! on that Tor (used for bridges to other .onion servers).
//!
//! Bridges tunnel routes between private instances: when a local member opens a route, this
//! server opens one connection per configured peer and relays frames both ways. Each server
//! sees only its own members plus one connection from the other server. Byte-identical frames
//! still in the per-room cache are dropped. Evicted duplicates can pass again; this bounded
//! cache alone does not establish that every cycle between servers terminates.

use axum::{
    body::Bytes,
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Path, Query, State,
    },
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use erwinsbox_proto::FRAME;
use futures_util::{SinkExt, StreamExt};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::sync::broadcast;
use tokio_tungstenite::tungstenite::Message as TMessage;

const MAX_MEMBERS: usize = 64;
/// Crowd buckets (2-hex routes) are shared by many boxes.
const MAX_IN_BUCKET: usize = 512;
const MAX_ROOMS: usize = 4096;
const MAX_FRAMES_PER_SEC: u32 = 30;
/// A bridge carries a whole server's members.
const MAX_BRIDGE_FRAMES_PER_SEC: u32 = 2000;
const SEEN: usize = 16384;

static NEXT_CONN: AtomicU64 = AtomicU64::new(0);

struct Room {
    tx: broadcast::Sender<(u64, Bytes)>,
    /// Members connected directly to this server (bridges excluded).
    locals: AtomicUsize,
    /// SHA-256 of the last SEEN distinct frames: drops duplicates arriving over several bridge
    /// paths. Keyed on the whole frame, so a different frame reusing a nonce is not taken for
    /// one. Oldest first out: a duplicate arriving after its digest was evicted passes again.
    /// Receiver replay guards are separate (P03/P04), scoped to a receiving session (P05b).
    seen: Mutex<(HashSet<[u8; 32]>, VecDeque<[u8; 32]>)>,
    /// One flag per `cfg.peers` entry: a bridge task to that peer is running. Set and cleared
    /// only under the hub lock, together with the `locals` checks that start and stop bridges.
    bridged: Vec<AtomicBool>,
}

impl Room {
    fn fresh(&self, f: &[u8]) -> bool {
        let n: [u8; 32] = Sha256::digest(f).into();
        let mut s = self.seen.lock().unwrap();
        if !s.0.insert(n) {
            return false;
        }
        s.1.push_back(n);
        if s.1.len() > SEEN {
            let old = s.1.pop_front().expect("non-empty");
            s.0.remove(&old);
        }
        true
    }
}

#[derive(Clone)]
pub struct Peer {
    pub host: String,
    pub port: u16,
    pub token: String,
}

#[derive(Clone)]
pub struct Cfg {
    hub: Arc<Mutex<HashMap<String, Arc<Room>>>>,
    pub peers: Arc<Vec<Peer>>,
    pub accept: Option<Arc<String>>,
    pub proxy: Option<String>,
}

// ws:/wss: so the web client can hop between the bridged nodes listed in the invite link.
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; media-src blob:; \
                   connect-src 'self' ws: wss:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

fn file(ct: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, ct),
            (header::CONTENT_SECURITY_POLICY, CSP),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::CACHE_CONTROL, "no-store"),
            (header::HeaderName::from_static("permissions-policy"), "microphone=(self), camera=(), geolocation=(), interest-cohort=()"),
        ],
        body,
    )
        .into_response()
}

pub fn parse_peer(s: &str) -> Peer {
    let (url, token) = s.split_once('#').expect("--bridge needs http://host[:port]#token");
    let hp = url.trim_end_matches('/').strip_prefix("http://").expect("--bridge must be http:// (onion or private network)");
    let (host, port) = match hp.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse().expect("bridge port")),
        None => (hp.to_string(), 80),
    };
    Peer { host, port, token: token.to_string() }
}

/// The relay and the web client it serves, ready for `serve`.
pub fn router(cfg: Cfg) -> Router {
    Router::new()
        .route("/", get(|| async { file("text/html; charset=utf-8", include_str!("../../../web/index.html")) }))
        .route("/app.js", get(|| async { file("text/javascript", include_str!("../../../web/app.js")) }))
        .route("/boxcrypto.js", get(|| async { file("text/javascript", include_str!("../../../web/boxcrypto.js")) }))
        .route("/mlkem.js", get(|| async { file("text/javascript", include_str!("../../../web/mlkem.js")) }))
        .route("/qrcode.js", get(|| async { file("text/javascript", include_str!("../../../web/qrcode.js")) }))
        .route("/link.js", get(|| async { file("text/javascript", include_str!("../../../web/link.js")) }))
        .route("/v5codec.js", get(|| async { file("text/javascript", include_str!("../../../web/v5codec.js")) }))
        .route("/v5session.js", get(|| async { file("text/javascript", include_str!("../../../web/v5session.js")) }))
        .route("/v5client.js", get(|| async { file("text/javascript", include_str!("../../../web/v5client.js")) }))
        .route("/style.css", get(|| async { file("text/css", include_str!("../../../web/style.css")) }))
        .route("/ws/{room}", get(ws))
        .route("/bridge/{room}", get(bridge_in))
        .with_state(cfg)
}

/// How long a client has to send a request head (R12). Hyper starts the timer when it starts
/// reading a head: on a new connection at its first poll, right after the accept, before any
/// byte; on a kept connection once the previous response is out. Bytes arriving do not restart
/// it; a complete head stops it. An upgraded WebSocket is past it.
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(10);

/// Serves the relay on `listener` until `shutdown` resolves: what the server binary and the
/// desktop app's onion relay both run. HTTP/1.1 with keep-alive and upgrades, each request head
/// bounded by HEADER_TIMEOUT. An accept error (descriptors exhausted, a reset) does not stop it.
/// Every connection runs in a supervised task; on shutdown each is asked to finish (graceful
/// shutdown: the request in progress completes, no new one starts) for up to 5 s, then the rest are
/// aborted, and `serve` returns once they are gone. Upgraded WebSockets run in their own tasks, outside this set, as with axum::serve.
pub async fn serve(listener: tokio::net::TcpListener, app: Router, shutdown: impl std::future::Future<Output = ()> + Send + 'static) -> std::io::Result<()> {
    use hyper_util::{
        rt::{TokioIo, TokioTimer},
        service::TowerToHyperService,
    };
    let mut http = hyper::server::conn::http1::Builder::new();
    http.timer(TokioTimer::new()).header_read_timeout(HEADER_TIMEOUT);
    let (stop, stopping) = tokio::sync::watch::channel(false);
    let mut conns = tokio::task::JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        let tcp = tokio::select! {
            r = listener.accept() => match r {
                Ok((tcp, _)) => tcp,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
            Some(_) = conns.join_next(), if !conns.is_empty() => continue,
            _ = &mut shutdown => break,
        };
        let conn = http.serve_connection(TokioIo::new(tcp), TowerToHyperService::new(app.clone())).with_upgrades();
        let mut stopping = stopping.clone();
        conns.spawn(async move {
            tokio::pin!(conn);
            tokio::select! {
                _ = conn.as_mut() => return,
                _ = stopping.wait_for(|s| *s) => {}
            }
            conn.as_mut().graceful_shutdown();
            let _ = conn.await;
        });
    }
    let _ = stop.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), async { while conns.join_next().await.is_some() {} }).await;
    // Abort the rest and wait until each task is gone (its socket and handler dropped):
    // abort_all alone only schedules the cancellation.
    conns.shutdown().await;
    Ok(())
}

impl Cfg {
    /// A plain relay: no bridges in or out (what the desktop app embeds).
    pub fn local() -> Self {
        Cfg { hub: Arc::default(), peers: Arc::new(vec![]), accept: None, proxy: None }
    }
}

/// Private Tor process with a fresh onion service pointing at `addr`. -> (tor, its dir, onion host)
#[cfg(unix)]
pub async fn start_onion(addr: &str, socks: Option<u16>) -> (tokio::process::Child, std::path::PathBuf, String) {
    let tor = std::env::var("ERWINSBOX_TOR").unwrap_or_else(|_| "tor".into());
    start_onion_with(addr, socks, &tor, &std::env::temp_dir()).await
}

#[cfg(not(unix))]
pub async fn start_onion(_addr: &str, _socks: Option<u16>) -> (tokio::process::Child, std::path::PathBuf, String) {
    panic!("--onion needs a Unix system: its private directories and process checks are not built for this one");
}

/// `start_onion` with the Tor program and the directory for its state chosen by the caller. Every
/// attempt gets a new private directory, so no earlier onion identity can be found in it, and a
/// hostname counts only while the Tor that should have written it is still running.
#[cfg(unix)]
pub async fn start_onion_with(addr: &str, socks: Option<u16>, tor: &str, tmp: &std::path::Path) -> (tokio::process::Child, std::path::PathBuf, String) {
    use onion_dirs::{fresh_dir, record_tor, write_record, Record, System};
    let target = addr.replace("0.0.0.0", "127.0.0.1");
    // Proof-of-work defenses first; some Tor builds lack the module and refuse to start with it.
    for pow in [true, false] {
        let dir = fresh_dir(tmp).expect("onion dir");
        let hs = dir.join("hs");
        let torrc = format!(
            "DataDirectory {}\nHiddenServiceDir {}\nHiddenServicePort 80 {target}\n{}SocksPort {}\nLog warn stderr\n",
            dir.join("data").display(),
            hs.display(),
            if pow { "HiddenServicePoWDefensesEnabled 1\n" } else { "" },
            socks.map_or("0".to_string(), |p| format!("127.0.0.1:{p}")),
        );
        std::fs::write(dir.join("torrc"), torrc).expect("torrc");
        // Before Tor exists: a crash after the spawn is then told apart from a crash before it.
        write_record(&dir, &Record::Starting).expect("tor record");
        let mut child = match tokio::process::Command::new(tor)
            .arg("-f")
            .arg(dir.join("torrc"))
            .stdout(std::process::Stdio::null())
            .stderr(if pow { std::process::Stdio::null() } else { std::process::Stdio::inherit() })
            .kill_on_drop(true)
            .spawn()
        {
            Ok(c) => c,
            Err(_) => {
                let _ = std::fs::remove_dir_all(&dir);
                panic!("cannot start tor: install it (brew install tor, apt install tor) or set ERWINSBOX_TOR");
            }
        };
        // So a later start can stop this Tor if this server is killed without cleaning up.
        if let Some(id) = child.id() {
            let _ = record_tor(&System::with_tor(Some(tor.to_string())), &dir, id);
        }
        for _ in 0..240 {
            if matches!(child.try_wait(), Ok(Some(_))) {
                break; // a hostname found now would not belong to a running service
            }
            if let Ok(h) = std::fs::read_to_string(hs.join("hostname")) {
                if !pow {
                    println!("note: this Tor build has no proof-of-work defenses against floods");
                }
                return (child, dir, h.trim().to_string());
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let _ = child.kill().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
    panic!("tor did not create the onion service");
}

fn valid_route(r: &str) -> bool {
    // 64 hex = one box; 2 hex = crowd bucket.
    matches!(r.len(), 2 | 64) && r.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// One connection's hold on a route. Dropping it releases the subscription, the local count and,
/// if nobody else holds the route, the route itself: also when the upgrade fails or is cancelled.
struct Member {
    cfg: Cfg,
    route: String,
    room: Arc<Room>,
    rx: Option<broadcast::Receiver<(u64, Bytes)>>,
    local: bool,
}

impl Drop for Member {
    fn drop(&mut self) {
        self.rx.take();
        if self.local {
            self.room.locals.fetch_sub(1, Ordering::SeqCst);
        }
        cleanup(&self.cfg, &self.route, &self.room);
    }
}

/// Find or create the route and subscribe to it under the hub lock, so the member cap and
/// cleanup see every admitted member. Also returns the peers a local member must start a
/// bridge to: those with no bridge task running for this room.
fn join(cfg: &Cfg, route: &str, local: bool) -> Result<(Member, Vec<usize>), StatusCode> {
    let mut h = cfg.hub.lock().unwrap();
    let room = match h.get(route) {
        Some(r) => {
            let cap = if route.len() == 2 { MAX_IN_BUCKET } else { MAX_MEMBERS };
            if r.tx.receiver_count() >= cap {
                return Err(StatusCode::FORBIDDEN);
            }
            r.clone()
        }
        None => {
            if h.len() >= MAX_ROOMS {
                h.retain(|_, r| r.tx.receiver_count() > 0);
                if h.len() >= MAX_ROOMS {
                    return Err(StatusCode::SERVICE_UNAVAILABLE);
                }
            }
            let r = Arc::new(Room { tx: broadcast::channel(4096).0, locals: AtomicUsize::new(0), seen: Mutex::default(), bridged: cfg.peers.iter().map(|_| AtomicBool::new(false)).collect() });
            h.insert(route.to_string(), r.clone());
            r
        }
    };
    let mut start = vec![];
    if local {
        room.locals.fetch_add(1, Ordering::SeqCst);
        start = (0..room.bridged.len()).filter(|&i| !room.bridged[i].swap(true, Ordering::SeqCst)).collect();
    }
    let rx = Some(room.tx.subscribe());
    Ok((Member { cfg: cfg.clone(), route: route.to_string(), room, rx, local }, start))
}

fn cleanup(cfg: &Cfg, route: &str, room: &Arc<Room>) {
    let mut h = cfg.hub.lock().unwrap();
    if room.tx.receiver_count() == 0 && h.get(route).is_some_and(|r| Arc::ptr_eq(r, room)) {
        h.remove(route);
    }
}

async fn ws(Path(route): Path<String>, State(cfg): State<Cfg>, up: WebSocketUpgrade) -> Response {
    if !valid_route(&route) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let (mut m, start) = match join(&cfg, &route, true) {
        Ok(r) => r,
        Err(c) => return c.into_response(),
    };
    // Tunnel while this server has local members; routes held only by other servers' bridges
    // never keep each other alive. A member hopping here from another node restarts the tunnel.
    for i in start {
        tokio::spawn(bridge_out(cfg.clone(), i, route.clone(), m.room.clone()));
    }
    up.max_message_size(FRAME).max_frame_size(FRAME).on_upgrade(move |s| async move {
        let rx = m.rx.as_mut().expect("subscribed in join");
        relay(s, &m.room, rx, MAX_FRAMES_PER_SEC).await;
    })
}

async fn bridge_in(Path(route): Path<String>, Query(q): Query<HashMap<String, String>>, State(cfg): State<Cfg>, up: WebSocketUpgrade) -> Response {
    let ok = match (&cfg.accept, q.get("token")) {
        (Some(want), Some(got)) => want.len() == got.len() && want.bytes().zip(got.bytes()).fold(0, |a, (x, y)| a | (x ^ y)) == 0,
        _ => false,
    };
    if !ok || !valid_route(&route) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let (mut m, _) = match join(&cfg, &route, false) {
        Ok(r) => r,
        Err(c) => return c.into_response(),
    };
    up.max_message_size(FRAME).max_frame_size(FRAME).on_upgrade(move |s| async move {
        let rx = m.rx.as_mut().expect("subscribed in join");
        relay(s, &m.room, rx, MAX_BRIDGE_FRAMES_PER_SEC).await;
    })
}

async fn relay(sock: WebSocket, room: &Room, rx: &mut broadcast::Receiver<(u64, Bytes)>, max_fps: u32) {
    let me = NEXT_CONN.fetch_add(1, Ordering::Relaxed);
    let (mut sink, mut stream) = sock.split();
    let (mut window, mut count) = (Instant::now(), 0u32);
    loop {
        tokio::select! {
            m = stream.next() => match m {
                Some(Ok(Message::Binary(b))) if b.len() == FRAME => {
                    if window.elapsed() > Duration::from_secs(1) { (window, count) = (Instant::now(), 0); }
                    count += 1;
                    if count > max_fps { break; }
                    if room.fresh(&b) { let _ = room.tx.send((me, b)); }
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                _ => break,
            },
            // A lagged member has missed key frames and would be out of sync: drop it. So is one
            // that takes no frame for SEND_IO: waiting on its send, this task polls neither its
            // receiver (so it would never see the lag) nor its socket, and it would keep its place.
            r = rx.recv() => match r {
                Ok((from, b)) if from != me => if !matches!(tokio::time::timeout(SEND_IO, sink.send(Message::Binary(b))).await, Ok(Ok(()))) { break },
                Ok(_) => {}
                Err(_) => break,
            },
        }
    }
}

/// Deadline for each bridge dial (TCP or SOCKS, plus WebSocket handshake) and each frame sent.
const BRIDGE_IO: Duration = Duration::from_secs(10);
/// Deadline for each frame sent to a member (R11).
const SEND_IO: Duration = Duration::from_secs(10);

/// Tunnel one locally-opened route to peer `i` while local members remain. At most one task per
/// room and peer: `join` starts it and it stops under the hub lock, so a member arriving in
/// between finds it still running and does not start another.
async fn bridge_out(cfg: Cfg, i: usize, route: String, room: Arc<Room>) {
    let peer = &cfg.peers[i];
    let me = NEXT_CONN.fetch_add(1, Ordering::Relaxed);
    let url = format!("ws://{}:{}/bridge/{route}?token={}", peer.host, peer.port, peer.token);
    loop {
        {
            let _hub = cfg.hub.lock().unwrap();
            if room.locals.load(Ordering::SeqCst) == 0 {
                room.bridged[i].store(false, Ordering::SeqCst);
                break;
            }
        }
        // Once the room empties, whatever the session is waiting on (dial, handshake, send,
        // back-off) is dropped.
        tokio::select! {
            _ = async {
                bridge_session(&cfg, peer, &url, &room, me).await;
                tokio::time::sleep(Duration::from_secs(3)).await;
            } => {}
            _ = no_locals(&room) => {}
        }
    }
    cleanup(&cfg, &route, &room);
}

/// shortcut: polls every second; switch to a Notify from Member::drop if the delay matters.
async fn no_locals(room: &Room) {
    while room.locals.load(Ordering::SeqCst) > 0 {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

async fn bridge_session(cfg: &Cfg, peer: &Peer, url: &str, room: &Room, me: u64) {
    let dial = async {
        let c: Box<dyn Io> = match &cfg.proxy {
            Some(p) => Box::new(tokio_socks::tcp::Socks5Stream::connect(p.as_str(), (peer.host.as_str(), peer.port)).await?),
            None => Box::new(tokio::net::TcpStream::connect((peer.host.as_str(), peer.port)).await?),
        };
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(tokio_tungstenite::client_async(url, c).await?.0)
    };
    let Ok(Ok(mut up)) = tokio::time::timeout(BRIDGE_IO, dial).await else { return };
    let mut rx = room.tx.subscribe();
    loop {
        tokio::select! {
            m = up.next() => match m {
                Some(Ok(TMessage::Binary(b))) if b.len() == FRAME => { if room.fresh(&b) { let _ = room.tx.send((me, b)); } }
                Some(Ok(TMessage::Ping(_) | TMessage::Pong(_))) => {}
                _ => break,
            },
            r = rx.recv() => match r {
                Ok((from, b)) if from != me => if !matches!(tokio::time::timeout(BRIDGE_IO, up.send(TMessage::Binary(b))).await, Ok(Ok(()))) { break },
                Ok(_) => {}
                Err(_) => break,
            },
        }
    }
}

trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Io for T {}

#[cfg(unix)]
pub mod onion_dirs;
#[cfg(unix)]
pub mod procinfo;

#[cfg(test)]
mod verification_tests;
