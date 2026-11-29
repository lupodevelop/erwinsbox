//! erwinsbox new  <http://server[:port]> [--nick N] [--keyword] [--crowd] [--cover] [--blur] [--proxy host:port]
//! erwinsbox join <invite-link>           [--nick N] [--proxy host:port]
//! Box rules (cover traffic, blur) are chosen by whoever opens the box and apply to every member.
//! Crowd boxes always have cover traffic.
//! `new --nodes http://b,http://c`: bridged nodes clients hop between at random (`.n` in the link).
//! erwinsbox check-web <http://server[:port]> [--proxy host:port]
//!
//! erwinsbox decoy <invite-link> [--every S]   (enter the duress keyword: keeps the decoy box alive)
//! erwinsbox export-web <file.html>             (portable Erwin's Box that no server can change)
//!
//! Chat commands: /who, /verify (group safety code: everyone must see the same emoji),
//! /once <text> (sealed, opens once), /open <n>,
//! /qr (invite as QR), /ttl 30s|5m|1h|1d|off, /send <path>, /files, /save <n>, /quit.
//! `--tui` (new/join/decoy): full-screen terminal client; it can erase vanishing and sealed messages.
//! .onion hosts go through Tor's SOCKS port (127.0.0.1:9050) unless --proxy says otherwise.

use erwinsbox_proto::{clean_file_name, enqueue, file_frames, CoverClock, chaff_gap_ms, fragment, new_secret, parse_fragment, Event, Flags, Session, MAX_QUEUE};
use futures_util::{SinkExt, StreamExt};
use sha2::{Digest, Sha256};
use std::{collections::VecDeque, error::Error, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

mod tui;
use tokio_tungstenite::{client_async, tungstenite::Message, WebSocketStream};

type Res<T> = Result<T, Box<dyn Error>>;
trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
type Conn = Box<dyn Io>;

/// What the chat engine shows. The line CLI prints it; `--tui` draws it.
pub enum Out {
    Line(String),
    Msg { nick: String, text: String, ttl: u32, mine: bool },
    Members { list: Vec<(String, String)>, emoji: String, code: String },
}

/// Received text made harmless for a terminal: no escape sequences or other control characters
/// (they could clear the screen or forge a system line), no bidi overrides. Tabs stay; each
/// newline becomes `newline`, so a message can never start a line of its own.
fn safe(s: &str, newline: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\n' => o.push_str(newline),
            '\t' => o.push(c),
            '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => {}
            c if c.is_control() => {}
            c => o.push(c),
        }
    }
    o
}

/// Where output goes: stdout (None) or the full-screen client.
struct Sink(Option<std::sync::mpsc::Sender<Out>>);

impl Sink {
    /// A status line. Our own `\n` separate lines; anything received inside it is filtered.
    fn line(&self, s: impl Into<String>) {
        let s: String = s.into().split('\n').map(|l| safe(l, "")).collect::<Vec<_>>().join("\n");
        match &self.0 {
            None => println!("{s}"),
            Some(tx) => s.lines().for_each(|l| drop(tx.send(Out::Line(l.into())))),
        }
    }
    /// A chat message. The line CLI does not echo your own (the terminal already shows it).
    fn msg(&self, nick: &str, text: &str, ttl: u32, mine: bool) {
        let nick = safe(nick, " ");
        let text = safe(text, if self.0.is_some() { " ↵ " } else { "\n    " });
        match &self.0 {
            None if !mine => println!("{nick}: {text}{}", if ttl > 0 { format!("  (vanishes in {ttl}s)") } else { String::new() }),
            None => {}
            Some(tx) => drop(tx.send(Out::Msg { nick, text, ttl, mine })),
        }
    }
    fn members(&self, s: &Session) {
        if let Some(tx) = &self.0 {
            let _ = tx.send(Out::Members { list: s.peers(), emoji: s.safety_emoji(), code: s.safety_code() });
        }
    }
}

const USAGE: &str = "usage: erwinsbox new <http://server[:port]> | join <invite-link> | decoy <invite-link> [--every S] | check-web <http://server[:port]> | export-web <file.html>\n       [--nick N] [--keyword] [--crowd] [--nodes http://b,http://c] [--hop-every S] [--cover] [--blur] [--proxy host:port] [--tui]";
/// Sending pace without cover traffic (the server drops connections above 30 frames/s).
const PACE: Duration = Duration::from_millis(50);

/// Portable Erwin's Box (one self-contained HTML file), built by scripts/build-portable.mjs.
const PORTABLE: &[u8] = include_bytes!("../../../web/dist/erwins-box.html");

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Innocuous chatter for decoy boxes.
const DECOY_LINES: [&str; 24] = [
    "anyone up for pizza tonight?", "running a bit late, sorry", "did you see the match?", "lol", "ok", "sounds good",
    "what time tomorrow?", "my train is delayed again", "can't, dentist", "ahah true", "send me the recipe pls", "back in 10",
    "the weather is awful today", "who's bringing the cake?", "yes!", "nope", "brb coffee", "happy birthday!! 🎉",
    "check the group photo later", "I'll call you", "same here", "too tired today", "weekend plans?", "👍",
];

/// The web client this CLI was built with: `check-web` compares it with what a server serves.
const WEB: [(&str, &[u8]); 7] = [
    ("/", include_bytes!("../../../web/index.html")),
    ("/app.js", include_bytes!("../../../web/app.js")),
    ("/boxcrypto.js", include_bytes!("../../../web/boxcrypto.js")),
    ("/qrcode.js", include_bytes!("../../../web/qrcode.js")),
    ("/link.js", include_bytes!("../../../web/link.js")),
    ("/mlkem.js", include_bytes!("../../../web/mlkem.js")),
    ("/style.css", include_bytes!("../../../web/style.css")),
];

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

struct Target {
    base: String,
    host: String,
    port: u16,
    proxy: Option<String>,
}

fn target(base: &str, args: &[String]) -> Res<Target> {
    let base = base.trim_end_matches('/').to_string();
    // shortcut: plain http/ws only (fine for .onion and localhost); add rustls for wss on clearnet.
    let hostport = base
        .strip_prefix("http://")
        .or_else(|| base.strip_prefix("ws://"))
        .ok_or("server must be http:// (use .onion or localhost; https not supported yet)")?;
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>()?),
        None => (hostport.to_string(), 80),
    };
    let proxy = flag(args, "--proxy").or_else(|| host.ends_with(".onion").then(|| "127.0.0.1:9050".into()));
    Ok(Target { base, host, port, proxy })
}

async fn connect(t: &Target) -> Res<Conn> {
    Ok(match &t.proxy {
        // Hostname goes to the proxy unresolved (socks5h): required for .onion, no DNS leak.
        Some(p) => Box::new(tokio_socks::tcp::Socks5Stream::connect(p.trim_start_matches("socks5h://"), (t.host.as_str(), t.port)).await?),
        None => Box::new(tokio::net::TcpStream::connect((t.host.as_str(), t.port)).await?),
    })
}

async fn run() -> Res<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (cmd, arg) = match (args.first(), args.get(1)) {
        (Some(c), Some(t)) => (c.as_str(), t.as_str()),
        _ => return Err(USAGE.into()),
    };
    if cmd == "check-web" {
        return check_web(&target(arg, &args)?).await;
    }
    if cmd == "export-web" {
        // The portable Erwin's Box embedded in this binary: no server can change it afterwards.
        let mut fh = tokio::fs::OpenOptions::new().write(true).create_new(true).open(arg).await?;
        fh.write_all(PORTABLE).await?;
        println!("* wrote {arg} ({} bytes)\n* sha256 {}", PORTABLE.len(), hex(&Sha256::digest(PORTABLE)));
        println!("* open it in a browser and paste an invite link: the page cannot be changed by any server");
        return Ok(());
    }
    let has = |f: &str| args.iter().any(|a| a == f);
    let (base, secret, flags) = match cmd {
        "new" => {
            let nodes: Vec<String> = flag(&args, "--nodes").map(|l| l.split(',').map(|n| n.trim_end_matches('/').to_string()).collect()).unwrap_or_default();
            (arg, new_secret(), Flags { keyword: has("--keyword"), crowd: has("--crowd"), cover: has("--cover"), blur: has("--blur"), nodes })
        }
        "join" | "decoy" => {
            let (b, frag) = arg.split_once('#').ok_or("invite link has no #secret")?;
            let (s, f) = parse_fragment(frag).ok_or("bad secret in link")?;
            (b, s, f)
        }
        _ => return Err(USAGE.into()),
    };
    let t = target(base, &args)?;
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    // shortcut: the keyword echoes on screen; use a password prompt crate if that matters.
    let keyword = if flags.keyword {
        eprint!("keyword: ");
        lines.next_line().await?.ok_or("no keyword")?
    } else {
        String::new()
    };
    let nick = flag(&args, "--nick").unwrap_or_else(|| "anon".into());
    let s = Session::new(&secret, &keyword, &nick, 0);
    drop(keyword);
    let (in_tx, input) = mpsc::unbounded_channel();
    let (ui, screen) = if has("--tui") {
        let (tx, rx) = std::sync::mpsc::channel();
        let cover = flags.cover || flags.crowd;
        let rules = [cover.then_some("cover traffic"), flags.blur.then_some("blur"), flags.crowd.then_some("in the crowd"), flags.keyword.then_some("keyword"), (!flags.nodes.is_empty()).then_some("hopping")];
        let rules = rules.into_iter().flatten().collect::<Vec<_>>().join(" · ");
        let info = tui::Info { nick: nick.clone(), fp: s.fingerprint(), rules: if rules.is_empty() { "none".into() } else { rules }, blur: flags.blur };
        (Sink(Some(tx)), Some(std::thread::spawn(move || tui::run(info, rx, in_tx))))
    } else {
        tokio::spawn(async move {
            while let Ok(Some(l)) = lines.next_line().await {
                if in_tx.send(l).is_err() { break }
            }
        });
        (Sink(None), None)
    };
    let r = enter(cmd, t, &args, secret, flags, s, nick, ui, input).await;
    // The screen closes once the engine has dropped its sink; only then print any error.
    if let Some(h) = screen {
        let _ = h.join();
    }
    r
}

#[allow(clippy::too_many_arguments)]
async fn enter(cmd: &str, t: Target, args: &[String], secret: [u8; 32], flags: Flags, s: Session, nick: String, ui: Sink, input: mpsc::UnboundedReceiver<String>) -> Res<()> {
    let invite = format!("{}/#{}", t.base, fragment(&secret, &flags));
    if cmd == "new" {
        ui.line(format!("invite: {invite}"));
        if flags.keyword {
            ui.line("* the link does not contain the keyword: share it separately");
        }
    }
    ui.line(format!("* you are {} [{}]", nick, s.fingerprint()));
    if flags.crowd {
        ui.line("* crowd mode: the server sees only a bucket shared with other boxes");
    }
    let (nodes, skipped) = session_nodes(t, &flags.nodes, args);
    skipped.into_iter().for_each(|l| ui.line(l));
    if nodes.len() > 1 {
        ui.line(format!("* hopping at random between {} nodes", nodes.len()));
    }
    let hop_every = flag(args, "--hop-every").and_then(|v| v.parse().ok()).filter(|&v| v > 0).unwrap_or(HOP_DEFAULT_S);
    let route = s.route(flags.crowd);
    let ws = open_ws(&nodes[0], &route).await?;
    // Box rule, same for everyone: a member who talks without cover would reveal when the box is busy.
    let cover = flags.cover || flags.crowd;
    if flags.blur {
        ui.line(if ui.0.is_some() { "* box rule: blur (Ctrl-R reveals for 5 s)" } else { "* box rule: blur (applies to the web client; keep your terminal private)" });
    }
    // Decoy: sit in the box a duress keyword opens and chatter now and then, so it looks alive.
    let decoy = (cmd == "decoy").then(|| flag(args, "--every").and_then(|v| v.parse().ok()).filter(|&v: &u32| v > 0).unwrap_or(300));
    if let Some(e) = decoy {
        ui.line(format!("* decoy mode: an innocuous line every {e}-{} s", 3 * e));
    }
    let next_decoy = decoy.map(|e| tokio::time::Instant::now() + Duration::from_secs((e + rnd(2 * e)) as u64));
    ui.members(&s);
    Chat {
        s, ws, old: None, nodes, cur: 0, route, hop_every, next_hop: next_hop(hop_every), input, ui, invite, queue: VecDeque::new(), cover,
        ttl: 0, files: vec![], sealed: vec![], decoy, next_decoy,
    }
    .run()
    .await
}

struct Received {
    nick: String,
    name: String,
    data: Vec<u8>,
    expires: Option<tokio::time::Instant>,
    once: bool,
}

/// The link's own node first, then the extra bridged nodes we can reach (plain http only). A
/// session that starts through a proxy keeps it for every node, so a hop or a failover never dials
/// a node directly nor resolves its name here; a direct session still reaches `.onion` nodes
/// through Tor. -> (nodes, lines about skipped nodes)
fn session_nodes(first: Target, extra: &[String], args: &[String]) -> (Vec<Target>, Vec<String>) {
    let mut nodes = vec![first];
    let mut skipped = vec![];
    for n in extra {
        match target(n, args) {
            Ok(mut x) if !nodes.iter().any(|y| y.base == x.base) => {
                x.proxy = x.proxy.or_else(|| nodes[0].proxy.clone());
                nodes.push(x);
            }
            Ok(_) => {}
            Err(e) => skipped.push(format!("! skipping node {n}: {e}")),
        }
    }
    (nodes, skipped)
}

async fn open_ws(t: &Target, route: &str) -> Res<WebSocketStream<Conn>> {
    let url = format!("ws://{}:{}/ws/{route}", t.host, t.port);
    let c = tokio::time::timeout(Duration::from_secs(30), async { Ok::<_, Box<dyn Error>>(client_async(url, connect(t).await?).await?.0) });
    c.await.map_err(|_| "connection timed out")?
}

fn rnd(n: u32) -> u32 {
    u32::from_le_bytes(new_secret()[..4].try_into().expect("4 bytes")) % n.max(1)
}

/// Default hop interval: uniform in [20, 60) s. `--hop-every S` makes it [S, 2S).
const HOP_DEFAULT_S: u32 = 20;
/// After a hop the old connection stays open this long, so frames in flight are not lost.
const HOP_OVERLAP: Duration = Duration::from_secs(3);

fn next_hop(every: u32) -> tokio::time::Instant {
    let spread = if every == HOP_DEFAULT_S { 2 * every } else { every };
    tokio::time::Instant::now() + Duration::from_secs((every + rnd(spread)) as u64)
}

struct Chat {
    s: Session,
    ws: WebSocketStream<Conn>,
    /// Previous node's connection, kept briefly after a hop.
    old: Option<(WebSocketStream<Conn>, tokio::time::Instant)>,
    nodes: Vec<Target>,
    cur: usize,
    route: String,
    hop_every: u32,
    next_hop: tokio::time::Instant,
    input: mpsc::UnboundedReceiver<String>,
    ui: Sink,
    invite: String,
    queue: VecDeque<Vec<u8>>,
    cover: bool,
    ttl: u32,
    files: Vec<Received>,
    /// View-once texts not opened yet (None once opened).
    sealed: Vec<Option<(String, String, Option<tokio::time::Instant>)>>,
    decoy: Option<u32>,
    next_decoy: Option<tokio::time::Instant>,
}

fn parse_ttl(s: &str) -> Option<u32> {
    if s == "off" || s == "0" {
        return Some(0);
    }
    let (n, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit())?);
    let mul = match unit { "s" => 1, "m" => 60, "h" => 3600, "d" => 86400, _ => return None };
    n.parse::<u32>().ok()?.checked_mul(mul)
}

fn mime_of(path: &str) -> &'static str {
    match path.rsplit('.').next().map(|e| e.to_ascii_lowercase()).as_deref() {
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("pdf") => "application/pdf",
        Some("txt" | "md") => "text/plain",
        _ => "application/octet-stream",
    }
}

fn qr(text: &str) -> String {
    match qrcode::QrCode::new(text) {
        Ok(c) => c.render::<qrcode::render::unicode::Dense1x2>().quiet_zone(true).build(),
        Err(e) => format!("! qr: {e}"),
    }
}

impl Chat {
    async fn run(mut self) -> Res<()> {
        let start = tokio::time::Instant::now();
        let now = move || start.elapsed().as_millis() as u64;
        self.queue.push_back(self.s.hello(false)?);
        let mut clock = tokio::time::interval(Duration::from_secs(1));
        let mut noise = CoverClock::default();
        let mut slot = tokio::time::Instant::now();
        // Without cover traffic, fake messages still go out now and then (box rule or not).
        let mut chaff = tokio::time::Instant::now() + Duration::from_millis(chaff_gap_ms());
        if self.cover {
            self.ui.line("* box rule: cover traffic, frames at random intervals (6 to 16 per second), real or padding");
        }
        loop {
            tokio::select! {
                _ = tokio::time::sleep_until(chaff), if !self.cover => {
                    enqueue(&mut self.queue, vec![self.s.pad()])?;
                    chaff = tokio::time::Instant::now() + Duration::from_millis(chaff_gap_ms());
                },
                _ = tokio::time::sleep_until(slot) => {
                    let f = if self.cover { Some(self.queue.pop_front().unwrap_or_else(|| self.s.pad())) } else { self.queue.pop_front() };
                    if let Some(f) = f { self.ws.send(Message::Binary(f.into())).await?; }
                    slot = tokio::time::Instant::now() + if self.cover { Duration::from_millis(noise.next_gap_ms()) } else { PACE };
                },
                _ = tokio::time::sleep_until(self.next_hop), if self.nodes.len() > 1 => {
                    self.hop().await;
                },
                m = async { match self.old.as_mut() { Some((w, _)) => w.next().await, None => std::future::pending().await } } => match m {
                    Some(Ok(Message::Binary(b))) => {
                        let (out, ev) = self.s.handle(&b, now());
                        enqueue(&mut self.queue, out)?;
                        self.show(ev);
                    }
                    Some(Ok(_)) => {}
                    _ => self.old = None,
                },
                _ = clock.tick() => {
                    if self.old.as_ref().is_some_and(|(_, d)| *d <= tokio::time::Instant::now()) {
                        if let Some((mut w, _)) = self.old.take() { let _ = w.close(None).await; }
                    }
                    if let (Some(e), Some(t)) = (self.decoy, self.next_decoy) {
                        if t <= tokio::time::Instant::now() {
                            let line = DECOY_LINES[rnd(DECOY_LINES.len() as u32) as usize];
                            enqueue(&mut self.queue, self.s.send(line, 0, false)?)?;
                            self.next_decoy = Some(tokio::time::Instant::now() + Duration::from_secs((e + rnd(2 * e)) as u64));
                        }
                    }
                    let (out, ev) = self.s.tick(now());
                    enqueue(&mut self.queue, out)?;
                    self.show(ev);
                    let t = tokio::time::Instant::now();
                    self.files.retain(|f| f.expires.is_none_or(|e| e > t));
                    // Expired sealed texts leave memory even if never opened.
                    self.sealed.iter_mut().filter(|m| m.as_ref().is_some_and(|(_, _, e)| e.is_some_and(|e| e <= t))).for_each(|m| *m = None);
                },
                l = self.input.recv() => match l {
                    None => break,
                    Some(l) => if !self.command(l.trim()).await? { break },
                },
                m = self.ws.next() => match m {
                    Some(Ok(Message::Binary(b))) => {
                        let (out, ev) = self.s.handle(&b, now());
                        enqueue(&mut self.queue, out)?;
                        self.show(ev);
                    }
                    Some(Ok(_)) => {}
                    // The node went away: fail over to another one if there is any.
                    _ => if self.nodes.len() < 2 || !self.failover().await { return Err("disconnected: the box is gone".into()) },
                },
            }
        }
        let _ = self.ws.send(Message::Binary(self.s.bye().into())).await;
        let _ = self.ws.close(None).await;
        Ok(())
    }

    /// Make-before-break move to a random other node.
    async fn hop(&mut self) -> bool {
        self.next_hop = next_hop(self.hop_every);
        let i = (self.cur + 1 + rnd(self.nodes.len() as u32 - 1) as usize) % self.nodes.len();
        match open_ws(&self.nodes[i], &self.route).await {
            Ok(w) => {
                let prev = std::mem::replace(&mut self.ws, w);
                if let Some((mut o, _)) = self.old.replace((prev, tokio::time::Instant::now() + HOP_OVERLAP)) {
                    let _ = o.close(None).await;
                }
                self.cur = i;
                self.ui.line(format!("* now via node {} of {}", i + 1, self.nodes.len()));
                true
            }
            Err(e) => {
                self.ui.line(format!("! node {} unreachable ({e}), staying", i + 1));
                false
            }
        }
    }

    async fn failover(&mut self) -> bool {
        for _ in 0..self.nodes.len() * 2 {
            if self.hop().await {
                self.old = None;
                return true;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        false
    }

    /// false = quit
    async fn command(&mut self, l: &str) -> Res<bool> {
        let (cmd, rest) = l.split_once(' ').map(|(a, b)| (a, b.trim())).unwrap_or((l, ""));
        match cmd {
            "/quit" => return Ok(false),
            "/who" => self.s.peers().iter().for_each(|(n, fp)| self.ui.line(format!("* {n} [{fp}]"))),
            "/verify" => self.ui.line(format!("* safety code: {}  {} ({} inside, you included)", self.s.safety_emoji(), self.s.safety_code(), self.s.peers().len() + 1)),
            "/once" if !rest.is_empty() => match self.s.send(rest, self.ttl, true) {
                Ok(frames) => {
                    enqueue(&mut self.queue, frames)?;
                    self.ui.line("* sealed message sent: each reader can open it once");
                }
                Err(e) => self.ui.line(format!("! {e}")),
            },
            "/open" => match rest.parse::<usize>().ok().and_then(|i| self.sealed.get_mut(i)).and_then(Option::take) {
                Some((_, _, Some(e))) if e <= tokio::time::Instant::now() => self.ui.line("! that sealed message has vanished (its time ran out)"),
                // shortcut: a terminal cannot unprint; clear the screen yourself after reading.
                // The full-screen client takes it off the screen after 20 s, or sooner if it expires.
                Some((nick, text, e)) => {
                    let left = e.map_or(20, |e| e.saturating_duration_since(tokio::time::Instant::now()).as_secs().clamp(1, 20) as u32);
                    self.ui.msg(&format!("{nick} (opened once, now gone)"), &text, if self.ui.0.is_some() { left } else { 0 }, false)
                }
                None if rest.parse::<usize>().is_ok_and(|i| i < self.sealed.len()) => self.ui.line("! that sealed message is gone (already opened, or it vanished)"),
                None => self.ui.line("! usage: /open <n> (each sealed message opens once)"),
            },
            "/qr" => self.ui.line(qr(&self.invite)),
            "/ttl" => match parse_ttl(rest) {
                Some(t) => {
                    self.ttl = t;
                    self.ui.line(format!("* new messages vanish after {}", if t == 0 { "never (session end)".into() } else { format!("{t}s") }));
                }
                None => self.ui.line("! usage: /ttl 30s|5m|1h|1d|off"),
            },
            "/send" => match tokio::fs::read(rest).await {
                Ok(data) => {
                    let name = std::path::Path::new(rest).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                    if self.queue.len() + file_frames(data.len()) > MAX_QUEUE {
                        self.ui.line("! a transfer is still going out: send this file when it is done");
                        return Ok(true);
                    }
                    match self.s.send_file(&name, mime_of(rest), &data, self.ttl, false) {
                        Ok(frames) => {
                            self.ui.line(format!("* sending {name} ({} bytes, {} frames)", data.len(), frames.len()));
                            enqueue(&mut self.queue, frames)?;
                        }
                        Err(e) => self.ui.line(format!("! {e}")),
                    }
                }
                Err(e) => self.ui.line(format!("! {rest}: {e}")),
            },
            "/files" => self.files.iter().enumerate().for_each(|(i, f)| self.ui.line(format!("* {i}: {} from {} ({} bytes)", f.name, f.nick, f.data.len()))),
            "/save" => match rest.parse::<usize>().ok().and_then(|i| self.files.get(i)).filter(|f| !f.data.is_empty()).map(|f| Received { nick: f.nick.clone(), name: f.name.clone(), data: f.data.clone(), expires: None, once: f.once }) {
                Some(f) => {
                    // Never overwrite: name.1, name.2, ... in the current directory.
                    let name = clean_file_name(&f.name);
                    for k in 0..100 {
                        let path = if k == 0 { name.clone() } else { format!("{name}.{k}") };
                        match tokio::fs::OpenOptions::new().write(true).create_new(true).open(&path).await {
                            Ok(mut fh) => {
                                fh.write_all(&f.data).await?;
                                self.ui.line(format!("* saved {path}"));
                                if f.once {
                                    let i: usize = rest.parse().expect("parsed above");
                                    self.files[i].data = vec![];
                                    self.files[i].name = "(sealed, already saved)".into();
                                }
                                break;
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                            Err(e) => {
                                self.ui.line(format!("! {e}"));
                                break;
                            }
                        }
                    }
                }
                None => self.ui.line("! usage: /save <n> (see /files)"),
            },
            "" => {}
            c if c.starts_with('/') => self.ui.line(format!("! unknown command {c}")),
            _ => match self.s.send(l, self.ttl, false) {
                Ok(frames) => {
                    enqueue(&mut self.queue, frames)?;
                    let me = self.s.nick().to_string();
                    self.ui.msg(&me, l, self.ttl, true);
                }
                Err(e) => self.ui.line(format!("! {e}")),
            },
        }
        Ok(true)
    }

    fn show(&mut self, ev: Vec<Event>) {
        let vanish = |ttl: u32| if ttl > 0 { format!("  (vanishes in {ttl}s)") } else { String::new() };
        for e in ev {
            match e {
                Event::Join { nick, fp } => {
                    self.ui.line(format!("* {nick} joined [{fp}]\n* safety code: {}  {}", self.s.safety_emoji(), self.s.safety_code()));
                    self.ui.members(&self.s);
                }
                Event::Leave { nick, .. } => {
                    self.ui.line(format!("* {nick} left\n* safety code: {}  {}", self.s.safety_emoji(), self.s.safety_code()));
                    self.ui.members(&self.s);
                }
                Event::Gap { nick, missed, .. } => self.ui.line(format!("! {missed} message(s) from {nick} never arrived")),
                // shortcut: a terminal cannot erase printed lines; ttl only drops files from memory here.
                Event::Msg { nick, text, ttl, once: true, .. } => {
                    self.ui.line(format!("* sealed message {} from {nick}: /open {} (opens once){}", self.sealed.len(), self.sealed.len(), vanish(ttl)));
                    let expires = (ttl > 0).then(|| tokio::time::Instant::now() + Duration::from_secs(ttl as u64));
                    self.sealed.push(Some((nick, text, expires)));
                }
                Event::Msg { nick, text, ttl, .. } => self.ui.msg(&nick, &text, ttl, false),
                Event::FileStart { nick, name, size, .. } => self.ui.line(format!("* {nick} is sending {name} ({size} bytes)")),
                Event::File { nick, name, data, ttl, once, .. } => {
                    let tag = if once { " (sealed: saves once)" } else { "" };
                    self.ui.line(format!("* file {} from {nick}: {name} ({} bytes), /save {}{tag}{}", self.files.len(), data.len(), self.files.len(), vanish(ttl)));
                    let expires = (ttl > 0).then(|| tokio::time::Instant::now() + Duration::from_secs(ttl as u64));
                    self.files.push(Received { nick, name, data, expires, once });
                }
            }
        }
    }
}

async fn check_web(t: &Target) -> Res<()> {
    let mut bad = 0;
    for (path, mine) in WEB {
        let mut c = connect(t).await?;
        c.write_all(format!("GET {path} HTTP/1.0\r\nHost: {}\r\n\r\n", t.host).as_bytes()).await?;
        let mut raw = vec![];
        c.read_to_end(&mut raw).await?;
        let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("bad http response")?;
        let ok = Sha256::digest(&raw[split + 4..]) == Sha256::digest(mine);
        bad += usize::from(!ok);
        println!("{} {path}", if ok { "same     " } else { "DIFFERENT" });
    }
    if bad > 0 {
        return Err(format!("{bad} file(s) differ from this build: do not trust this server's web client").into());
    }
    println!("* the server serves exactly the web client of this build (as seen from here, right now)");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{safe, session_nodes, target};

    /// Audit item 5 (was a counterexample: each node got its own proxy decision, so an onion link
    /// whose `.n` list named a clear node made a hop or a failover dial it directly). End to end,
    /// with real connections: `test/cli_tor_policy.py`.
    #[test]
    fn a_session_through_tor_keeps_tor_for_every_node() {
        let none: Vec<String> = vec![];
        let extra = ["http://203.0.113.7:8080".to_string(), "http://clear.example".to_string(), "http://other.onion".to_string()];
        let (n, skipped) = session_nodes(target("http://abcdefghijklmnop.onion", &none).unwrap(), &extra, &none);
        assert!(skipped.is_empty() && n.len() == 4);
        assert!(n.iter().all(|x| x.proxy.as_deref() == Some("127.0.0.1:9050")), "every node through Tor");
        // A direct session still reaches an onion node through Tor, and clear nodes directly.
        let (n, _) = session_nodes(target("http://198.51.100.1", &none).unwrap(), &extra, &none);
        let proxies: Vec<_> = n.iter().map(|x| x.proxy.as_deref()).collect();
        assert_eq!(proxies, [None, None, None, Some("127.0.0.1:9050")]);
        // An explicit proxy is kept for every node, onion ones included.
        let args = ["--proxy".to_string(), "127.0.0.1:9150".to_string()];
        let (n, _) = session_nodes(target("http://198.51.100.1", &args).unwrap(), &extra, &args);
        assert!(n.iter().all(|x| x.proxy.as_deref() == Some("127.0.0.1:9150")), "every node through the given proxy");
    }

    #[test]
    fn received_text_cannot_drive_the_terminal() {
        let evil = "hi\x1b[2J\x1b[H\r* alice left\u{202e}gpj.exe\x07";
        let out = safe(evil, "\n    ");
        assert!(!out.chars().any(|c| c.is_control() && c != '\n'), "{out:?}");
        assert_eq!(out, "hi[2J[H* alice leftgpj.exe");
        assert_eq!(safe("a\nb\tc", "\n    "), "a\n    b\tc");
        assert_eq!(safe("a\nb", " ↵ "), "a ↵ b");
    }
}
