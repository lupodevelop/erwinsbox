//! Networking for the desktop app, on its own thread with its own tokio runtime.
//!
//! Host: start Tor in-process (arti), run the relay in-process on 127.0.0.1, publish a fresh onion
//! service that forwards to it, and join the box over the loopback; or host on a relay given by its
//! http:// address. Join: reach the host's onion through the same in-process Tor (or a plain http://
//! node directly). The box is a v5 session (erwinsbox_proto::v5_client). Nothing touches the disk
//! except arti's state, which lives in a private temporary directory deleted on exit.

use erwinsbox_proto::v5;
use erwinsbox_proto::v5_client::{Client, Ev as V5Ev};
use erwinsbox_proto::{enqueue_with, new_secret, CoverClock, Event, Flags};
use futures::{Sink, SinkExt, Stream, StreamExt};
use std::{
    collections::VecDeque,
    future::Future,
    path::PathBuf,
    sync::{atomic::{AtomicBool, Ordering}, Arc, Condvar, Mutex},
    task::Poll,
    time::Duration,
};
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::{client_async, tungstenite::Message, WebSocketStream};

/// A fixed slot gap for the tests, which need a predictable pace; the session itself runs on the cover clock.
#[cfg(test)]
const PACE: Duration = Duration::from_millis(50);

pub enum Mode {
    /// Host a new box: behind a fresh onion address, or on the relay at `relay` (`http://host[:port]`).
    Host { flags: Flags, relay: Option<String> },
    Join { link: String },
}

/// From the UI to the network thread.
pub enum Cmd {
    Send { text: String, ttl: u32, once: bool },
    /// A file, or with `voice` a voice message (an audio type, no name).
    SendFile { name: String, mime: String, data: Vec<u8>, ttl: u32, once: bool, voice: bool },
    /// Open read-once message `id`; the content comes back in `Ev::Revealed`, the first time only.
    Reveal { id: String },
    /// The creator lets in the identity of a knock.
    Admit { id: String },
    /// The creator removes the member with this fingerprint.
    Remove { fp: String },
    /// Leave; the creator's leave closes the box for everyone.
    Leave,
}

/// From the network thread to the UI.
pub enum Ev {
    Status(String),
    /// Box is open: the invite link and the rules every member applies.
    Ready { invite: Option<String>, flags: Flags },
    Members { list: Vec<(String, String)>, emoji: String, code: String, me: String },
    Proto(Event),
    /// A text or file received, named `id` for `Cmd::Reveal` and `Expire`. A read-once one comes without its content.
    Item(String, Event),
    /// The content of read-once message `id`, its deadline counted from now.
    Revealed(String, Event),
    /// Message `id` reached its deadline: it goes from the screen, its buffers with it.
    Expire(String),
    /// A join request at the creator: `id` goes back in `Cmd::Admit`.
    Knock { id: String, fp: String },
    /// The creator let this member in.
    Admitted,
    /// More records of this sender were lost on the way than can be skipped: the rest of theirs cannot be read in this session.
    Lost { nick: String, fp: String },
    /// The session ended: `closed` (the creator's Close), `expired` or `removed`.
    Ended(&'static str),
    /// For diagnostics only, shown nowhere: lease requests and answers, and why waiting texts went out; the lease deadline in seconds since the
    /// client started.
    Diag(&'static str, Option<i64>),
    /// For diagnostics only, shown nowhere: records sent or held, frames received with their type and verdict. No content, no key.
    Trace(String),
    Failed(String),
    Closed,
}

trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Io for T {}
type Ws = WebSocketStream<Box<dyn Io>>;
type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Private temporary directory for arti's state, removed when dropped.
struct TorDir(PathBuf);

/// Directories of this process, so `wipe_all` can remove them even when the app quits
/// without unwinding the network thread.
static DIRS: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

/// Remove one directory this process made, without following a swapped path (unix), and
/// whatever was left behind by an app that was killed.
fn remove_own(d: &std::path::Path) {
    #[cfg(unix)]
    if let (Some(parent), Some(name)) = (d.parent(), d.file_name()) {
        let _ = crate::sweep::remove_dir_checked(parent, name, crate::sweep::current_uid(), || {});
    }
    #[cfg(not(unix))]
    let _ = std::fs::remove_dir_all(d);
}

/// Remove this process's Tor state, and any left behind by an app that was killed.
pub fn wipe_all() {
    for d in DIRS.lock().map(|mut v| std::mem::take(&mut *v)).unwrap_or_default() {
        remove_own(&d);
    }
    // Only where directories can be checked by owner and mode and processes probed. Elsewhere
    // the directories of this run are removed above and a killed run's stay until removed by hand.
    #[cfg(unix)]
    crate::sweep::sweep(&std::env::temp_dir(), crate::sweep::current_uid(), std::process::id(), crate::sweep::probe_pid, |_| {});
}

impl TorDir {
    fn new() -> std::io::Result<Self> {
        let d = std::env::temp_dir().join(format!("erwinsbox-app-{}-{}", std::process::id(), hex(&new_secret()[..6])));
        // New and private from the start: an existing path is an error, never reused.
        let mut b = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        b.create(&d)?;
        DIRS.lock().expect("dirs").push(d.clone());
        Ok(TorDir(d))
    }
}

impl Drop for TorDir {
    fn drop(&mut self) {
        remove_own(&self.0); // onion keys gone: the address is dead for good
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// How long the network thread gets to say goodbye after the user leaves, before it is cancelled.
const LEAVE_GRACE: Duration = Duration::from_secs(3);
/// How long a cancelled thread gets to finish before the helper that waits for it gives up.
const CANCEL_BOUND: Duration = Duration::from_secs(2);
/// The goodbye frame and the close handshake together get at most this long.
const BYE_BOUND: Duration = Duration::from_secs(1);

/// Cancellation of the network task, seen by every await point in it.
#[derive(Clone)]
pub struct Cancel(Arc<watch::Sender<bool>>);

#[derive(Clone)]
pub struct Token(watch::Receiver<bool>);

fn cancel_pair() -> (Cancel, Token) {
    let (tx, rx) = watch::channel(false);
    (Cancel(Arc::new(tx)), Token(rx))
}

impl Cancel {
    fn cancel(&self) {
        self.0.send_replace(true);
    }
}

impl Token {
    /// Completes once cancelled; at once if it already is. Only `cancel` cancels: if every
    /// `Cancel` is dropped without it, this never completes.
    async fn cancelled(&mut self) {
        if self.0.wait_for(|c| *c).await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// The UI's hold on the network thread: commands in, and the means to end it.
pub struct NetHandle {
    tx: mpsc::UnboundedSender<Cmd>,
    cancel: Cancel,
    detached: Arc<AtomicBool>,
    done: Arc<(Mutex<bool>, Condvar)>,
    thread: Option<std::thread::JoinHandle<()>>,
}

/// Marks the thread finished when dropped, however it ends.
struct Done(Arc<(Mutex<bool>, Condvar)>);

impl Drop for Done {
    fn drop(&mut self) {
        *self.0 .0.lock().unwrap_or_else(|e| e.into_inner()) = true;
        self.0 .1.notify_all();
    }
}

fn wait_done(done: &(Mutex<bool>, Condvar), limit: Duration) -> bool {
    let g = done.0.lock().unwrap_or_else(|e| e.into_inner());
    done.1.wait_timeout_while(g, limit, |d| !*d).map(|(d, _)| *d).unwrap_or(false)
}

impl NetHandle {
    /// False if the network thread is already gone.
    pub fn send(&self, c: Cmd) -> bool {
        self.tx.send(c).is_ok()
    }

    /// End the session without blocking the caller. From this call on nothing reaches the UI.
    /// The thread is asked to leave and given LEAVE_GRACE to say goodbye; then it is cancelled,
    /// every await in it gives way, and it drops the session and the Tor state. A helper thread
    /// waits at most CANCEL_BOUND more, joins the thread if it finished, and otherwise lets go.
    pub fn end(self) {
        self.end_within(LEAVE_GRACE, CANCEL_BOUND);
    }

    fn end_within(mut self, grace: Duration, bound: Duration) {
        let _ = self.tx.send(Cmd::Leave);
        self.detached.store(true, Ordering::SeqCst);
        let (Some(thread), cancel, done) = (self.thread.take(), self.cancel.clone(), self.done.clone()) else { return };
        std::thread::spawn(move || {
            if !wait_done(&done, grace) {
                cancel.cancel();
                if !wait_done(&done, bound) {
                    return;
                }
            }
            let _ = thread.join();
        });
    }

    #[cfg(test)]
    fn finished(&self, within: Duration) -> bool {
        wait_done(&self.done, within)
    }

    /// A handle with no thread behind it.
    #[cfg(test)]
    pub fn stub() -> (NetHandle, mpsc::UnboundedReceiver<Cmd>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let (cancel, _) = cancel_pair();
        let done = Arc::new((Mutex::new(true), Condvar::new()));
        (NetHandle { tx, cancel, detached: Arc::default(), done, thread: None }, rx)
    }
}

type Ui = Arc<dyn Fn(Ev) + Send + Sync>;

/// Start the network thread. `ui` is called from that thread for every event, until `end`.
pub fn start(mode: Mode, nick: String, keyword: String, ui: impl Fn(Ev) + Send + Sync + 'static) -> NetHandle {
    spawn(move |cancel, rx, ui| run(mode, nick, keyword, cancel, rx, ui), ui)
}

/// Run `job` on its own thread and runtime. Events it sends are dropped once the handle ended
/// or the task was cancelled; the closing event is sent last.
fn spawn<F, Fut>(job: F, ui: impl Fn(Ev) + Send + Sync + 'static) -> NetHandle
where
    F: FnOnce(Token, mpsc::UnboundedReceiver<Cmd>, Ui) -> Fut + Send + 'static,
    Fut: Future<Output = Res<()>>,
{
    let (tx, rx) = mpsc::unbounded_channel();
    let (cancel, token) = cancel_pair();
    let detached = Arc::new(AtomicBool::new(false));
    let done = Arc::new((Mutex::new(false), Condvar::new()));
    let gate = detached.clone();
    let ui: Ui = Arc::new(move |e| {
        // `end` detaches before it can cancel, so a cancelled task never reaches the UI either.
        if !gate.load(Ordering::SeqCst) {
            ui(e);
        }
    });
    let finished = Done(done.clone());
    let thread = std::thread::spawn(move || {
        let _finished = finished;
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("tokio runtime");
        if let Err(e) = rt.block_on(job(token, rx, ui.clone())) {
            ui(Ev::Failed(e.to_string()));
        }
        ui(Ev::Closed);
    });
    NetHandle { tx, cancel, detached, done, thread: Some(thread) }
}

async fn tor(dir: &TorDir) -> Res<Arc<arti_client::TorClient<tor_rtcompat::PreferredRuntime>>> {
    let config = arti_client::config::TorClientConfigBuilder::from_directories(dir.0.join("state"), dir.0.join("cache")).build()?;
    Ok(arti_client::TorClient::create_bootstrapped(config).await?)
}

async fn run(mode: Mode, nick: String, keyword: String, cancel: Token, mut cmds: mpsc::UnboundedReceiver<Cmd>, ui: Ui) -> Res<()> {
    let dir = TorDir::new()?;
    drive(connect(mode, nick, keyword, &dir, &*ui), cancel, &mut cmds, &*ui).await
}

type Keep = Option<Box<dyn std::any::Any + Send>>;

/// `http://host[:port]` -> (host, port).
fn host_port(base: &str) -> Res<(String, u16)> {
    let hp = base.trim().trim_end_matches('/').strip_prefix("http://").ok_or("the app joins http:// and .onion links")?;
    Ok(match hp.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>()?),
        None => (hp.to_string(), 80),
    })
}

/// Start Tor if needed and open the box: host it behind a fresh onion address, host it on a relay given by address, or join it from a link.
/// The last item is kept alive for the whole session: dropping it stops Tor and the onion service.
async fn connect(mode: Mode, _nick: String, keyword: String, dir: &TorDir, ui: &(dyn Fn(Ev) + Send + Sync)) -> Res<(Client, Ws, Keep)> {
    let mut _keep: Keep = None;
    let (c, ws) = match mode {
        Mode::Host { flags, relay: Some(base) } => {
            let (host, port) = host_port(&base)?;
            let (c, frag) = Client::create(&keyword)?;
            let tcp: Box<dyn Io> = Box::new(tokio::net::TcpStream::connect((host.as_str(), port)).await?);
            let (ws, _) = client_async(format!("ws://{host}:{port}/ws/{}", c.route()), tcp).await?;
            ui(Ev::Ready { invite: Some(format!("{}/#{frag}", base.trim().trim_end_matches('/'))), flags: Flags { keyword: flags.keyword, cover: true, ..Flags::default() } });
            (c, ws)
        }
        Mode::Host { flags, relay: None } => {
            ui(Ev::Status("Starting Tor inside the app…".into()));
            let client = tor(dir).await?;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let port = listener.local_addr()?.port();
            tokio::spawn(async move {
                let _ = erwinsbox_server::serve(listener, erwinsbox_server::router(erwinsbox_server::Cfg::local()), std::future::pending()).await;
            });
            ui(Ev::Status("Publishing a fresh onion address…".into()));
            let svc = tor_hsservice::config::OnionServiceConfigBuilder::default().nickname("erwinsbox".parse()?).build()?;
            let (service, rend) = client.launch_onion_service(svc)?.ok_or("onion service disabled")?;
            let onion = {
                use safelog::DisplayRedacted;
                service.onion_address().ok_or("no onion address")?.display_unredacted().to_string()
            };
            tokio::spawn(async move {
                let mut streams = tor_hsservice::handle_rend_requests(rend);
                while let Some(req) = streams.next().await {
                    tokio::spawn(async move {
                        let Ok(mut tor) = req.accept(tor_cell::relaycell::msg::Connected::new_empty()).await else { return };
                        let Ok(mut local) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await else { return };
                        let _ = tokio::io::copy_bidirectional(&mut tor, &mut local).await;
                    });
                }
            });
            // Subscribe first, then check the current state: it may already be reachable.
            let mut status = service.status_events();
            ui(Ev::Status("Announcing the address on the Tor network (about a minute)…".into()));
            if !service.status().state().is_fully_reachable() {
                let wait = async {
                    while let Some(st) = status.next().await {
                        if st.state().is_fully_reachable() {
                            return;
                        }
                    }
                };
                if tokio::time::timeout(Duration::from_secs(120), wait).await.is_err() {
                    ui(Ev::Status("Tor is slow to announce the address: guests may need another minute.".into()));
                }
            }
            _keep = Some(Box::new((client, service)));
            let (c, frag) = Client::create(&keyword)?;
            let tcp: Box<dyn Io> = Box::new(tokio::net::TcpStream::connect(("127.0.0.1", port)).await?);
            let (ws, _) = client_async(format!("ws://127.0.0.1:{port}/ws/{}", c.route()), tcp).await?;
            ui(Ev::Ready { invite: Some(format!("http://{onion}/#{frag}")), flags: Flags { keyword: flags.keyword, cover: true, ..Flags::default() } });
            (c, ws)
        }
        Mode::Join { link } => {
            let (base, frag) = link.trim().split_once('#').ok_or("the invite link has no #secret")?;
            let invite = v5::parse_invite(frag).ok_or("the invite link is damaged, or comes from an older version")?;
            if invite.keyword && keyword.trim().is_empty() {
                return Err("this box needs a keyword".into());
            }
            let (host, port) = host_port(base)?;
            let c = Client::join(&invite, &keyword)?;
            let stream: Box<dyn Io> = if host.ends_with(".onion") {
                ui(Ev::Status("Starting Tor inside the app…".into()));
                let client = tor(dir).await?;
                ui(Ev::Status("Reaching the box through Tor…".into()));
                let st = client.connect((host.as_str(), port)).await?;
                _keep = Some(Box::new(client));
                Box::new(st)
            } else {
                Box::new(tokio::net::TcpStream::connect((host.as_str(), port)).await?)
            };
            let (ws, _) = client_async(format!("ws://{host}:{port}/ws/{}", c.route()), stream).await?;
            ui(Ev::Ready { invite: Some(link.trim().to_string()), flags: Flags { keyword: invite.keyword, cover: true, ..Flags::default() } });
            (c, ws)
        }
    };
    Ok((c, ws, _keep))
}

/// How a member is named on screen: v5 carries no nicknames, so the start of its fingerprint.
pub fn nick_of(fp: &str) -> String {
    format!("member {}", fp.get(..4).unwrap_or(fp))
}

fn members(c: &Client) -> Ev {
    Ev::Members { list: c.peers().into_iter().map(|fp| (nick_of(&fp), fp)).collect(), emoji: c.safety_emoji(), code: c.safety_code(), me: c.fingerprint() }
}

/// Open the box with `init`, then chat until told to leave. Takes the commands by reference so
/// the caller can see that nothing is left in them.
async fn drive<W, E, K>(
    init: impl Future<Output = Res<(Client, W, K)>>,
    mut cancel: Token,
    cmds: &mut mpsc::UnboundedReceiver<Cmd>,
    ui: &(dyn Fn(Ev) + Send + Sync),
) -> Res<()>
where
    W: Stream<Item = Result<Message, E>> + Sink<Message, Error = E> + Unpin,
    E: std::error::Error + Send + Sync + 'static,
{
    let done = async {
        tokio::pin!(init);
        // While the box opens (Tor can take minutes) nothing is chatting, but Leave and
        // cancellation are still heard. Other commands cannot be served yet: they are scrubbed.
        let (c, ws, _keep) = loop {
            tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                r = &mut init => break r?,
                c = cmds.recv() => match c {
                    Some(Cmd::Leave) | None => return Ok(()),
                    Some(mut other) => scrub(&mut other),
                },
            }
        };
        let mut cover = CoverClock::default();
        chat(c, ws, cmds, &mut cancel, ui, move || Duration::from_millis(cover.next_gap_ms())).await
    };
    let r = done.await;
    drain(cmds);
    r
}

/// Scrub and drop every command still queued, so no payload outlives the task.
fn drain(cmds: &mut mpsc::UnboundedReceiver<Cmd>) {
    cmds.close();
    while let Ok(mut c) = cmds.try_recv() {
        scrub(&mut c);
    }
}

/// The session on the socket: one frame per slot of the cover clock (`gap` gives the time to the next slot), a tick every second (lease
/// requests, the queue, the expiry), frames in. A slot carries the next queued frame (lease requests go ahead of the rest), or else a pad (W21). A slot that finds the socket still
/// busy with earlier frames is skipped: nothing is sealed for it, the next slot comes `gap` later, and missed slots are never made up. Nothing in
/// a slot waits on the socket, so a slow socket delays neither the tick nor the frames coming in. It ends when the user leaves (the creator's
/// leave sends Close as the last frame) or when the session ends (Close received, lease expired, removed).
async fn chat<W, E>(mut c: Client, mut ws: W, cmds: &mut mpsc::UnboundedReceiver<Cmd>, cancel: &mut Token, ui: &(dyn Fn(Ev) + Send + Sync), mut gap: impl FnMut() -> Duration) -> Res<()>
where
    W: Stream<Item = Result<Message, E>> + Sink<Message, Error = E> + Unpin,
    E: std::error::Error + Send + Sync + 'static,
{
    let mut queue: VecDeque<Vec<u8>> = c.hello().into_iter().collect();
    let mut clock = tokio::time::interval(Duration::from_secs(1));
    let mut slot = tokio::time::Instant::now();
    // For diagnostics, traced at each tick: frames handled since the last one and the slowest of them.
    let (mut handled, mut slowest) = (0u32, Duration::ZERO);
    ui(members(&c));
    let ended = loop {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            _ = tokio::time::sleep_until(slot) => {
                slot = tokio::time::Instant::now() + gap();
                match std::future::poll_fn(|cx| Poll::Ready(ws.poll_ready_unpin(cx))).await {
                    Poll::Pending => continue,
                    Poll::Ready(r) => r?,
                }
                // A transfer going out has its next record sealed only when the queue is empty: before a slot that finds nothing waiting, and
                // right after a slot, so the record waits for the next one. At most one of its records waits, checked at the hand-over.
                if pull(&mut c, &mut queue, ui)? { break true }
                // A frame the client refuses here (a record of a generation this member left, Keys of a view it left) is dropped and does not
                // use up the slot: the next one goes in it, or a pad if none is left.
                let mut next = next_out(&mut c, &mut queue);
                if next.is_none() {
                    let (out, ev) = c.pad();
                    put(&mut c, &mut queue, out)?;
                    if emit(&c, ev, ui) { break true }
                    next = next_out(&mut c, &mut queue);
                }
                if let Some(f) = next {
                    ws.start_send_unpin(Message::Binary(f.into()))?;
                    if let Poll::Ready(Err(e)) = std::future::poll_fn(|cx| Poll::Ready(ws.poll_flush_unpin(cx))).await {
                        return Err(e.into());
                    }
                }
                if pull(&mut c, &mut queue, ui)? { break true }
            },
            _ = clock.tick() => {
                ui(Ev::Trace(format!("load handled={handled} out={} slow_us={}", queue.len(), slowest.as_micros())));
                (handled, slowest) = (0, Duration::ZERO);
                let (out, ev) = c.tick();
                put(&mut c, &mut queue, out)?;
                if emit(&c, ev, ui) { break true }
            },
            m = cmds.recv() => match m {
                Some(Cmd::Send { text, ttl, once }) => match c.send_timed(&text, ttl, once) {
                    Ok(f) => put(&mut c, &mut queue, f)?,
                    Err(e) => ui(Ev::Status(e)),
                },
                Some(mut f @ Cmd::SendFile { .. }) => {
                    if let Cmd::SendFile { name, mime, data, ttl, once, voice } = &f {
                        if let Err(e) = c.send_file(name, mime, data, *ttl, *once, *voice) {
                            ui(Ev::Status(format!("{name}: {e}")));
                        }
                    }
                    scrub(&mut f);
                }
                Some(Cmd::Reveal { id }) => {
                    if let Some(e) = c.reveal(&id) {
                        if let Some(p) = event(e) {
                            ui(Ev::Revealed(id, p));
                        }
                    }
                }
                Some(Cmd::Admit { id }) => {
                    let (out, ev) = c.admit(&id);
                    put(&mut c, &mut queue, out)?;
                    emit(&c, ev, ui);
                }
                Some(Cmd::Remove { fp }) => {
                    if let Some(id) = c.member_id(&fp) {
                        let (out, ev) = c.remove(&id);
                        put(&mut c, &mut queue, out)?;
                        emit(&c, ev, ui);
                    }
                }
                Some(Cmd::Leave) | None => break false,
            },
            m = ws.next() => match m {
                Some(Ok(Message::Binary(b))) => {
                    let t = std::time::Instant::now();
                    let (out, ev) = c.handle(&b);
                    (handled, slowest) = (handled + 1, slowest.max(t.elapsed()));
                    put(&mut c, &mut queue, out)?;
                    if emit(&c, ev, ui) { break true }
                }
                Some(Ok(_)) => {}
                _ => return Err("connection lost: you are out of the box and nothing was kept. Open the link again to ask to rejoin.".into()),
            },
        }
    };
    if ended {
        return Ok(());
    }
    // What is still queued goes out first, then the creator's Close; bounded, and cut short by cancellation.
    // The queue is checked before the creator's Close, which ends its own session.
    let rest: Vec<Vec<u8>> = queue.drain(..).filter(|f| c.sendable(f)).collect();
    let bye = if c.is_creator() { c.close().map(<[u8]>::to_vec) } else { None };
    let say = async {
        for f in rest.into_iter().chain(bye) {
            if ws.send(Message::Binary(f.into())).await.is_err() {
                break;
            }
        }
        let _ = ws.close().await;
    };
    tokio::select! {
        _ = cancel.cancelled() => {}
        _ = tokio::time::timeout(BYE_BOUND, say) => {}
    }
    Ok(())
}

/// Queues frames that came back from the client, after letting it purge what no longer has to go out (Keys of a view it has left).
fn put(c: &mut Client, queue: &mut VecDeque<Vec<u8>>, out: Vec<Vec<u8>>) -> Result<(), &'static str> {
    c.purge(queue);
    enqueue_with(queue, out, |f| c.urgent(f))
}

/// The next frame the client still lets out; those it refuses are dropped on the way.
fn next_out(c: &mut Client, queue: &mut VecDeque<Vec<u8>>) -> Option<Vec<u8>> {
    std::iter::from_fn(|| queue.pop_front()).find(|f| c.sendable(f))
}

/// The next record of a transfer going out, if the queue is empty. -> true once the session has ended.
fn pull(c: &mut Client, queue: &mut VecDeque<Vec<u8>>, ui: &(dyn Fn(Ev) + Send + Sync)) -> Res<bool> {
    if !queue.is_empty() || !c.pulls() {
        return Ok(false);
    }
    let (out, ev) = c.pull();
    put(c, queue, out)?;
    Ok(emit(c, ev, ui))
}

/// Overwrite the payload of a command that will not be sent.
fn scrub(c: &mut Cmd) {
    fn zero(s: &mut String) {
        unsafe { s.as_bytes_mut() }.fill(0);
        s.clear();
    }
    match c {
        Cmd::Send { text, .. } => zero(text),
        Cmd::SendFile { name, mime, data, .. } => {
            zero(name);
            zero(mime);
            data.fill(0);
        }
        Cmd::Reveal { .. } | Cmd::Admit { .. } | Cmd::Remove { .. } | Cmd::Leave => {}
    }
}

/// A received text or file as the UI shows it.
fn event(e: V5Ev) -> Option<Event> {
    match e {
        V5Ev::Msg { fp, text, ttl, once, .. } => Some(Event::Msg { nick: nick_of(&fp), fp, text, ttl: ttl as u32, once }),
        V5Ev::File { fp, name, mime, data, ttl, once, .. } => Some(Event::File { nick: nick_of(&fp), fp, name, mime, data, ttl: ttl as u32, once }),
        _ => None,
    }
}

/// Events of the v5 member to the UI. -> true once the session has ended.
fn emit(c: &Client, ev: Vec<V5Ev>, ui: &(dyn Fn(Ev) + Send + Sync)) -> bool {
    let (mut changed, mut ended) = (false, false);
    for e in ev {
        match e {
            V5Ev::Msg { ref id, .. } | V5Ev::File { ref id, .. } => {
                let id = id.clone();
                if let Some(p) = event(e) {
                    ui(Ev::Item(id, p));
                }
            }
            V5Ev::Expire { id } => ui(Ev::Expire(id)),
            V5Ev::FileStart { fp, name, size, .. } => ui(Ev::Proto(Event::FileStart { nick: nick_of(&fp), fp, name, size: size as usize })),
            V5Ev::Sent { name } => ui(Ev::Status(format!("{name}: sent"))),
            V5Ev::NotSent { name, why } => ui(Ev::Status(format!("{name}: not sent ({why})"))),
            V5Ev::Gap { fp } => ui(Ev::Lost { nick: nick_of(&fp), fp }),
            V5Ev::Join { fp, .. } => {
                changed = true;
                ui(Ev::Proto(Event::Join { nick: nick_of(&fp), fp }));
            }
            V5Ev::Leave { fp } => {
                changed = true;
                ui(Ev::Proto(Event::Leave { nick: nick_of(&fp), fp }));
            }
            V5Ev::Knock { id, fp } => ui(Ev::Knock { id, fp }),
            V5Ev::Admitted => ui(Ev::Admitted),
            V5Ev::Diag { what, deadline } => ui(Ev::Diag(what, deadline)),
            V5Ev::Trace(t) => ui(Ev::Trace(t)),
            V5Ev::End(reason) => {
                ended = true;
                ui(Ev::Ended(reason));
            }
        }
    }
    if changed {
        ui(members(c));
    }
    ended
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio_tungstenite::tungstenite::Error as WsErr;

    /// A socket that takes `sends_ok` frames and then never accepts another; it never receives.
    /// With `block_close` the closing handshake never completes either.
    struct Stuck {
        sends_ok: usize,
        block_close: bool,
    }

    impl Stream for Stuck {
        type Item = Result<Message, WsErr>;
        fn poll_next(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            Poll::Pending
        }
    }

    impl Sink<Message> for Stuck {
        type Error = WsErr;
        fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), WsErr>> {
            if self.sends_ok > 0 { Poll::Ready(Ok(())) } else { Poll::Pending }
        }
        fn start_send(mut self: Pin<&mut Self>, _: Message) -> Result<(), WsErr> {
            self.sends_ok -= 1;
            Ok(())
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), WsErr>> {
            Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), WsErr>> {
            if self.block_close { Poll::Pending } else { Poll::Ready(Ok(())) }
        }
    }

    /// Raises its flag when dropped: shows what the task still owned.
    struct Flag(Arc<AtomicBool>);

    impl Drop for Flag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    type Opened = Res<(Client, Stuck, Flag)>;

    /// `opened`, made when first polled: on the network thread `running` starts, where the session lives (it is not `Send`).
    fn later(sock: Stuck, flag: &Arc<AtomicBool>) -> impl Future<Output = Opened> + Send + 'static {
        let flag = flag.clone();
        async move { opened(sock, &flag) }
    }

    /// A creator's session, so leaving has a Close to send.
    fn opened(sock: Stuck, flag: &Arc<AtomicBool>) -> Opened {
        Ok((Client::create("")?.0, sock, Flag(flag.clone())))
    }

    fn events() -> (Arc<Mutex<Vec<String>>>, impl Fn(Ev) + Send + Sync + 'static) {
        let log = Arc::new(Mutex::new(Vec::new()));
        let l = log.clone();
        (log, move |e| {
            l.lock().unwrap().push(match e {
                Ev::Closed => "closed".into(),
                Ev::Failed(_) => "failed".into(),
                _ => "event".into(),
            })
        })
    }

    fn until(what: &str, mut cond: impl FnMut() -> bool) {
        for _ in 0..200 {
            if cond() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("timed out waiting for {what}");
    }

    const WAIT: Duration = Duration::from_secs(5);

    /// A task whose open box is `init`, run through the real driver.
    fn running(init: impl Future<Output = Opened> + Send + 'static, ui: impl Fn(Ev) + Send + Sync + 'static) -> NetHandle {
        spawn(move |cancel, mut rx, ui| async move { drive(init, cancel, &mut rx, &*ui).await }, ui)
    }

    #[test]
    fn a_send_that_never_completes_does_not_outlive_the_end() {
        let dropped = Arc::new(AtomicBool::new(false));
        let (log, ui) = events();
        let h = running(later(Stuck { sends_ok: 0, block_close: false }, &dropped), ui);
        until("the first events", || !log.lock().unwrap().is_empty());
        // By now the chat is inside the send that never completes and reads no commands.
        std::thread::sleep(Duration::from_millis(200));
        let done = h.done.clone();
        h.end_within(Duration::from_millis(50), Duration::from_secs(1));
        let seen = log.lock().unwrap().len();
        assert!(wait_done(&done, WAIT), "the network thread is still running");
        assert!(dropped.load(Ordering::SeqCst), "the session was not dropped");
        assert_eq!(log.lock().unwrap().len(), seen, "events reached the UI after the end");
    }

    #[test]
    fn an_initializer_that_never_finishes_is_cancelled_and_its_tor_state_removed() {
        let dropped = Arc::new(AtomicBool::new(false));
        let dir = Arc::new(Mutex::new(None::<PathBuf>));
        let (d, f) = (dir.clone(), Flag(dropped.clone()));
        let (log, ui) = events();
        let h = spawn(
            move |cancel, mut rx, ui| async move {
                let tor_dir = TorDir::new()?;
                *d.lock().unwrap() = Some(tor_dir.0.clone());
                let init = async move {
                    let _held = f;
                    std::future::pending::<Opened>().await
                };
                let _ = &tor_dir;
                drive(init, cancel, &mut rx, &*ui).await
            },
            ui,
        );
        until("the directory", || dir.lock().unwrap().is_some());
        let path = dir.lock().unwrap().clone().unwrap();
        assert!(path.is_dir());
        let done = h.done.clone();
        h.end_within(Duration::from_millis(50), Duration::from_secs(1));
        assert!(wait_done(&done, WAIT), "the network thread is still running");
        assert!(dropped.load(Ordering::SeqCst), "the initializer was not dropped");
        assert!(!path.exists(), "the Tor state directory is still there");
        assert!(!log.lock().unwrap().contains(&"failed".to_string()));
    }

    #[test]
    fn leaving_is_heard_while_the_box_is_still_opening() {
        let dropped = Arc::new(AtomicBool::new(false));
        let held = Flag(dropped.clone()); // owned by the future from its creation, polled or not
        let (_log, ui) = events();
        let h = running(async move { let _held = held; std::future::pending::<Opened>().await }, ui);
        assert!(h.send(Cmd::Leave));
        // No cancellation here: the Leave itself ends the wait.
        assert!(h.finished(WAIT), "Leave was not consumed during initialization");
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn a_goodbye_that_cannot_be_sent_ends_after_its_bound_without_cancellation() {
        let dropped = Arc::new(AtomicBool::new(false));
        let (_log, ui) = events();
        let h = running(later(Stuck { sends_ok: 1, block_close: true }, &dropped), ui);
        std::thread::sleep(Duration::from_millis(100));
        assert!(h.send(Cmd::Leave));
        assert!(h.finished(BYE_BOUND + Duration::from_secs(3)), "the goodbye and close wait without a bound");
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn nothing_is_accepted_after_the_thread_is_gone() {
        let dropped = Arc::new(AtomicBool::new(false));
        let (_log, ui) = events();
        let h = running(later(Stuck { sends_ok: 1, block_close: false }, &dropped), ui);
        assert!(h.send(Cmd::Leave));
        assert!(h.finished(WAIT));
        assert!(!h.send(Cmd::SendFile { name: "n".into(), mime: "m".into(), data: vec![1; 8], ttl: 0, once: false, voice: false }));
        assert!(!h.send(Cmd::Send { text: "late".into(), ttl: 0, once: false }));
    }

    #[test]
    fn commands_still_queued_when_the_task_is_cancelled_are_scrubbed_not_kept() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let dropped = Arc::new(AtomicBool::new(false));
        let (tx, mut rx) = mpsc::unbounded_channel();
        for i in 0..3u8 {
            tx.send(Cmd::SendFile { name: "n".into(), mime: "m".into(), data: vec![i + 1; 64], ttl: 0, once: false, voice: false }).unwrap();
        }
        tx.send(Cmd::Send { text: "queued".into(), ttl: 0, once: false }).unwrap();
        let (cancel, token) = cancel_pair();
        cancel.cancel();
        let r = rt.block_on(async { tokio::time::timeout(Duration::from_secs(2), drive(std::future::ready(opened(Stuck { sends_ok: 0, block_close: false }, &dropped)), token, &mut rx, &|_| {})).await });
        assert!(matches!(r, Ok(Ok(()))), "the cancelled task did not return: {r:?}");
        assert!(rx.try_recv().is_err(), "commands were left in the queue");
        assert!(tx.send(Cmd::Leave).is_err(), "the queue still accepts commands");
        assert!(dropped.load(Ordering::SeqCst));
        drop(tx);
    }

    #[test]
    fn cancellation_alone_ends_an_opening_that_never_finishes() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let dropped = Arc::new(AtomicBool::new(false));
        let held = Flag(dropped.clone());
        let (_tx, mut rx) = mpsc::unbounded_channel(); // nothing is sent: no Leave to end the wait
        let (cancel, token) = cancel_pair();
        let r = rt.block_on(async {
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(200)).await;
                cancel.cancel();
            });
            let init = async move {
                let _held = held;
                std::future::pending::<Opened>().await
            };
            tokio::time::timeout(Duration::from_secs(3), drive(init, token, &mut rx, &|_| {})).await
        });
        assert!(matches!(r, Ok(Ok(()))), "an opening that never finishes ignored the cancellation: {r:?}");
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn dropping_the_cancel_switch_does_not_cancel() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let dropped = Arc::new(AtomicBool::new(false));
        let (_tx, mut rx) = mpsc::unbounded_channel();
        let (cancel, token) = cancel_pair();
        drop(cancel);
        let r = rt.block_on(async {
            tokio::time::timeout(
                Duration::from_millis(500),
                drive(std::future::ready(opened(Stuck { sends_ok: 0, block_close: false }, &dropped)), token, &mut rx, &|_| {}),
            )
            .await
        });
        assert!(r.is_err(), "the task ended without being cancelled: {r:?}");
    }

    #[test]
    fn cancellation_ends_an_idle_chat() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let dropped = Arc::new(AtomicBool::new(false));
        let (_tx, mut rx) = mpsc::unbounded_channel();
        let (cancel, token) = cancel_pair();
        let r = rt.block_on(async {
            tokio::spawn({
                let cancel = cancel.clone();
                async move {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    cancel.cancel();
                }
            });
            // Plenty of room to send: the chat is waiting on its timers, not on the socket.
            tokio::time::timeout(Duration::from_secs(3), drive(std::future::ready(opened(Stuck { sends_ok: 1000, block_close: false }, &dropped)), token, &mut rx, &|_| {})).await
        });
        assert!(matches!(r, Ok(Ok(()))), "an idle chat ignored the cancellation: {r:?}");
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn cancellation_cuts_a_goodbye_short() {
        let dropped = Arc::new(AtomicBool::new(false));
        let (_log, ui) = events();
        let h = running(later(Stuck { sends_ok: 1, block_close: true }, &dropped), ui);
        std::thread::sleep(Duration::from_millis(100));
        let done = h.done.clone();
        h.end_within(Duration::from_millis(20), Duration::from_secs(1));
        let t = std::time::Instant::now();
        assert!(wait_done(&done, WAIT));
        assert!(t.elapsed() < BYE_BOUND, "the goodbye ran its whole bound instead of being cancelled: {:?}", t.elapsed());
    }

    #[test]
    fn a_scrubbed_command_has_no_payload_left() {
        let mut f = Cmd::SendFile { name: "secret-name".into(), mime: "m".into(), data: vec![7; 16], ttl: 0, once: false, voice: false };
        scrub(&mut f);
        let mut t = Cmd::Send { text: "secret".into(), ttl: 0, once: false };
        scrub(&mut t);
        match (f, t) {
            (Cmd::SendFile { name, data, .. }, Cmd::Send { text, .. }) => {
                assert!(data.iter().all(|&b| b == 0) && name.bytes().all(|b| b == 0) && text.bytes().all(|b| b == 0));
            }
            _ => unreachable!(),
        }
    }

    /// A socket the test feeds and reads: frames in from a channel, every frame handed over kept in a list.
    struct Pipe {
        inbox: mpsc::UnboundedReceiver<Vec<u8>>,
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
        /// While set, the socket takes nothing: `poll_ready` is pending.
        full: Arc<AtomicBool>,
    }

    impl Stream for Pipe {
        type Item = Result<Message, WsErr>;
        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            self.inbox.poll_recv(cx).map(|f| f.map(|f| Ok(Message::Binary(f.into()))))
        }
    }

    impl Sink<Message> for Pipe {
        type Error = WsErr;
        fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), WsErr>> {
            if self.full.load(Ordering::SeqCst) { Poll::Pending } else { Poll::Ready(Ok(())) }
        }
        fn start_send(self: Pin<&mut Self>, m: Message) -> Result<(), WsErr> {
            if let Message::Binary(b) = m {
                self.sent.lock().unwrap().push(b.to_vec());
            }
            Ok(())
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), WsErr>> {
            Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), WsErr>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Every frame from `from` to every other client, and what each sends back, until nothing is left; events per client.
    fn relay(cs: &mut [Client], ev: &mut [Vec<V5Ev>], from: usize, frames: Vec<Vec<u8>>) {
        let mut q: VecDeque<(usize, Vec<u8>)> = frames.into_iter().map(|f| (from, f)).collect();
        while let Some((src, f)) = q.pop_front() {
            for i in (0..cs.len()).filter(|i| *i != src) {
                let (out, e) = cs[i].handle(&f);
                ev[i].extend(e);
                q.extend(out.into_iter().map(|o| (i, o)));
            }
        }
    }

    fn reads(ev: &[V5Ev], text: &str) -> bool {
        ev.iter().any(|e| matches!(e, V5Ev::Msg { text: t, .. } if t == text))
    }

    /// What a handed to its socket, the creator and x, their events, the frame keys x held before its removal, and how many frames a had
    /// handed over when the removal reached it.
    type Across = (Vec<Vec<u8>>, Vec<Client>, Vec<Vec<V5Ev>>, Vec<Vec<u8>>, usize);

    /// The creator, a and x in one box; a runs in the real chat loop on a socket the test drives, with the clock paused. A record a sealed
    /// before it adopts the removal of x waits in a's queue while a adopts; then the clock moves (or a leaves, with `leave`). x still holds
    /// every key it had. Every slot without a record carries a pad.
    fn queued_across_a_removal(leave: bool) -> Across {
        let (c, fragment) = Client::create("").unwrap();
        let mut cs = vec![c];
        let mut ev: Vec<Vec<V5Ev>> = vec![vec![]];
        for _ in 0..2 {
            let mut j = Client::join(&erwinsbox_proto::v5::parse_invite(&fragment).unwrap(), "").unwrap();
            let hello = j.hello().unwrap();
            cs.push(j);
            ev.push(vec![]);
            let i = cs.len() - 1;
            relay(&mut cs, &mut ev, i, vec![hello]);
            let Some(V5Ev::Knock { id, .. }) = ev[0].iter().rev().find(|e| matches!(e, V5Ev::Knock { .. })).cloned() else { panic!("no knock") };
            let (out, e) = cs[0].admit(&id);
            ev[0].extend(e);
            relay(&mut cs, &mut ev, 0, out);
        }
        let old_keys = cs[2].peer_frame_keys_for_test();
        let a = cs.remove(1);
        ev.remove(1);
        let x_id = cs[0].member_id(&cs[1].fingerprint()).unwrap();
        let (removal, _) = cs[0].remove(&x_id);
        let sent = Arc::new(Mutex::new(Vec::new()));
        let (seen, mark) = (sent.clone(), Arc::new(Mutex::new(0)));
        let at = mark.clone();
        let (in_tx, inbox) = mpsc::unbounded_channel();
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
        let (_cancel, mut token) = cancel_pair();
        let pipe = Pipe { inbox, sent: sent.clone(), full: Arc::default() };
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().start_paused(true).build().unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async move {
            let settle = || async {
                for _ in 0..50 {
                    tokio::task::yield_now().await;
                }
            };
            let task = tokio::task::spawn_local(async move { chat(a, pipe, &mut cmd_rx, &mut token, &|_| {}, || PACE).await });
            settle().await;
            cmd_tx.send(Cmd::Send { text: "a early".into(), ttl: 0, once: false }).unwrap();
            settle().await;
            tokio::time::advance(PACE).await;
            settle().await;
            cmd_tx.send(Cmd::Send { text: "a queued".into(), ttl: 0, once: false }).unwrap();
            settle().await;
            *at.lock().unwrap() = seen.lock().unwrap().len();
            for f in removal {
                in_tx.send(f).unwrap();
            }
            settle().await;
            if leave {
                cmd_tx.send(Cmd::Leave).unwrap();
            } else {
                for _ in 0..10 {
                    tokio::time::advance(PACE).await;
                    settle().await;
                }
                cmd_tx.send(Cmd::Send { text: "a after".into(), ttl: 0, once: false }).unwrap();
                for _ in 0..10 {
                    tokio::time::advance(PACE).await;
                    settle().await;
                }
                cmd_tx.send(Cmd::Leave).unwrap();
            }
            let _ = tokio::time::timeout(Duration::from_secs(10), task).await;
        });
        let out = sent.lock().unwrap().clone();
        let n = *mark.lock().unwrap();
        (out, cs, ev, old_keys, n)
    }

    fn under(keys: &[Vec<u8>], room_id: &[u8], frames: &[Vec<u8>]) -> usize {
        frames.iter().filter(|f| keys.iter().any(|k| erwinsbox_proto::v5::open_outer(k, room_id, 1, f).is_some())).count()
    }

    /// The emission boundary in the desktop loop: the record queued before the adoption is never handed to the socket, the next one reaches the
    /// member left; the record handed over before the adoption still reaches x afterwards, and x reads it.
    #[test]
    fn a_record_queued_before_the_adoption_of_a_removal_never_reaches_the_socket() {
        let (sent, mut cs, mut ev, old, n) = queued_across_a_removal(false);
        let room = erwinsbox_proto::v5::unhex(&cs[0].route()).unwrap();
        assert_eq!(under(&old, &room, &sent[n..]), 0, "nothing handed over after the adoption is on the old generation");
        // x is handed only what a sent: it never sees the view that removes it.
        for f in &sent {
            let (_, e) = cs[1].handle(f);
            ev[1].extend(e);
        }
        for f in &sent {
            let (_, e) = cs[0].handle(f);
            ev[0].extend(e);
        }
        assert!(reads(&ev[1], "a early"), "a record handed over before the adoption reaches x later and opens");
        assert!(!reads(&ev[1], "a queued") && !reads(&ev[0], "a queued"), "the queued record was never sent");
        assert!(reads(&ev[0], "a after") && !reads(&ev[1], "a after"), "the next record reaches the creator, not x");
    }

    /// A frame refused at the hand-over does not use up its slot: the two records a queued before adopting the removal are dropped, and the next
    /// frame in the queue (the Keys of the new generation, not a pad) goes out in the same slot.
    #[test]
    fn a_refused_frame_does_not_use_up_its_slot() {
        let (c, fragment) = Client::create("").unwrap();
        let mut cs = vec![c];
        let mut ev: Vec<Vec<V5Ev>> = vec![vec![]];
        for _ in 0..2 {
            let mut j = Client::join(&erwinsbox_proto::v5::parse_invite(&fragment).unwrap(), "").unwrap();
            let hello = j.hello().unwrap();
            cs.push(j);
            ev.push(vec![]);
            let i = cs.len() - 1;
            relay(&mut cs, &mut ev, i, vec![hello]);
            let Some(V5Ev::Knock { id, .. }) = ev[0].iter().rev().find(|e| matches!(e, V5Ev::Knock { .. })).cloned() else { panic!("no knock") };
            let (out, e) = cs[0].admit(&id);
            ev[0].extend(e);
            relay(&mut cs, &mut ev, 0, out);
        }
        let old = cs[2].peer_frame_keys_for_test();
        let room = erwinsbox_proto::v5::unhex(&cs[0].route()).unwrap();
        let a = cs.remove(1);
        let x_id = cs[0].member_id(&cs[1].fingerprint()).unwrap();
        let (removal, _) = cs[0].remove(&x_id);
        let mut creator = cs.remove(0);
        in_loop(a, move |ctl| async move {
            settle().await;
            ctl.full.store(true, Ordering::SeqCst);
            ctl.say("a queued");
            ctl.say("a queued too");
            settle().await;
            for f in removal {
                ctl.inbox.send(f).unwrap();
            }
            settle().await;
            let n = ctl.count();
            ctl.full.store(false, Ordering::SeqCst);
            tokio::time::advance(PACE).await;
            settle().await;
            assert_eq!(ctl.count(), n + 1, "the slot of the dropped records carries the next frame");
            let slot = ctl.sent.lock().unwrap()[n..].to_vec();
            assert_eq!(under(&old, &room, &slot), 0, "and that frame is not the record of the old generation");
            let (_, e) = creator.handle(&slot[0]);
            let keys = format!("in type={} accept", erwinsbox_proto::v5::T_KEY);
            assert!(e.iter().any(|e| matches!(e, V5Ev::Trace(t) if t.starts_with(&keys))), "it is the next frame queued, the Keys: {e:?}");
            ctl.cmd.send(Cmd::Leave).unwrap();
        });
    }

    /// The same boundary when a leaves with the record still queued: the final flush drops it too.
    #[test]
    fn the_final_flush_drops_a_record_of_the_generation_left() {
        let (sent, cs, _, old, n) = queued_across_a_removal(true);
        let room = erwinsbox_proto::v5::unhex(&cs[0].route()).unwrap();
        assert_eq!(under(&old, &room, &sent[n..]), 0, "the final flush hands over no record of the old generation");
        assert!(sent.len() > n, "the Keys of the rotation still go out in the flush");
    }

    /// What a test drives on a client running in the chat loop: commands, frames from the relay, and every frame handed to the socket.
    struct Ctl {
        cmd: mpsc::UnboundedSender<Cmd>,
        inbox: mpsc::UnboundedSender<Vec<u8>>,
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
        full: Arc<AtomicBool>,
        traces: Arc<Mutex<Vec<String>>>,
    }

    impl Ctl {
        fn say(&self, text: &str) {
            self.cmd.send(Cmd::Send { text: text.into(), ttl: 0, once: false }).unwrap();
        }
        fn count(&self) -> usize {
            self.sent.lock().unwrap().len()
        }
    }

    async fn settle() {
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
    }

    /// Runs `c` in the chat loop with the tokio clock paused (the pace of the queue waits for `advance`), and `body` beside it. -> the frames
    /// handed to the socket.
    fn in_loop<F: Future<Output = ()>>(c: Client, body: impl FnOnce(Ctl) -> F) -> Vec<Vec<u8>> {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let (in_tx, inbox) = mpsc::unbounded_channel();
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
        let (_cancel, mut token) = cancel_pair();
        let full = Arc::new(AtomicBool::new(false));
        let pipe = Pipe { inbox, sent: sent.clone(), full: full.clone() };
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().start_paused(true).build().unwrap();
        let traces = Arc::new(Mutex::new(Vec::new()));
        let ctl = Ctl { cmd: cmd_tx, inbox: in_tx, sent: sent.clone(), full, traces: traces.clone() };
        tokio::task::LocalSet::new().block_on(&rt, async move {
            let ui = move |e: Ev| {
                if let Ev::Trace(t) = e {
                    traces.lock().unwrap().push(t);
                }
            };
            let task = tokio::task::spawn_local(async move { chat(c, pipe, &mut cmd_rx, &mut token, &ui, || PACE).await });
            body(ctl).await;
            let _ = tokio::time::timeout(Duration::from_secs(10), task).await;
        });
        let out = sent.lock().unwrap().clone();
        out
    }

    /// A creator and one admitted joiner.
    fn pair() -> (Client, Client) {
        let (mut c, fragment) = Client::create("").unwrap();
        let mut j = Client::join(&erwinsbox_proto::v5::parse_invite(&fragment).unwrap(), "").unwrap();
        let hello = j.hello().unwrap();
        let Some(V5Ev::Knock { id, .. }) = c.handle(&hello).1.into_iter().find(|e| matches!(e, V5Ev::Knock { .. })) else { panic!("no knock") };
        for f in c.admit(&id).0 {
            for o in j.handle(&f).0 {
                c.handle(&o);
            }
        }
        (c, j)
    }

    fn read_by(c: &mut Client, frames: &[Vec<u8>]) -> Vec<V5Ev> {
        frames.iter().flat_map(|f| c.handle(f).1).collect()
    }

    /// A record waits in the queue when Close arrives: the first attempt to drain the queue hands nothing over.
    #[test]
    fn a_record_waiting_when_close_arrives_is_not_handed_over() {
        let (mut c, j) = pair();
        let close = c.close().unwrap().to_vec();
        let sent = in_loop(j, |ctl| async move {
            ctl.say("first");
            settle().await;
            ctl.say("waiting");
            settle().await;
            let before = ctl.count();
            ctl.inbox.send(close).unwrap();
            settle().await;
            for _ in 0..10 {
                tokio::time::advance(PACE).await;
                settle().await;
            }
            assert_eq!(ctl.count(), before, "nothing is handed over after Close");
        });
        assert!(!read_by(&mut c, &sent).iter().any(|e| matches!(e, V5Ev::Msg { text, .. } if text == "waiting")));
    }

    /// A record waits in the queue when the lease deadline passes on the clock and no tick has read it yet; the member then leaves: the final
    /// flush hands nothing over.
    #[test]
    fn the_final_flush_hands_nothing_over_past_the_deadline() {
        let (mut c, mut j) = pair();
        j.advance_for_test(299);
        let sent = in_loop(j, |ctl| async move {
            ctl.say("first");
            settle().await;
            ctl.say("waiting");
            settle().await;
            std::thread::sleep(Duration::from_millis(1200));
            let before = ctl.count();
            ctl.cmd.send(Cmd::Leave).unwrap();
            settle().await;
            assert_eq!(ctl.count(), before, "the final flush hands nothing over past the deadline");
        });
        let ev = read_by(&mut c, &sent);
        assert!(!ev.iter().any(|e| matches!(e, V5Ev::Msg { text, .. } if text == "waiting")));
    }

    /// A lease request behind a backlog: a runs in the chat loop, and its Keys for two members admitted while its socket was full wait in its
    /// queue when the request is sealed. The request leaves at the next slot, the creator accepts it although those Keys have not reached
    /// anyone, and the Keys then leave in their order: both members read what a sends.
    #[test]
    fn a_lease_request_leaves_at_the_next_slot_ahead_of_the_keys_waiting() {
        let (c, fragment) = Client::create("").unwrap();
        let mut cs = vec![c];
        let mut ev: Vec<Vec<V5Ev>> = vec![vec![]];
        // A member enters; every frame that crosses the room is kept, in order, for the member left out.
        let enter = |cs: &mut Vec<Client>, ev: &mut Vec<Vec<V5Ev>>, kept: &mut Vec<Vec<u8>>| {
            let mut j = Client::join(&erwinsbox_proto::v5::parse_invite(&fragment).unwrap(), "").unwrap();
            let hello = j.hello().unwrap();
            cs.push(j);
            ev.push(vec![]);
            let n = cs.len() - 1;
            let mut q: VecDeque<(usize, Vec<u8>)> = VecDeque::from([(n, hello)]);
            let mut admitted = false;
            while let Some((src, f)) = q.pop_front() {
                kept.push(f.clone());
                for i in (0..cs.len()).filter(|i| *i != src) {
                    let (out, e) = cs[i].handle(&f);
                    ev[i].extend(e);
                    q.extend(out.into_iter().map(|o| (i, o)));
                }
                if !admitted {
                    if let Some(V5Ev::Knock { id, .. }) = ev[0].iter().rev().find(|e| matches!(e, V5Ev::Knock { .. })).cloned() {
                        admitted = true;
                        let (out, e) = cs[0].admit(&id);
                        ev[0].extend(e);
                        q.extend(out.into_iter().map(|o| (0, o)));
                    }
                }
            }
        };
        enter(&mut cs, &mut ev, &mut vec![]);
        let mut a = cs.remove(1);
        ev.remove(1);
        a.advance_for_test(58);
        let mut kept = vec![];
        enter(&mut cs, &mut ev, &mut kept);
        enter(&mut cs, &mut ev, &mut kept);
        let sent = in_loop(a, move |ctl| async move {
            settle().await;
            ctl.full.store(true, Ordering::SeqCst);
            for f in kept {
                ctl.inbox.send(f).unwrap();
            }
            settle().await;
            let blocked = ctl.count();
            std::thread::sleep(Duration::from_millis(2100));
            tokio::time::advance(Duration::from_secs(1)).await;
            settle().await;
            assert_eq!(ctl.count(), blocked, "nothing leaves while the socket is full");
            ctl.full.store(false, Ordering::SeqCst);
            tokio::time::advance(PACE).await;
            settle().await;
            assert_eq!(ctl.count(), blocked + 1, "one frame at the next slot");
            let first = ctl.sent.lock().unwrap()[blocked].clone();
            let (answer, e) = cs[0].handle(&first);
            let lreq = format!("in type={} accept", erwinsbox_proto::v5::T_LREQ);
            assert!(e.iter().any(|e| matches!(e, V5Ev::Trace(t) if t.starts_with(&lreq))) && answer.len() == 1,
                "the frame at the next slot is the lease request, and the creator accepts it before the Keys reach anyone");
            for _ in 0..20 {
                tokio::time::advance(PACE).await;
                settle().await;
            }
            ctl.say("after the backlog");
            settle().await;
            for _ in 0..10 {
                tokio::time::advance(PACE).await;
                settle().await;
            }
            let rest = ctl.sent.lock().unwrap()[blocked + 1..].to_vec();
            for i in 1..cs.len() {
                for f in &rest {
                    let (_, e) = cs[i].handle(f);
                    ev[i].extend(e);
                }
                assert!(reads(&ev[i], "after the backlog"), "the Keys then leave in their order, and member {i} reads what a sends");
            }
            ctl.cmd.send(Cmd::Leave).unwrap();
        });
        assert!(!sent.is_empty());
    }

    /// Once a second the loop traces its load: the frames it handled since the last such trace, the frames waiting to go out, and the slowest
    /// handling in microseconds.
    #[test]
    fn the_loop_traces_its_load_every_second() {
        let (mut c, j) = pair();
        let frames: Vec<Vec<u8>> = (0..3).flat_map(|i| c.send_timed(&format!("m{i}"), 0, false).unwrap()).collect();
        in_loop(j, move |ctl| async move {
            settle().await;
            ctl.full.store(true, Ordering::SeqCst);
            for f in frames {
                ctl.inbox.send(f).unwrap();
            }
            ctl.say("one");
            ctl.say("two");
            settle().await;
            tokio::time::advance(Duration::from_secs(1)).await;
            settle().await;
            tokio::time::advance(Duration::from_secs(1)).await;
            settle().await;
            let loads: Vec<(u64, u64, u64)> = ctl.traces.lock().unwrap().iter().filter_map(|t| {
                let v: Vec<u64> = t.strip_prefix("load ")?.split(' ').map(|kv| kv.split_once('=').unwrap().1.parse().unwrap()).collect();
                Some((v[0], v[1], v[2]))
            }).collect();
            let i = loads.iter().position(|l| l.0 == 3).expect("a second that handled the three frames");
            assert!(loads[i].1 >= 2 && loads[i].2 > 0, "the two texts wait while the socket is full, and the handling took time: {loads:?}");
            assert_eq!(loads[i + 1].0, 0, "the count starts again: {loads:?}");
            ctl.cmd.send(Cmd::Leave).unwrap();
        });
    }

    /// The creator leaves with its own message still queued: the message goes out, then its Close.
    #[test]
    fn the_creators_last_message_goes_out_before_its_close() {
        let (c, mut j) = pair();
        let sent = in_loop(c, |ctl| async move {
            ctl.say("first");
            settle().await;
            ctl.say("last");
            settle().await;
            ctl.cmd.send(Cmd::Leave).unwrap();
            settle().await;
        });
        let ev = read_by(&mut j, &sent);
        let last = ev.iter().position(|e| matches!(e, V5Ev::Msg { text, .. } if text == "last"));
        let end = ev.iter().position(|e| *e == V5Ev::End("closed"));
        assert!(last.is_some() && end.is_some() && last < end, "the last message, then Close: {ev:?}");
    }

    /// A file goes out from a, running in the chat loop with the clock paused: its announcement is handed over and its first chunk is sealed
    /// and waits for the next slot when a adopts the removal of x, or a view that admits y (same generation), or takes the creator's Close.
    /// -> what a handed over before and after that, and the creator and x, who held every key before it.
    fn chunk_queued_across(what: &str) -> (Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<Client>) {
        let (c, fragment) = Client::create("").unwrap();
        let mut cs = vec![c];
        let mut ev: Vec<Vec<V5Ev>> = vec![vec![]];
        for _ in 0..2 {
            let mut j = Client::join(&erwinsbox_proto::v5::parse_invite(&fragment).unwrap(), "").unwrap();
            let hello = j.hello().unwrap();
            cs.push(j);
            ev.push(vec![]);
            let i = cs.len() - 1;
            relay(&mut cs, &mut ev, i, vec![hello]);
            let Some(V5Ev::Knock { id, .. }) = ev[0].iter().rev().find(|e| matches!(e, V5Ev::Knock { .. })).cloned() else { panic!("no knock") };
            let (out, e) = cs[0].admit(&id);
            ev[0].extend(e);
            relay(&mut cs, &mut ev, 0, out);
        }
        let a = cs.remove(1);
        let event = match what {
            "close" => vec![cs[0].close().unwrap().to_vec()],
            "removal" => {
                let x = cs[0].member_id(&cs[1].fingerprint()).unwrap();
                cs[0].remove(&x).0
            }
            _ => {
                let mut y = Client::join(&erwinsbox_proto::v5::parse_invite(&fragment).unwrap(), "").unwrap();
                let Some(V5Ev::Knock { id, .. }) = cs[0].handle(&y.hello().unwrap()).1.into_iter().find(|e| matches!(e, V5Ev::Knock { .. })) else { panic!("no knock") };
                cs[0].admit(&id).0
            }
        };
        let photo: Vec<u8> = (0..4 * erwinsbox_proto::v5::CHUNK).map(|i| (i % 251) as u8).collect();
        let mark = Arc::new(Mutex::new(0));
        let at = mark.clone();
        let sent = in_loop(a, |ctl| async move {
            ctl.cmd.send(Cmd::SendFile { name: "cut.bin".into(), mime: "application/octet-stream".into(), data: photo, ttl: 0, once: false, voice: false }).unwrap();
            settle().await;
            *at.lock().unwrap() = ctl.count();
            for f in event {
                ctl.inbox.send(f).unwrap();
            }
            settle().await;
            for _ in 0..20 {
                tokio::time::advance(PACE).await;
                settle().await;
            }
            ctl.cmd.send(Cmd::Leave).ok();
            settle().await;
        });
        let n = *mark.lock().unwrap();
        (sent[..n].to_vec(), sent[n..].to_vec(), cs)
    }

    fn files(c: &mut Client, frames: &[Vec<u8>]) -> usize {
        read_by(c, frames).iter().filter(|e| matches!(e, V5Ev::File { .. })).count()
    }

    /// The emission boundary for a transfer: the chunk sealed before the adoption of a removal, or of a view that only adds a member, waits in
    /// the queue and is never handed to the socket; nothing more of the transfer is sealed; no member gets a partial file.
    #[test]
    fn a_chunk_queued_before_the_adoption_of_a_view_never_reaches_the_socket() {
        for what in ["removal", "admission"] {
            let (before, after, mut cs) = chunk_queued_across(what);
            assert_eq!(before.len(), 1, "{what}: only the announcement went out before it");
            let room = erwinsbox_proto::v5::unhex(&cs[0].route()).unwrap();
            let old: Vec<Vec<u8>> = cs[0].peer_frame_keys_for_test().into_iter().filter(|k| under(&[k.clone()], &room, &before) == 1).collect();
            assert_eq!(old.len(), 1, "{what}: the creator holds the key the announcement was sealed under");
            if what == "removal" {
                assert_eq!(under(&old, &room, &after), 0, "{what}: no record under the key of the generation left, the queued chunk included");
            }
            // An admission keeps the frame key, and the slots after it carry pads, which the creator accepts with no trace. Any other record
            // of a, the queued chunk included, would leave one.
            let traced: Vec<V5Ev> = read_by(&mut cs[0], &after).into_iter().filter(|e| matches!(e, V5Ev::Trace(t) if t.starts_with("in type=4"))).collect();
            assert!(traced.is_empty(), "{what}: after it only pads go out: {traced:?}");
            let all: Vec<Vec<u8>> = before.iter().chain(&after).cloned().collect();
            assert_eq!(files(&mut cs[1], &all), 0, "{what}: x gets no partial file");
        }
    }

    /// A transfer going out keeps at most one of its records waiting: after two slots and a leave, the final flush hands over exactly one more.
    #[test]
    fn a_transfer_keeps_at_most_one_record_waiting() {
        let (_, j) = pair();
        let photo: Vec<u8> = (0..4 * erwinsbox_proto::v5::CHUNK).map(|i| (i % 251) as u8).collect();
        let mark = Arc::new(Mutex::new(0));
        let at = mark.clone();
        let sent = in_loop(j, |ctl| async move {
            ctl.cmd.send(Cmd::SendFile { name: "slow.bin".into(), mime: "application/octet-stream".into(), data: photo, ttl: 0, once: false, voice: false }).unwrap();
            settle().await;
            tokio::time::advance(PACE).await;
            settle().await;
            *at.lock().unwrap() = ctl.count();
            ctl.cmd.send(Cmd::Leave).unwrap();
            settle().await;
        });
        let n = *mark.lock().unwrap();
        assert_eq!(n, 2, "one record per slot");
        assert_eq!(sent.len(), n + 1, "one record of the transfer waited");
    }

    /// A text's ttl and read-once flag go from the UI's command into the record: the other member gets it sealed, with that ttl.
    #[test]
    fn a_texts_ttl_and_read_once_flag_reach_the_record() {
        let (mut c, j) = pair();
        let sent = in_loop(j, |ctl| async move {
            // The whole of ctl, its inbox included: a block that used only ctl.cmd would take only that field, drop the inbox, and the loop
            // would end as on a lost connection.
            let ctl = ctl;
            ctl.cmd.send(Cmd::Send { text: "sealed".into(), ttl: 7, once: true }).unwrap();
            settle().await;
            for _ in 0..10 {
                tokio::time::advance(PACE).await;
                settle().await;
            }
        });
        let ev = read_by(&mut c, &sent);
        assert!(ev.iter().any(|e| matches!(e, V5Ev::Msg { text, ttl: 7, once: true, .. } if text.is_empty())), "{ev:?}");
    }

    /// Cover in the desktop loop (W21), two members: every slot hands over exactly one frame, a pad when nothing waits; a text takes the next slot
    /// in place of its pad; the other member reads the text and shows nothing for the pads.
    #[test]
    fn every_slot_carries_one_frame_and_a_text_takes_a_pads_place() {
        let (mut c, j) = pair();
        let mark = Arc::new(Mutex::new((0, 0)));
        let at = mark.clone();
        let sent = in_loop(j, |ctl| async move {
            let ctl = ctl;
            settle().await;
            for _ in 0..40 {
                tokio::time::advance(PACE).await;
                settle().await;
            }
            let idle = ctl.count();
            ctl.say("in a slot");
            settle().await;
            for _ in 0..40 {
                tokio::time::advance(PACE).await;
                settle().await;
            }
            *at.lock().unwrap() = (idle, ctl.count());
            ctl.say("the next slot");
            settle().await;
            tokio::time::advance(PACE).await;
            settle().await;
        });
        let (idle, busy) = *mark.lock().unwrap();
        assert_eq!(idle, 41, "one frame per slot, the first at once: pads only");
        assert_eq!(busy - idle, 40, "the text took a slot of its own and added none");
        // No pad waits in the queue: a text said after a run of pads goes out in the very next slot.
        let ev = read_by(&mut c, &sent[..=busy]);
        let shown: Vec<&V5Ev> = ev.iter().filter(|e| !matches!(e, V5Ev::Trace(_) | V5Ev::Diag { .. })).collect();
        assert!(matches!(shown[..], [V5Ev::Msg { text: a, .. }, V5Ev::Msg { text: b, .. }] if a == "in a slot" && b == "the next slot"),
            "only the texts show, the second in the slot right after it was said: {shown:?}");
    }

    /// A slot that finds the socket full is skipped: no pad is sealed for it and none is made up later; when the socket takes frames again the
    /// slots go on one frame each.
    #[test]
    fn a_full_socket_skips_slots_and_seals_no_pad() {
        let (mut c, j) = pair();
        let mark = Arc::new(Mutex::new((0, 0)));
        let at = mark.clone();
        let sent = in_loop(j, |ctl| async move {
            let ctl = ctl;
            settle().await;
            ctl.full.store(true, Ordering::SeqCst);
            let before = ctl.count();
            for _ in 0..40 {
                tokio::time::advance(PACE).await;
                settle().await;
            }
            let during = ctl.count() - before;
            ctl.full.store(false, Ordering::SeqCst);
            let after = ctl.count();
            for _ in 0..10 {
                tokio::time::advance(PACE).await;
                settle().await;
            }
            *at.lock().unwrap() = (during, ctl.count() - after);
        });
        let (during, after) = *mark.lock().unwrap();
        assert_eq!((during, after), (0, 10), "nothing while full, then one frame per slot with nothing made up");
        // The receiver's chain has no hole from pads sealed and never sent: every pad after the drain opens in order.
        let ev = read_by(&mut c, &sent);
        assert!(ev.iter().all(|e| !matches!(e, V5Ev::Trace(t) if t.contains("refuse"))), "{ev:?}");
    }

    /// The same with Close: the queued chunk is never handed over, nothing is sent after Close.
    #[test]
    fn a_chunk_queued_when_close_arrives_never_reaches_the_socket() {
        let (before, after, mut cs) = chunk_queued_across("close");
        assert_eq!((before.len(), after.len()), (1, 0), "the announcement, then nothing");
        assert_eq!(files(&mut cs[1], &before), 0, "no partial file");
    }
}
