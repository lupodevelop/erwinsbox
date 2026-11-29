//! A client's v5 member: one v5 session with the W15 invitation and the W12 outer encryption around it, as web/v5client.js does in the browser.
//! Frames from the session are sealed before they reach the socket: room-class types under `room_key`, records under this member's frame key of
//! its current generation. A received frame is tried under `room_key`, then under the frame key of each peer this member holds; one that opens
//! under none is dropped. Readings come from the process clocks: monotonic seconds since the client started and wall seconds since the epoch.
//! A text is sealed into a record only once this member holds the receive keys of every other member of its view: its Keys carry the position of
//! its chain, so a record built before them would stay behind for those members. At most 64 texts wait, and after 15 s they go out in any case.
use crate::v5::{self, hex, unhex, Invite};
use crate::v5_session::{Load, MlKem768, Now, Session};
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// Lease values of the specification (S5, initial): window and slack of the deadline, renewal period, window of a fresh request (seconds).
pub fn params() -> Value {
    json!({"window": 300, "slack": 5, "period": 60, "fresh_window": 15})
}

#[derive(Debug, Clone, PartialEq)]
pub enum Ev {
    /// A text, named `id` (its sender, generation and index). A read-once text (`once`) comes with no text: `reveal` gives it.
    Msg { fp: String, id: String, text: String, ttl: u64, once: bool },
    /// A member of the adopted view, other than this one, seen for the first time; `id` is what `remove` takes.
    Join { id: String, fp: String },
    /// A member the adopted view no longer names.
    Leave { fp: String },
    /// A join request at the creator; `id` is what `admit` takes.
    Knock { id: String, fp: String },
    Admitted,
    /// `closed` (the creator's Close), `expired` (the lease or the incarnation ran out) or `removed`.
    End(&'static str),
    /// For diagnostics, times only: `lease request` (one went out), `lease renewed` (an answer was taken), `held ready` or `held timeout` (waiting
    /// texts went out because the keys of every member are held, or after 15 s); `deadline` is the lease deadline in seconds since the client started.
    Diag { what: &'static str, deadline: Option<i64> },
    /// For diagnostics, no content and no key: a record sent or held, and each frame received with its type and the session's verdict.
    Trace(String),
    /// A member announced a file or a voice message of `size` bytes.
    FileStart { fp: String, name: String, size: u64, voice: bool },
    /// A file or voice message received whole, its digest checked, named `id` after its announcement. A read-once one comes with no bytes:
    /// `reveal` gives them.
    File { fp: String, id: String, name: String, mime: String, data: Vec<u8>, ttl: u64, once: bool, voice: bool },
    /// The message `id` reached its deadline: whatever shows it goes, its buffers with it.
    Expire { id: String },
    /// The last record of this member's transfer went out.
    Sent { name: String },
    /// This member's transfer was cut before its end, and why.
    NotSent { name: String, why: String },
    /// More records of this sender were lost on the way than a receiver may skip: the rest of its records in this generation cannot be read here.
    /// Said once per sender and generation; rejoining is the way to read that sender again.
    Gap { fp: String },
}

/// Seconds a read-once message stays open after its reveal, or its ttl if shorter.
const OPEN_S: i64 = 20;

/// A message with a deadline (W20). `start` is when it was first shown: on arrival for ordinary content, on the reveal for read-once content,
/// which until then keeps its content in `sealed`. It goes once `window` seconds have passed on the larger of the two clocks, read in
/// milliseconds so that a message is never cut short by rounding.
struct Item {
    start: Option<Now>,
    window: i64,
    sealed: Option<Ev>,
}

/// Zeroes the content an event carries.
fn wipe(e: &mut Ev) {
    use zeroize::Zeroize;
    match e {
        Ev::Msg { text, .. } => text.zeroize(),
        Ev::File { data, .. } => data.zeroize(),
        _ => {}
    }
}

/// The file or voice message going out, sealed one record at a time by `pull`.
struct Outgoing {
    id: u64,
    name: String,
    ann: String,
    data: Zeroizing<Vec<u8>>,
    count: u64,
    /// The next chunk to seal; None while the announcement is still to go.
    next: Option<u64>,
    /// The position of the announcement in this member's chain.
    at: (u32, u32),
    seq: u64,
    since: i64,
}

/// A file name as it goes out: no control character or path separator, at most 255 bytes of UTF-8, `file` if nothing is left.
fn clean_name(n: &str) -> String {
    let mut out = String::new();
    for c in n.chars().filter(|c| !c.is_control() && !"/\\:".contains(*c)) {
        if out.len() + c.len_utf8() > 255 {
            break;
        }
        out.push(c);
    }
    let t = out.trim();
    if t.is_empty() { "file".into() } else { t.into() }
}

fn ann_name(a: &Value) -> String {
    if a["kind"] == "voice" {
        return "voice message".into();
    }
    String::from_utf8_lossy(&unhex(a["name"].as_str().unwrap_or("")).unwrap_or_default()).into_owned()
}

type Out = (Vec<Vec<u8>>, Vec<Ev>);
const HELD: usize = 64;
const HOLD_S: i64 = 15;
/// Encryptions under room_key in one session (L11) and under one frame key (L12), each counted before it is made.
const ROOM_BUDGET: u64 = 1 << 16;
const FRAME_KEY_BUDGET: u64 = 1 << 24;
/// Records remembered between their sealing and their hand-over to the socket: as many as a send queue holds.
const STAMPS: usize = crate::MAX_QUEUE;

pub struct Client {
    s: Session,
    room_id: Vec<u8>,
    room_key: Zeroizing<Vec<u8>>,
    creator: bool,
    knocks: BTreeMap<String, String>,
    peers: Vec<String>,
    over: bool,
    start: Instant,
    /// Texts (hex) waiting for the keys of every member, and the monotonic second the first one began to wait.
    held: Vec<Zeroizing<String>>,
    held_since: Option<i64>,
    /// Why the waiting texts last went out, reported at the next event.
    released: Option<&'static str>,
    /// Whether a lease request was sealed since the last event that said so.
    asked: bool,
    /// Traces of sends, reported at the next event.
    traces: Vec<String>,
    /// Each record sealed and not yet handed to the socket: its digest, the view and the generation it was sealed under.
    stamps: VecDeque<([u8; 32], u64, u32, Option<u64>)>,
    /// The nonces of the lease requests sealed and not yet handed to the socket.
    requests: VecDeque<[u8; 12]>,
    /// Each Keys frame sealed and not yet handed over or purged: its nonce and the checkpoint of the view it was sealed under.
    keys: VecDeque<([u8; 12], Vec<u8>)>,
    /// The checkpoint of the view `purge` last ran for.
    purged_at: Option<Vec<u8>>,
    /// Seconds added to the wall reading: always 0 outside tests (a suspension or a jump of the wall clock).
    wall_shift: i64,
    /// Encryptions made under room_key in this session, and under the current frame key, whose digest is kept to see it change.
    room_uses: u64,
    frame_uses: u64,
    frame_key: [u8; 32],
    /// The room_key budget was reached: the session ends at the next event.
    exhausted: bool,
    outgoing: Option<Outgoing>,
    /// Ids of the transfers this member started, and of those cut before their end: their queued records are not handed over.
    transfers: u64,
    cut: Vec<u64>,
    /// Messages shown with a deadline, and read-once messages not yet past theirs, by id; the ids of the read-once messages revealed.
    items: BTreeMap<String, Item>,
    consumed: BTreeSet<String>,
    /// The senders and generations already reported lost (`Ev::Gap`).
    gaps: BTreeSet<(String, u32)>,
    /// The sealed Close, once the creator has closed: the last frame it sends.
    pub bye: Option<Vec<u8>>,
}

fn rand(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    OsRng.fill_bytes(&mut v);
    v
}

pub fn fingerprint(id: &[u8]) -> String {
    <[u8; 32]>::try_from(id).map(|i| crate::fingerprint(&i)).unwrap_or_default()
}

impl Client {
    /// A new incarnation on this client: fresh S, incarnation and authority seed. -> (client, invitation fragment).
    pub fn create(keyword: &str) -> Result<(Client, String), String> {
        let (secret, incarnation, seed) = (Zeroizing::new(rand(32)), rand(8), Zeroizing::new(rand(32)));
        let kw = !keyword.trim_matches(crate::keyword_space).is_empty();
        let (room_id, room_key) = v5::derive_room(&secret, &incarnation, keyword);
        let fragment = v5::invite_fragment(&Invite { secret: secret.to_vec(), incarnation: incarnation.clone(), authority: v5::ed25519_public(&seed)?, keyword: kw });
        let room = json!({"room_id": hex(&room_id), "incarnation": hex(&incarnation), "rules_hash": hex(&v5::rules_hash(kw)), "authority_seed": hex(&seed)});
        let start = Instant::now();
        let s = Session::creator_in(Box::new(rand), Box::new(MlKem768), params(), now(start), &room)?;
        Ok((Client::wrap(s, room_id, room_key, true, start), fragment))
    }

    /// A joiner from a parsed invitation and the keyword, if the link says one is needed.
    pub fn join(invite: &Invite, keyword: &str) -> Result<Client, String> {
        let (room_id, room_key) = v5::derive_room(&invite.secret, &invite.incarnation, if invite.keyword { keyword } else { "" });
        let inv = json!({"room_id": hex(&room_id), "incarnation": hex(&invite.incarnation), "rules_hash": hex(&v5::rules_hash(invite.keyword)), "authority": hex(&invite.authority)});
        let s = Load::default().joiner(Box::new(rand), Box::new(MlKem768), params(), &inv)?;
        Ok(Client::wrap(s, room_id, room_key, false, Instant::now()))
    }

    fn wrap(s: Session, room_id: Vec<u8>, room_key: Zeroizing<Vec<u8>>, creator: bool, start: Instant) -> Client {
        Client { s, room_id, room_key, creator, knocks: BTreeMap::new(), peers: vec![], over: false, start, held: vec![], held_since: None, released: None, asked: false, traces: vec![], stamps: VecDeque::new(), requests: VecDeque::new(), keys: VecDeque::new(), purged_at: None, wall_shift: 0, room_uses: 0, frame_uses: 0, frame_key: [0; 32], exhausted: false, outgoing: None, transfers: 0, cut: vec![], items: BTreeMap::new(), consumed: BTreeSet::new(), gaps: BTreeSet::new(), bye: None }
    }

    pub fn route(&self) -> String {
        hex(&self.room_id)
    }

    pub fn is_creator(&self) -> bool {
        self.creator
    }

    pub fn fingerprint(&self) -> String {
        fingerprint(self.s.id())
    }

    fn now(&self) -> Now {
        let n = now(self.start);
        Now { wall: n.wall + self.wall_shift, ..n }
    }

    /// The same two readings in milliseconds, for the deadlines of shown messages.
    fn now_ms(&self) -> Now {
        let wall = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0);
        Now { mono: self.start.elapsed().as_millis() as i64, wall: wall + self.wall_shift * 1000 }
    }

    /// One outer encryption, counted before it is made. Under the frame key: past 2^24 for that key nothing is encrypted (a new frame key
    /// starts the count again). Under room_key: past 2^16 in the session nothing is encrypted and the session ends at the next event.
    fn seal(&mut self, inner_hex: &str) -> Option<Vec<u8>> {
        let inner = unhex(inner_hex).ok()?;
        let key = if v5::class_of(&inner) == 1 {
            let fk = self.s.own_frame_key()?.to_vec();
            let d: [u8; 32] = v5::sha256(&fk).try_into().unwrap_or([0; 32]);
            if d != self.frame_key {
                (self.frame_key, self.frame_uses) = (d, 0);
            }
            if self.frame_uses >= FRAME_KEY_BUDGET {
                self.traces.push(format!("out refuse frame key budget t={}", self.now().mono));
                return None;
            }
            self.frame_uses += 1;
            fk
        } else {
            if self.room_uses >= ROOM_BUDGET {
                self.exhausted = true;
                return None;
            }
            self.room_uses += 1;
            self.room_key.to_vec()
        };
        v5::seal_outer(&key, &self.room_id, &inner, &rand(12)).ok()
    }

    /// The end of a session whose room_key budget ran out (L11), reported with the events of the call that reached it. Every call that reads
    /// the clock ends here, so a lease request it sealed is said here too, whichever call it left with.
    fn budget_end(&mut self, ev: &mut Vec<Ev>) {
        if std::mem::take(&mut self.asked) {
            ev.push(Ev::Diag { what: "lease request", deadline: self.s.deadline() });
        }
        if self.exhausted {
            self.end(ev, "exhausted");
        }
        // A transfer does not outlive the view it was announced in, nor the session.
        if self.outgoing.as_ref().is_some_and(|o| self.over || self.s.phase() != "member" || self.s.view_seq() != Some(o.seq)) {
            self.cut_out(ev, "the room changed".into());
        }
    }

    fn cut_out(&mut self, ev: &mut Vec<Ev>, why: String) {
        if let Some(o) = self.outgoing.take() {
            self.cut.push(o.id);
            ev.push(Ev::NotSent { name: o.name, why });
        }
    }

    /// A record of this member's chain, stamped with the view and the generation it is sealed under.
    fn seal_record(&mut self, inner_hex: &str, transfer: Option<u64>) -> Option<Vec<u8>> {
        let f = self.seal(inner_hex)?;
        if let (Some(seq), Some(g)) = (self.s.view_seq(), self.s.own_generation()) {
            if self.stamps.len() >= STAMPS {
                self.stamps.pop_front();
            }
            self.stamps.push_back((v5::sha256(&f).try_into().unwrap_or([0; 32]), seq, g, transfer));
        }
        Some(f)
    }

    /// Whether `frame` may be handed to the socket now. Nothing may once the session is over or its lease deadline has passed on the clock (the
    /// tick that ends it may not have run yet); a record sealed under a generation this member has since left (it adopted a removal) may not
    /// either. A refusal is traced. Called at the hand-over, on the task that also adopts views, so the check and the adoption
    /// do not interleave. Each record is checked once.
    pub fn sendable(&mut self, frame: &[u8]) -> bool {
        self.requests.retain(|n| frame.get(..12) != Some(&n[..]));
        let d: [u8; 32] = v5::sha256(frame).try_into().unwrap_or([0; 32]);
        let stamp = self.stamps.iter().position(|s| s.0 == d).and_then(|i| self.stamps.remove(i));
        let now = self.now();
        if self.over || self.s.phase() == "terminal" || self.s.past_deadline(now) {
            self.traces.push(format!("out drop over t={}", now.mono));
            return false;
        }
        if self.stale(frame) {
            self.keys.retain(|(k, _)| frame.get(..12) != Some(&k[..]));
            let t = format!("out drop keys view={} t={}", self.s.view_seq().unwrap_or(0), now.mono);
            self.traces.push(t);
            return false;
        }
        let Some((_, seq, g, transfer)) = stamp else { return true };
        if transfer.is_some_and(|t| self.cut.contains(&t)) {
            self.traces.push(format!("out drop chunk of a cut transfer t={}", now.mono));
            return false;
        }
        if self.s.own_generation() == Some(g) {
            return true;
        }
        let t = format!("out drop rec g={g} view={seq} t={}", self.now().mono);
        self.traces.push(t);
        false
    }

    fn seal_all(&mut self, v: &Value) -> Vec<Vec<u8>> {
        let frames: Vec<String> = v.as_array().map(|a| a.iter().filter_map(|f| f.as_str().map(str::to_string)).collect()).unwrap_or_default();
        let mut out = vec![];
        for f in &frames {
            let cn = unhex(f).ok().and_then(|f| v5::unwrap(&f).ok());
            let lreq = cn.as_ref().is_some_and(|c| c.first() == Some(&v5::T_LREQ));
            self.asked |= lreq;
            let Some(x) = self.seal(f) else { continue };
            if let Some(k) = cn.as_ref().filter(|c| c.first() == Some(&v5::T_KEY)).and_then(|c| v5::parse_key(c).ok()) {
                if self.keys.len() >= STAMPS {
                    self.keys.pop_front();
                }
                self.keys.push_back((x[..12].try_into().unwrap_or([0; 12]), k.chk));
            }
            if lreq {
                if self.requests.len() >= STAMPS {
                    self.requests.pop_front();
                }
                self.requests.push_back(x[..12].try_into().unwrap_or([0; 12]));
            }
            out.push(x);
        }
        out
    }

    /// Whether `frame` is a Keys frame sealed under a view this member has since left: its recipients drop it (`classify:earlier`), and the
    /// chain it carries went out again under every view adopted after it. Read-only.
    pub fn stale(&self, frame: &[u8]) -> bool {
        let Some(chk) = self.s.view_chk() else { return false };
        frame.get(..12).is_some_and(|n| self.keys.iter().any(|(k, c)| k[..] == *n && c[..] != *chk))
    }

    /// Removes the stale Keys frames from the transport's queue once per adopted view. -> how many were removed.
    pub fn purge(&mut self, queue: &mut VecDeque<Vec<u8>>) -> usize {
        let Some(chk) = self.s.view_chk().map(<[u8]>::to_vec) else { return 0 };
        if self.purged_at.as_deref() == Some(&chk[..]) {
            return 0;
        }
        let mut gone: Vec<[u8; 12]> = vec![];
        queue.retain(|f| {
            let stale = self.stale(f);
            if stale {
                gone.push(f[..12].try_into().unwrap_or([0; 12]));
            }
            !stale
        });
        self.keys.retain(|(k, _)| !gone.contains(k));
        self.purged_at = Some(chk);
        let n = gone.len();
        if n > 0 {
            let t = format!("out drop keys n={n} view={} t={}", self.s.view_seq().unwrap_or(0), self.now().mono);
            self.traces.push(t);
        }
        n
    }

    /// Whether `frame` is a lease request not handed over yet: the transport sends it at the next slot, ahead of what already waits. It
    /// depends on nothing queued before it (the creator checks only the room, the member's place in its view and the request counter), and
    /// requests keep their order.
    pub fn urgent(&self, frame: &[u8]) -> bool {
        frame.get(..12).is_some_and(|n| self.requests.iter().any(|r| r[..] == *n))
    }

    /// The records of the waiting texts, once the keys of every other member of the view are held or after HOLD_S seconds. A text the session
    /// refuses then (its lease ran out) is dropped.
    fn release(&mut self) -> Vec<Vec<u8>> {
        if self.held.is_empty() || self.s.phase() != "member" {
            return vec![];
        }
        let ready = self.s.holds_all_keys();
        if !ready && self.held_since.is_some_and(|t| self.now().mono - t < HOLD_S) {
            return vec![];
        }
        self.held_since = None;
        self.released = Some(if ready { "held ready" } else { "held timeout" });
        let mut out = vec![];
        for t in std::mem::take(&mut self.held) {
            let r = self.s.send(&t, self.now());
            out.extend(self.seal_all(&r["out"]));
            self.trace_out(r["frame"].as_str());
            if r["verdict"] == "accept" {
                out.extend(r["frame"].as_str().and_then(|f| self.seal_record(f, None)));
            }
        }
        out
    }

    fn open(&self, frame: &[u8]) -> Option<Vec<u8>> {
        v5::open_outer(&self.room_key, &self.room_id, 0, frame).or_else(|| self.s.peer_frame_keys().into_iter().find_map(|k| v5::open_outer(k, &self.room_id, 1, frame)))
    }

    /// Members of the adopted view other than this one; new ones are reported as joins, those the view no longer names as leaves.
    fn members(&mut self, ev: &mut Vec<Ev>) {
        let (me, members) = (hex(self.s.id()), self.s.members());
        for m in self.peers.iter().filter(|p| !members.contains(p)) {
            ev.push(Ev::Leave { fp: fingerprint(&unhex(m).unwrap_or_default()) });
        }
        self.peers.retain(|p| members.contains(p));
        for m in members {
            if m != me && !self.peers.contains(&m) {
                ev.push(Ev::Join { fp: fingerprint(&unhex(&m).unwrap_or_default()), id: m.clone() });
                self.peers.push(m);
            }
        }
    }

    /// An expiry is traced first with the clock readings that decided it.
    fn end(&mut self, ev: &mut Vec<Ev>, reason: &'static str) {
        if !self.over {
            self.over = true;
            for (_, mut it) in std::mem::take(&mut self.items) {
                if let Some(e) = it.sealed.as_mut() {
                    wipe(e);
                }
            }
            if let ("expired", Some((sent_mono, sent_wall, deadline))) = (reason, self.s.lease_clock()) {
                let now = self.now();
                ev.push(Ev::Trace(format!("expired mono={} wall={} sent_mono={sent_mono} sent_wall={sent_wall} deadline={deadline}", now.mono, now.wall)));
            }
            ev.push(Ev::End(reason));
        }
    }

    /// `out rec g=.. n=..` for a record that leaves: its generation and index.
    fn trace_out(&mut self, inner_hex: Option<&str>) {
        let rec = inner_hex.and_then(|f| unhex(f).ok()).and_then(|f| v5::unwrap(&f).ok()).and_then(|c| v5::parse_record(&c).ok());
        if let Some(r) = rec {
            let t = format!("out rec g={} n={} t={}", be(&r.g), be(&r.n), self.now().mono);
            self.traces.push(t);
        }
    }

    fn traces(&mut self, ev: &mut Vec<Ev>) {
        ev.extend(self.traces.drain(..).map(Ev::Trace));
    }

    pub fn handle(&mut self, frame: &[u8]) -> Out {
        let mut ev = vec![];
        self.traces(&mut ev);
        let Some(inner) = self.open(frame) else {
            ev.push(Ev::Trace(format!("in drop t={}", self.now().mono)));
            return (vec![], ev);
        };
        if self.over {
            return (vec![], ev);
        }
        let Ok(cn) = v5::unwrap(&inner) else { return (vec![], ev) };
        if self.creator && cn.first() == Some(&v5::T_JOIN) && cn.len() >= 74 {
            ev.push(Ev::Trace(format!("in type=12 knock t={}", self.now().mono)));
            let id = hex(&cn[42..74]);
            if !self.s.members().contains(&id) && !self.knocks.contains_key(&id) {
                self.knocks.insert(id.clone(), hex(&inner));
                ev.push(Ev::Knock { fp: fingerprint(&cn[42..74]), id });
            }
            return (vec![], ev);
        }
        let r = self.s.receive(&hex(&inner), self.now());
        let verdict = r["verdict"].as_str().unwrap_or("");
        let rec = v5::parse_record(&cn).map(|c| format!(" from={} g={} n={}", &fingerprint(&c.from)[..4], be(&c.g), be(&c.n))).unwrap_or_default();
        // A pad is cover: accepted, it moves the chain and leaves no event, not even a trace.
        if !(verdict == "accept" && r["payload"]["kind"] == "pad") {
            ev.push(Ev::Trace(format!("in type={}{rec} {verdict} t={}", cn.first().copied().unwrap_or(0), self.now().mono)));
        }
        if cn.first() == Some(&v5::T_LEASE) && (verdict == "accept" || verdict == "behind") {
            ev.push(Ev::Diag { what: "lease renewed", deadline: self.s.deadline() });
        }
        if verdict == "admitted" {
            ev.push(Ev::Admitted);
        }
        if let ("refuse:gap", Ok(rec)) = (verdict, v5::parse_record(&cn)) {
            let fp = fingerprint(&rec.from);
            if self.gaps.insert((fp.clone(), be(&rec.g) as u32)) {
                ev.push(Ev::Gap { fp });
            }
        }
        if let ("accept", Ok(rec)) = (verdict, v5::parse_record(&cn)) {
            let (p, fp) = (&r["payload"], fingerprint(&rec.from));
            match p["kind"].as_str() {
                Some("text") => {
                    let text = String::from_utf8_lossy(&unhex(p["text"].as_str().unwrap_or("")).unwrap_or_default()).into_owned();
                    let (ttl, once) = (p["ttl"].as_u64().unwrap_or(0), p["flags"] == 1);
                    let id = format!("{fp}/{}/{}", be(&rec.g), be(&rec.n));
                    self.present(&mut ev, Ev::Msg { fp: fp.clone(), id, text, ttl, once });
                }
                Some(k @ ("file" | "voice")) => ev.push(Ev::FileStart { fp: fp.clone(), name: ann_name(p), size: p["size"].as_u64().unwrap_or(0), voice: k == "voice" }),
                _ => {}
            }
            if let Some(c) = r.get("complete") {
                let a = &c["announcement"];
                let id = format!("{fp}/{}/{}", c["g"], c["n"]);
                let data = unhex(c["data"].as_str().unwrap_or("")).unwrap_or_default();
                self.present(&mut ev, Ev::File { fp, id, name: ann_name(a), mime: a["mime"].as_str().unwrap_or("").into(), data,
                                                 ttl: a["ttl"].as_u64().unwrap_or(0), once: a["flags"] == 1, voice: a["kind"] == "voice" });
            }
        }
        if self.s.phase() != "pending" {
            self.members(&mut ev);
        }
        match verdict {
            "terminal:closed" => self.end(&mut ev, "closed"),
            "removed" => self.end(&mut ev, "removed"),
            _ if self.s.phase() == "terminal" => self.end(&mut ev, "expired"),
            _ => {}
        }
        let mut out = self.seal_all(&r["out"]);
        out.extend(self.release());
        if let Some(what) = self.released.take() {
            ev.push(Ev::Diag { what, deadline: self.s.deadline() });
        }
        self.budget_end(&mut ev);
        (out, ev)
    }

    /// Shows a message that arrived: an ordinary one at once, its deadline starting now if it has a ttl; a read-once one sealed, its content
    /// kept for `reveal`. A message already shown or consumed shows nothing.
    fn present(&mut self, ev: &mut Vec<Ev>, mut e: Ev) {
        let (Ev::Msg { id, ttl, once, .. } | Ev::File { id, ttl, once, .. }) = &e else { return };
        let (id, ttl, once) = (id.clone(), *ttl as i64, *once);
        if self.consumed.contains(&id) || self.items.contains_key(&id) {
            wipe(&mut e);
            return;
        }
        if once {
            let mut shown = e.clone();
            if let Ev::Msg { text, .. } = &mut shown {
                text.clear();
            }
            if let Ev::File { data, .. } = &mut shown {
                data.clear();
            }
            let window = if ttl > 0 { ttl.min(OPEN_S) } else { OPEN_S };
            self.items.insert(id, Item { start: None, window, sealed: Some(e) });
            ev.push(shown);
            return;
        }
        if ttl > 0 {
            self.items.insert(id, Item { start: Some(self.now_ms()), window: ttl, sealed: None });
        }
        ev.push(e);
    }

    /// The content of read-once message `id`, once: its deadline starts now. Nothing for a message already revealed, unknown, or after the end.
    pub fn reveal(&mut self, id: &str) -> Option<Ev> {
        if self.over {
            return None;
        }
        let now = self.now_ms();
        let it = self.items.get_mut(id)?;
        let e = it.sealed.take()?;
        it.start = Some(now);
        self.consumed.insert(id.to_string());
        Some(e)
    }

    /// The messages whose deadline has passed, each once.
    fn expire(&mut self, ev: &mut Vec<Ev>) {
        let now = self.now_ms();
        let gone: Vec<String> = self.items.iter().filter(|(_, it)| it.start.is_some_and(|s| (now.mono - s.mono).max(now.wall - s.wall) >= it.window * 1000)).map(|(id, _)| id.clone()).collect();
        for id in gone {
            self.items.remove(&id);
            ev.push(Ev::Expire { id });
        }
    }

    /// Presents message `id` again, as a second delivery past the chain would. For tests only.
    #[cfg(feature = "testing")]
    pub fn present_again_for_test(&mut self, id: &str) -> Vec<Ev> {
        let mut ev = vec![];
        self.present(&mut ev, Ev::Msg { fp: String::new(), id: id.into(), text: "again".into(), ttl: 0, once: true });
        ev
    }

    pub fn tick(&mut self) -> Out {
        let mut ev = vec![];
        if self.over {
            return (vec![], ev);
        }
        self.traces(&mut ev);
        self.expire(&mut ev);
        let r = self.s.tick(self.now());
        let mut out = self.seal_all(&r["out"]);
        out.extend(self.release());
        if let Some(what) = self.released.take() {
            ev.push(Ev::Diag { what, deadline: self.s.deadline() });
        }
        if self.s.phase() == "terminal" {
            self.end(&mut ev, "expired");
        }
        self.budget_end(&mut ev);
        (out, ev)
    }

    /// The first frame on a connection: a joiner's join request (the same bytes each time, at most 8); nothing for the creator.
    pub fn hello(&mut self) -> Option<Vec<u8>> {
        if self.creator || self.s.phase() != "pending" {
            return None;
        }
        let r = self.s.join_request(self.now());
        self.seal(r["frame"].as_str()?)
    }

    /// A file, or a voice message (no name, an audio type), to go out one record at a time through `pull`. One at a time: another while one is
    /// going out is refused. The type is kept if the clients show it, otherwise it goes as application/octet-stream; the name loses control
    /// characters and path separators and is cut to 255 bytes. -> the number of records it takes.
    pub fn send_file(&mut self, name: &str, mime: &str, data: &[u8], ttl: u32, once: bool, voice: bool) -> Result<usize, String> {
        if self.over || self.exhausted {
            return Err("not sent (the session is over)".into());
        }
        if self.s.phase() != "member" {
            return Err(if self.s.phase() == "pending" { "not admitted yet" } else { "not sent (refuse:terminal)" }.into());
        }
        if self.outgoing.is_some() {
            return Err("a transfer is still going out. Send this one when it is done.".into());
        }
        let max = if voice { v5::MAX_VOICE } else { v5::MAX_FILE };
        if data.is_empty() || data.len() as u64 > max {
            return Err(if voice { "a voice message must be 1 byte to 512 KB" } else { "files must be 1 byte to 5 MB" }.into());
        }
        let ty = mime.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
        if voice && !v5::AUDIO_TYPES.contains(&ty.as_str()) {
            return Err("this voice message has a type the other clients do not play".into());
        }
        let shown = if voice { "voice message".to_string() } else { clean_name(name) };
        let count = (data.len() as u64).div_ceil(v5::CHUNK as u64);
        let mime = if voice || v5::FILE_TYPES.contains(&ty.as_str()) { ty } else { "application/octet-stream".into() };
        let ann = v5::encode_payload(&json!({"kind": if voice { "voice" } else { "file" }, "ttl": ttl, "flags": once as u8, "size": data.len(), "count": count,
            "sha256": hex(&v5::sha256(data)), "mime": mime, "name": if voice { String::new() } else { hex(shown.as_bytes()) }}))?;
        self.transfers += 1;
        let (seq, since) = (self.s.view_seq().unwrap_or(0), self.now().mono);
        self.outgoing = Some(Outgoing { id: self.transfers, name: shown, ann: hex(&ann), data: Zeroizing::new(data.to_vec()), count, next: None, at: (0, 0), seq, since });
        Ok(count as usize + 1)
    }

    /// Whether a transfer is going out, for the transport to call `pull` when its queue is empty.
    pub fn pulls(&self) -> bool {
        self.outgoing.is_some() && !self.over
    }

    /// The next record of the transfer going out, sealed now: the announcement, then the chunks in order. Called by the transport only when its
    /// queue is empty, so at most one sealed record of a transfer waits at a time and nothing of it outlives a change of view. Nothing while texts
    /// wait, and nothing before this member holds the keys of every other member (or for HOLD_S seconds), as for a text.
    pub fn pull(&mut self) -> Out {
        let mut ev = vec![];
        let now = self.now().mono;
        let Some(o) = self.outgoing.as_ref() else { return (vec![], ev) };
        if self.over || self.s.phase() != "member" || !self.held.is_empty() || (!self.s.holds_all_keys() && now - o.since < HOLD_S) {
            return (vec![], ev);
        }
        let payload = match o.next {
            None => o.ann.clone(),
            Some(i) => {
                let end = ((i + 1) as usize * v5::CHUNK).min(o.data.len());
                let data = hex(&o.data[i as usize * v5::CHUNK..end]);
                match v5::encode_payload(&json!({"kind": "chunk", "ann_g": o.at.0, "ann_n": o.at.1, "index": i, "data": data})) {
                    Ok(p) => hex(&p),
                    Err(e) => {
                        self.cut_out(&mut ev, e);
                        return (vec![], ev);
                    }
                }
            }
        };
        let (id, at) = (o.id, self.s.own_position().unwrap_or((0, 0)));
        let r = self.s.send(&payload, self.now());
        let mut out = self.seal_all(&r["out"]);
        if r["verdict"] != "accept" {
            self.cut_out(&mut ev, r["verdict"].as_str().unwrap_or("").into());
            self.budget_end(&mut ev);
            return (out, ev);
        }
        if let Some(f) = r["frame"].as_str().map(str::to_string) {
            let f = f.as_str();
            self.trace_out(Some(f));
            out.extend(self.seal_record(f, Some(id)));
        }
        if let Some(o) = self.outgoing.as_mut() {
            let next = o.next.map_or(0, |i| i + 1);
            if o.next.is_none() {
                o.at = at;
            }
            o.next = Some(next);
            if next == o.count {
                let name = std::mem::take(&mut o.name);
                self.outgoing = None;
                ev.push(Ev::Sent { name });
            }
        }
        self.budget_end(&mut ev);
        (out, ev)
    }

    /// A pad record (W21) for a cover slot with nothing else to send: a record of this member's chain under its frame key, so it moves the chain,
    /// counts against the frame key and the index bound, and is checked at the hand-over like any record. Nothing when no record can go out:
    /// pending, over, exhausted.
    pub fn pad(&mut self) -> Out {
        let mut ev = vec![];
        if self.over || self.exhausted || self.s.phase() != "member" {
            return (vec![], ev);
        }
        let Ok(p) = v5::encode_payload(&json!({"kind": "pad"})) else { return (vec![], ev) };
        let r = self.s.send(&hex(&p), self.now());
        let mut out = self.seal_all(&r["out"]);
        if r["verdict"] == "accept" {
            if let Some(f) = r["frame"].as_str().map(str::to_string) {
                out.extend(self.seal_record(&f, None));
            }
        }
        self.budget_end(&mut ev);
        (out, ev)
    }

    pub fn send(&mut self, text: &str) -> Result<Vec<Vec<u8>>, String> {
        self.send_timed(text, 0, false)
    }

    /// A text that each recipient shows for `ttl` seconds (0: no deadline), or read-once.
    pub fn send_timed(&mut self, text: &str, ttl: u32, once: bool) -> Result<Vec<Vec<u8>>, String> {
        if self.over || self.exhausted {
            return Err("not sent (the session is over)".into());
        }
        let t = Zeroizing::new(hex(&Zeroizing::new(v5::text_payload(text.as_bytes(), ttl, once))));
        if self.s.phase() == "member" && (!self.held.is_empty() || !self.s.holds_all_keys()) {
            if self.held.len() >= HELD {
                return Err("not sent (waiting for the keys of a member)".into());
            }
            self.held.push(t);
            self.held_since.get_or_insert(self.now().mono);
            let held = format!("held texts={} t={}", self.held.len(), self.now().mono);
            self.traces.push(held);
            return Ok(self.release());
        }
        let r = self.s.send(&t, self.now());
        match r["verdict"].as_str() {
            Some("accept") => {
                let mut out = self.seal_all(&r["out"]);
                self.trace_out(r["frame"].as_str());
                let record = r["frame"].as_str().and_then(|f| self.seal_record(f, None));
                match record {
                    Some(f) => {
                        out.push(f);
                        Ok(out)
                    }
                    None => Err("not sent (exhausted)".into()),
                }
            }
            Some("refuse:pending") => Err("not admitted yet".into()),
            v => Err(format!("not sent ({})", v.unwrap_or("?"))),
        }
    }

    /// The creator lets the knocking identity in: approval, view, the newcomer's own join request (forwarded right after the view, for the members
    /// that could not keep it), the creator's current announcement and the Keys, sealed for the socket.
    pub fn admit(&mut self, id: &str) -> Out {
        let mut ev = vec![];
        let Some(jr) = self.knocks.get(id).cloned() else { return (vec![], ev) };
        let r = self.s.admit(&jr, self.now());
        if r["approval"].is_null() {
            let out = self.seal_all(&r["out"]);
            self.budget_end(&mut ev);
            return (out, ev);
        }
        self.members(&mut ev);
        let mut frames: Vec<Value> = ["approval", "view", "join", "announce", "key"].iter().filter(|k| !r[**k].is_null()).map(|k| r[*k].clone()).collect();
        frames.extend(r["keys"].as_array().cloned().unwrap_or_default());
        let out = self.seal_all(&Value::Array(frames));
        self.budget_end(&mut ev);
        (out, ev)
    }

    /// The creator removes a member (hex identity): the new view and the Keys of the new generation for the others, sealed for the socket.
    pub fn remove(&mut self, id: &str) -> Out {
        let mut ev = vec![];
        let r = self.s.remove(id, self.now());
        if r["verdict"] != "accept" {
            let out = self.seal_all(&r["out"]);
            self.budget_end(&mut ev);
            return (out, ev);
        }
        self.members(&mut ev);
        let frames: Vec<Value> = std::iter::once(r["view"].clone()).chain(r["out"].as_array().cloned().unwrap_or_default()).collect();
        let out = self.seal_all(&Value::Array(frames));
        self.budget_end(&mut ev);
        (out, ev)
    }

    /// The creator ends the incarnation; the sealed Close is kept in `bye`, to go out as the last frame.
    pub fn close(&mut self) -> Option<&[u8]> {
        let r = self.s.close(self.now());
        self.over = true;
        if r["verdict"] == "accept" {
            self.bye = r["out"][0].as_str().and_then(|f| self.seal(f));
        }
        self.bye.as_deref()
    }

    fn sas(&self) -> Vec<u8> {
        let mut ids: Vec<Vec<u8>> = self.peers.iter().filter_map(|p| unhex(p).ok()).collect();
        ids.push(self.s.id().to_vec());
        v5::sas(&self.room_id, &ids)
    }

    /// 8 emoji from the safety hash, as v4 shows them.
    pub fn safety_emoji(&self) -> String {
        self.sas()[..8].iter().map(|b| crate::SAS_EMOJI.chars().nth(*b as usize).unwrap_or('?')).collect()
    }

    /// 16 Crockford base32 characters (80 bits) of the safety hash, in groups of four.
    pub fn safety_code(&self) -> String {
        let v = self.sas()[..10].iter().fold(0u128, |a, b| a << 8 | *b as u128);
        let c: Vec<u8> = (0..16).map(|i| crate::B32[(v >> (75 - 5 * i) & 31) as usize]).collect();
        c.chunks(4).map(|g| String::from_utf8_lossy(g).into_owned()).collect::<Vec<_>>().join("-")
    }

    /// A record of this member sealed under `room_key` as a room-class frame, which a receiver must drop (W12). For tests only.
    #[cfg(feature = "testing")]
    pub fn seal_as_room_class_for_test(&mut self, text: &str) -> Vec<u8> {
        let r = self.s.send(&hex(&v5::text_payload(text.as_bytes(), 0, false)), self.now());
        let inp = json!({"key": hex(&self.room_key), "room_id": hex(&self.room_id), "nonce": hex(&[0u8; 12]), "inner": r["frame"], "cls": "00"});
        v5::build("outer", &inp).unwrap_or_default()
    }

    /// Moves the wall reading by `secs` seconds, ahead or back, with the monotonic reading unchanged. For tests only.
    #[cfg(feature = "testing")]
    pub fn shift_wall_for_test(&mut self, secs: i64) {
        self.wall_shift += secs;
    }

    /// Moves the monotonic reading `secs` seconds ahead. For tests only.
    #[cfg(feature = "testing")]
    pub fn advance_for_test(&mut self, secs: u64) {
        self.start = self.start.checked_sub(std::time::Duration::from_secs(secs)).unwrap_or(self.start);
    }

    /// Sets the index of this member's next record, so a test can reach the last value without 2^24 records. For tests only.
    #[cfg(feature = "testing")]
    pub fn set_send_counter_for_test(&mut self, n: u32) {
        self.s.set_send_counter(n);
    }

    /// The session's state (phase, view, chains by digest, lease, queues, peers). For tests only.
    #[cfg(feature = "testing")]
    pub fn state_for_test(&self) -> Value {
        self.s.state()
    }

    /// The frame keys of the peer chains held. For tests only.
    #[cfg(feature = "testing")]
    pub fn peer_frame_keys_for_test(&self) -> Vec<Vec<u8>> {
        self.s.peer_frame_keys().into_iter().map(<[u8]>::to_vec).collect()
    }

    /// Sets the encryptions already made under room_key in this session and under the current frame key. For tests only.
    #[cfg(feature = "testing")]
    pub fn set_budget_uses_for_test(&mut self, room: Option<u64>, frame: Option<u64>) {
        if let Some(n) = room {
            self.room_uses = n;
        }
        if let (Some(n), Some(fk)) = (frame, self.s.own_frame_key()) {
            self.frame_key = v5::sha256(fk).try_into().unwrap_or([0; 32]);
            self.frame_uses = n;
        }
    }

    /// The encryptions made under room_key in this session and under the current frame key. For tests only.
    #[cfg(feature = "testing")]
    pub fn budget_uses_for_test(&self) -> (u64, u64) {
        (self.room_uses, self.frame_uses)
    }

    /// The hex identity of the member with fingerprint `fp`, for `remove`.
    pub fn member_id(&self, fp: &str) -> Option<String> {
        self.peers.iter().find(|p| fingerprint(&unhex(p).unwrap_or_default()) == fp).cloned()
    }

    /// The members of the adopted view other than this one, as fingerprints.
    pub fn peers(&self) -> Vec<String> {
        self.peers.iter().map(|p| fingerprint(&unhex(p).unwrap_or_default())).collect()
    }
}

fn now(start: Instant) -> Now {
    let wall = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    Now { mono: start.elapsed().as_secs() as i64, wall }
}

fn be(b: &[u8]) -> u64 {
    b.iter().fold(0, |a, x| a << 8 | *x as u64)
}
