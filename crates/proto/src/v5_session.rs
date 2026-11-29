//! The v5 session: the state of one member and the rules that decide when a frame from the codec (`v5`) changes it. The codec builds, reads and
//! verifies frames; this module owns the admitted view, the chains, the counters and the lease, and updates them only after every check of a frame
//! has passed. A frame that is rejected or repeated leaves the state as it was.
//!
//! Frames are the 4096-byte inner frames as hex strings. The outer encryption is not handled here: a member learns the receive
//! keys of another member from that member's join request, accepted once the identity is in the view it holds. A view is adopted only when it follows
//! the held one (`seq + 1`, `pred`). A Keys frame stamped with a checkpoint the member does not know, once its signature verifies, waits in a bounded
//! queue (64 frames, 4 per sender, 30 s by the larger of the two clocks) while the member asks for the next view with a signed view request (at most 4
//! per missing view, one per 10 s, at most 4 views past the one held when the recovery began); after each adoption the queue is processed again in
//! arrival order. Every member answers a view request with one of the last 4 views it adopted, at most once per 10 s per requester. Records, views and
//! lease answers with an unknown checkpoint are not queued and start no request: they must be delivered again.
//! Receive keys of a member start at epoch 1 from its join request, or at its first announcement seen for a member of the held view; a signed
//! announcement of a later epoch replaces them, and never an earlier one.
//! A member rotates its own receive keys only when the caller asks: the rotation draws new keys, announces them and keeps the 4 latest epochs, its
//! current one included, so a Keys item sealed to any of them still opens; a rotation forced by a view does not change the epoch. Past the last
//! epoch the session ends. The creator sends its current announcement with every admission, from epoch 1; every other member builds its announcement
//! of epoch 1 when it is admitted and sends its current one to each newcomer before the Keys it seals on the join request. A join request of an
//! identity the held view does not name waits (4 requests, 30 s) and is taken again after the next adoption. A Keys whose sender epoch is later than the one held waits in the same queue, asks for no view, and is
//! processed again when that sender's announcement is accepted.
//! The creator ends the incarnation with a Close signed by the authority key, which ends a session at any checkpoint, or still pending; a member that
//! never receives it ends at the deadline of its last lease renewal, since a closed creator answers no request.
//! At 7 days from the creator's start, by the larger of the two clocks, the creator's first event sends Close instead of its own effect.
//! Close is built while the authority key is held; then the creator zeroes its authority seed and drops it.
//! A joiner is created through a `Load`, one per load of the client: at most 4 identities, and at most 8 join requests per identity.
//! Times are readings `Now { mono, wall }` in seconds, supplied by the caller. Randomness comes from `rand(n)` and is drawn in a fixed order, so a
//! test that seeds it gets the same bytes from every implementation: identity seed (32), receive X25519 seed (32), ML-KEM seed (64); then, for a
//! creator, authority seed (32), room (32), incarnation (8), rules (32); for a joiner, the join challenge (32); for a chain, ck (32) and fk (32);
//! for a Keys frame, the encapsulation randomness (32) and the item nonce (12); for a record, its nonce (12); for a lease request, its nonce (16);
//! for the rotation that follows a removal, ck (32) and fk (32), then one Keys frame per remaining peer in ascending order of identity; for a view
//! that only adds members, one Keys frame per member whose keys are held, in ascending order of identity; for a rotation of the receive keys,
//! X25519 seed (32), ML-KEM seed (64).
use crate::v5::{self, hex, unhex, Lease};
use ml_kem::{Decapsulate, DecapsulationKey768, EncapsulationKey768, KeyExport};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use zeroize::Zeroize;

type R<T> = Result<T, String>;

const EPOCH: u32 = 1;
const EPOCHS: usize = 4;
const SKIP: u32 = 64;
const MAX_N: u32 = 1 << 24;
const T_APPR: u8 = 7;
const T_VIEW: u8 = 1;
const T_KEY: u8 = 3;
const T_REC: u8 = 4;
const T_LREQ: u8 = 8;
const T_LEASE: u8 = 9;
const BODY: usize = 2832;
const QUEUE: usize = 64;
const PER_SENDER: usize = 4;
const HOLD: i64 = 30;
const ASKS: u32 = 4;
const GAP: i64 = 10;
const BEHIND: u64 = 4;
const KEPT: usize = 4;
/// Incomplete transfers a receiver keeps from one sender and in all, and the seconds one may go without a new chunk (W19).
const TRANSFERS_PER_SENDER: usize = 2;
const TRANSFERS: usize = 8;
const TRANSFER_IDLE: i64 = 60;
const JOIN_FRAMES: u32 = 8;
const IDENTITIES: u32 = 4;
const WAITING: usize = 4;
const MAX_TTL: i64 = 7 * 24 * 3600;

/// Elapsed time from `a` to `now`: the larger of the monotonic and the wall reading.
fn since(a: Now, now: Now) -> i64 {
    (now.mono - a.mono).max(now.wall - a.wall)
}

#[derive(Clone, Copy)]
pub struct Now {
    pub mono: i64,
    pub wall: i64,
}

impl Now {
    pub fn from_json(v: &Value) -> R<Now> {
        let get = |k: &str| v.get(k).and_then(Value::as_i64).ok_or_else(|| "refuse:malformed".to_string());
        Ok(Now { mono: get("mono")?, wall: get("wall")? })
    }
}

/// The ML-KEM-768 operations a session needs. `seed` is the 64-byte seed of the decapsulation key.
pub trait Kem {
    fn public(&self, seed: &[u8]) -> R<Vec<u8>>;
    /// `(ciphertext, shared secret)`
    fn encapsulate(&self, ek: &[u8], m: &[u8]) -> R<(Vec<u8>, Vec<u8>)>;
    fn decapsulate(&self, seed: &[u8], ct: &[u8]) -> R<Vec<u8>>;
}

pub struct MlKem768;

fn seed64(seed: &[u8]) -> R<[u8; 64]> {
    <[u8; 64]>::try_from(seed).map_err(|_| "refuse:malformed".to_string())
}

impl Kem for MlKem768 {
    fn public(&self, seed: &[u8]) -> R<Vec<u8>> {
        Ok(DecapsulationKey768::from_seed(seed64(seed)?.into()).encapsulation_key().to_bytes().to_vec())
    }

    fn encapsulate(&self, ek: &[u8], m: &[u8]) -> R<(Vec<u8>, Vec<u8>)> {
        let key = ml_kem::Key::<EncapsulationKey768>::try_from(ek).map_err(|_| "refuse:malformed".to_string())?;
        let ek = EncapsulationKey768::new(&key).map_err(|_| "refuse:malformed".to_string())?;
        let m = <[u8; 32]>::try_from(m).map_err(|_| "refuse:malformed".to_string())?;
        let (ct, ss) = ek.encapsulate_deterministic(&m.into());
        Ok((ct.to_vec(), ss.to_vec()))
    }

    fn decapsulate(&self, seed: &[u8], ct: &[u8]) -> R<Vec<u8>> {
        let dk = DecapsulationKey768::from_seed(seed64(seed)?.into());
        dk.decapsulate_slice(ct).map(|s| s.to_vec()).map_err(|_| "refuse:malformed".to_string())
    }
}

fn need(ok: bool, verdict: &str) -> R<()> {
    if ok {
        Ok(())
    } else {
        Err(verdict.to_string())
    }
}

fn be(b: &[u8]) -> u64 {
    b.iter().fold(0, |a, x| (a << 8) | *x as u64)
}

fn u32h(n: u32) -> String {
    hex(&n.to_be_bytes())
}

fn u64h(n: u64) -> String {
    hex(&n.to_be_bytes())
}

#[derive(Clone)]
struct Chain {
    g: u32,
    n: u32,
    ck: Vec<u8>,
    fk: Vec<u8>,
}

/// A file or voice message being received, from its announcement: its size, count and digest, and the chunks in. It lives only in the view it
/// was announced in: adopting a view drops every transfer.
struct Transfer {
    /// When the announcement or the last new chunk was taken.
    last: Now,
    /// The announcement's fields, given back with the content.
    ann: Value,
    size: u64,
    count: u64,
    sha: Vec<u8>,
    parts: BTreeMap<u64, Vec<u8>>,
    got: u64,
}

struct View {
    seq: u64,
    chk: Vec<u8>,
    members: Vec<String>,
    history: Vec<Vec<u8>>,
}

struct Held {
    d: String,
    unknown: bool,
    frame: String,
    from: String,
    at: Now,
}

struct Ask {
    seq: u64,
    count: u32,
    last: Option<Now>,
    base: u64,
}

struct Kept {
    seq: u64,
    frame: String,
    members: Vec<String>,
}

struct Joining {
    challenge: Vec<u8>,
    sent: Option<Now>,
    sends: u32,
    approval: Option<String>,
    view: Option<Vec<u8>>,
}

/// The receive secrets of one epoch of this member.
struct Epoch {
    e: u32,
    x_seed: Vec<u8>,
    m_seed: Vec<u8>,
}

#[derive(Clone)]
struct Peer {
    x: Vec<u8>,
    ek: Vec<u8>,
    e: u32,
}

pub struct Session {
    rand: Box<dyn FnMut(usize) -> Vec<u8>>,
    kem: Box<dyn Kem>,
    params: Value,
    phase: &'static str,
    id_seed: Vec<u8>,
    x_seed: Vec<u8>,
    m_seed: Vec<u8>,
    id: Vec<u8>,
    keys: Vec<u8>,
    room: Vec<u8>,
    inc: Vec<u8>,
    rules: Vec<u8>,
    authority: Vec<u8>,
    authority_seed: Option<Vec<u8>>,
    start: Option<Now>,
    view: Option<View>,
    peers: BTreeMap<String, Peer>,
    tx: Option<Chain>,
    chains: BTreeMap<String, Chain>,
    /// Keyed by the sender and the position `(g, n)` of the record that announced it.
    transfers: BTreeMap<(String, u32, u32), Transfer>,
    lease: Option<Lease>,
    reqs: BTreeMap<u64, Vec<u8>>,
    answered: BTreeMap<String, String>,
    lreq_c: u64,
    seen: Vec<String>,
    challenges: Vec<String>,
    joining: Option<Joining>,
    queue: Vec<Held>,
    asking: Option<Ask>,
    kept: Vec<Kept>,
    served: BTreeMap<String, Now>,
    e: u32,
    old: Vec<Epoch>,
    announced: Option<String>,
    waiting: Vec<Held>,
}

fn jstr(v: &Value, k: &str) -> R<String> {
    v.get(k).and_then(Value::as_str).map(str::to_string).ok_or_else(|| "refuse:malformed".to_string())
}

fn peer_of(keys: &[u8]) -> Peer {
    Peer { x: keys[..32].to_vec(), ek: keys[32..].to_vec(), e: EPOCH }
}

fn jhex(v: &Value, k: &str) -> R<Vec<u8>> {
    unhex(&jstr(v, k)?)
}

impl Session {
    /// Fresh receive secrets and their public keys: X25519 seed (32), then ML-KEM seed (64).
    fn receive_keys(rand: &mut dyn FnMut(usize) -> Vec<u8>, kem: &dyn Kem) -> R<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        let (x_seed, m_seed) = (rand(32), rand(64));
        let x_pub = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(x_seed.as_slice()).map_err(|_| "refuse:malformed")?)).as_bytes().to_vec();
        let keys = [x_pub, kem.public(&m_seed)?].concat();
        Ok((x_seed, m_seed, keys))
    }

    fn make(mut rand: Box<dyn FnMut(usize) -> Vec<u8>>, kem: Box<dyn Kem>, params: Value) -> R<Session> {
        let id_seed = rand(32);
        let id = v5::ed25519_public(&id_seed)?;
        let (x_seed, m_seed, keys) = Session::receive_keys(&mut rand, kem.as_ref())?;
        Ok(Session { rand, kem, params, phase: "pending", id_seed, x_seed, m_seed, id, keys, room: vec![], inc: vec![], rules: vec![], authority: vec![], authority_seed: None, start: None,
            view: None, peers: BTreeMap::new(), tx: None, chains: BTreeMap::new(), transfers: BTreeMap::new(), lease: None, reqs: BTreeMap::new(), answered: BTreeMap::new(), lreq_c: 0, seen: vec![], challenges: vec![], joining: None,
            queue: vec![], asking: None, kept: vec![], served: BTreeMap::new(), e: EPOCH, old: vec![], announced: None, waiting: vec![] })
    }

    /// A creator holds the authority key and a view of one member. Room, incarnation, rules and authority seed are drawn here.
    pub fn creator(rand: Box<dyn FnMut(usize) -> Vec<u8>>, kem: Box<dyn Kem>, params: Value, now: Now) -> R<Session> {
        Session::creator_with(rand, kem, params, now, None)
    }

    /// A creator for a room the client derived from its link: `room` gives `room_id`, `incarnation`, `rules_hash` and `authority_seed` (hex).
    pub fn creator_in(rand: Box<dyn FnMut(usize) -> Vec<u8>>, kem: Box<dyn Kem>, params: Value, now: Now, room: &Value) -> R<Session> {
        Session::creator_with(rand, kem, params, now, Some(room))
    }

    fn creator_with(rand: Box<dyn FnMut(usize) -> Vec<u8>>, kem: Box<dyn Kem>, params: Value, now: Now, room: Option<&Value>) -> R<Session> {
        let mut s = Session::make(rand, kem, params)?;
        s.start = Some(now);
        let authority_seed = match room {
            Some(r) => {
                (s.room, s.inc, s.rules) = (jhex(r, "room_id")?, jhex(r, "incarnation")?, jhex(r, "rules_hash")?);
                jhex(r, "authority_seed")?
            }
            None => {
                let seed = (s.rand)(32);
                (s.room, s.inc, s.rules) = ((s.rand)(32), (s.rand)(8), (s.rand)(32));
                seed
            }
        };
        s.authority = v5::ed25519_public(&authority_seed)?;
        s.announced = Some(s.announcement(s.e, &s.keys)?);
        let view = v5::build("view", &json!({"room_id": hex(&s.room), "incarnation": hex(&s.inc), "rules_hash": hex(&s.rules), "authority_seed": hex(&authority_seed),
            "seq": u64h(1), "pred": hex(&[0u8; 32]), "members": [hex(&s.id)]}))?;
        s.authority_seed = Some(authority_seed);
        s.seen.push(hex(&s.id));
        s.adopt(&v5::unwrap(&view)?)?;
        s.phase = "member";
        s.new_chain();
        Ok(s)
    }

    /// A joiner knows the invitation and waits for an approval and a view. An invitation that names the creator's identity and receive keys
    /// installs them; one from a link does not, and the creator's keys then come from its announcement in the admission.
    fn joiner(rand: Box<dyn FnMut(usize) -> Vec<u8>>, kem: Box<dyn Kem>, params: Value, invite: &Value) -> R<Session> {
        let mut s = Session::make(rand, kem, params)?;
        (s.room, s.inc, s.rules, s.authority) = (jhex(invite, "room_id")?, jhex(invite, "incarnation")?, jhex(invite, "rules_hash")?, jhex(invite, "authority")?);
        if !invite["creator"].is_null() {
            let (creator, keys) = (jhex(&invite["creator"], "identity")?, jhex(&invite["creator"], "keys")?);
            need(creator.len() == 32 && keys.len() == 1216, "refuse:malformed")?;
            s.add_peer(&creator, &keys);
        }
        s.joining = Some(Joining { challenge: (s.rand)(32), sent: None, sends: 0, approval: None, view: None });
        Ok(s)
    }

    pub fn invite(&self) -> Value {
        json!({"room_id": hex(&self.room), "incarnation": hex(&self.inc), "rules_hash": hex(&self.rules), "authority": hex(&self.authority),
               "creator": {"identity": hex(&self.id), "keys": hex(&self.keys)}})
    }

    /// The join request frame, signed by the new identity. The first send starts the first lease deadline; a resend carries the same bytes.
    pub fn join_request(&mut self, now: Now) -> Value {
        self.try_join_request(now).unwrap_or_else(|e| json!({"verdict": e}))
    }

    fn try_join_request(&mut self, now: Now) -> R<Value> {
        need(self.phase != "terminal", "refuse:terminal")?;
        let j = self.joining.as_mut().ok_or("refuse:not-pending")?;
        need(j.sends < JOIN_FRAMES, "refuse:budget")?;
        j.sent.get_or_insert(now);
        j.sends += 1;
        let challenge = hex(&j.challenge);
        let mut inp = self.base();
        for (k, v) in [("from_seed", hex(&self.id_seed)), ("e", u32h(EPOCH)), ("keys", hex(&self.keys)), ("challenge", challenge)] {
            inp[k] = json!(v);
        }
        Ok(json!({"frame": hex(&v5::build("join", &inp)?)}))
    }

    fn add_peer(&mut self, id: &[u8], keys: &[u8]) {
        self.peers.insert(hex(id), peer_of(keys));
    }

    fn new_chain(&mut self) {
        let (ck, fk) = ((self.rand)(32), (self.rand)(32));
        self.tx = Some(Chain { g: 1, n: 0, ck, fk });
    }

    fn adopt(&mut self, raw: &[u8]) -> R<()> {
        let v = v5::parse_view(raw)?;
        let history = self.view.take().map(|p| [p.history, vec![p.chk]].concat()).unwrap_or_default();
        let members: Vec<String> = v.members.iter().map(|m| hex(m)).collect();
        self.kept.push(Kept { seq: v.seq, frame: hex(&v5::wrap(raw)?), members: members.clone() });
        if self.kept.len() > KEPT {
            self.kept.remove(0);
        }
        self.view = Some(View { seq: v.seq, chk: v5::sha256(raw), members, history });
        self.transfers.clear();
        Ok(())
    }

    fn view(&self) -> R<&View> {
        self.view.as_ref().ok_or_else(|| "hold:pending".to_string())
    }

    fn erase(&mut self) {
        self.tx = None;
        self.chains.clear();
        self.transfers.clear();
        self.old.clear();
    }

    /// This member's signed announcement of the receive keys `keys` for epoch `e`.
    fn announcement(&self, e: u32, keys: &[u8]) -> R<String> {
        let mut inp = self.base();
        for (k, v) in [("from_seed", hex(&self.id_seed)), ("e", u32h(e)), ("keys", hex(keys))] {
            inp[k] = json!(v);
        }
        Ok(hex(&v5::build("announce", &inp)?))
    }

    fn base(&self) -> Value {
        json!({"room_id": hex(&self.room), "incarnation": hex(&self.inc), "rules_hash": hex(&self.rules)})
    }

    // ------------------------------------------------------------ the creator admits a joiner and removes a member
    /// A new view with the joiner, an approval bound to the request, and the Keys frame of the current send chain for the joiner. The joiner's own
    /// request comes back as `join`, to be forwarded right after the view: a member that could not keep it (still pending, or past the 30 s it
    /// waits) takes it then.
    pub fn admit(&mut self, frame: &str, now: Now) -> Value {
        match self.authority_clock(now) {
            Ok(Some(r)) => r,
            Ok(None) => self.try_admit(frame).unwrap_or_else(|e| json!({"verdict": e})),
            Err(e) => json!({"verdict": e}),
        }
    }

    fn try_admit(&mut self, frame: &str) -> R<Value> {
        let authority_seed = self.authority_seed.clone().ok_or("refuse:not-creator")?;
        need(self.phase == "member", "refuse:not-creator")?;
        let verdict = v5::judge(&json!({"kind": "join", "inner": frame, "rx": {"room_id": hex(&self.room), "incarnation": hex(&self.inc), "seen": self.seen, "answered": self.challenges}}));
        need(verdict == "accept", &verdict)?;
        let (identity, keys, challenge) = v5::parse_join(&v5::unwrap(&unhex(frame)?)?)?;
        let view = self.view()?;
        need(view.members.len() < v5::MAX_MEMBERS, "refuse:full")?;
        let mut members = view.members.clone();
        members.push(hex(&identity));
        members.sort();
        let (seq, pred) = (view.seq + 1, hex(&view.chk));
        let mut inp = self.base();
        inp["authority_seed"] = json!(hex(&authority_seed));
        let view_frame = v5::build("view", &json!({"room_id": inp["room_id"], "incarnation": inp["incarnation"], "rules_hash": inp["rules_hash"], "authority_seed": inp["authority_seed"],
            "seq": u64h(seq), "pred": pred, "members": members}))?;
        let raw = v5::unwrap(&view_frame)?;
        let approval = v5::build("approval", &json!({"room_id": inp["room_id"], "incarnation": inp["incarnation"], "authority_seed": inp["authority_seed"], "challenge": hex(&challenge),
            "binding": hex(&v5::sha256(&[&identity[..], &keys].concat())), "seq": u64h(seq), "digest": hex(&v5::sha256(&raw)), "nick": ""}))?;
        // Everything is built before the state changes: keys the creator cannot seal to leave the view as it was. The chain goes to the joiner
        // and again, under the new view, to every other member whose keys are held: Keys of an earlier view still waiting to be sent are
        // dropped, as every member's are when it adopts a view.
        let (peer, tx, chk) = (peer_of(&keys), self.tx.clone().ok_or("refuse:terminal")?, v5::sha256(&raw));
        let key = self.seal_for(&hex(&identity), &peer, &chk, &tx)?;
        let (me, joiner) = (hex(&self.id), hex(&identity));
        let mut again = vec![];
        for m in members.iter().filter(|m| **m != me && **m != joiner) {
            if let Some(p) = self.peers.get(m).cloned() {
                again.push(hex(&self.seal_for(m, &p, &chk, &tx)?));
            }
        }
        self.adopt(&raw)?;
        self.peers.insert(hex(&identity), peer);
        self.seen.push(hex(&identity));
        self.challenges.push(hex(&challenge));
        let mut r = json!({"approval": hex(&approval), "view": hex(&view_frame), "key": hex(&key), "keys": again, "join": frame});
        if let Some(a) = &self.announced {
            r["announce"] = json!(a);
        }
        Ok(r)
    }

    /// A new view without `identity`, adopted at once with the rotation it requires. The identity stays seen: it is never admitted again in this incarnation.
    pub fn remove(&mut self, identity: &str, now: Now) -> Value {
        match self.authority_clock(now) {
            Ok(Some(r)) => r,
            Ok(None) => self.try_remove(identity).unwrap_or_else(|e| json!({"verdict": e})),
            Err(e) => json!({"verdict": e}),
        }
    }

    fn try_remove(&mut self, identity: &str) -> R<Value> {
        let authority_seed = self.authority_seed.clone().ok_or("refuse:not-creator")?;
        need(self.phase == "member", "refuse:not-creator")?;
        let view = self.view()?;
        need(identity != hex(&self.id) && view.members.iter().any(|m| m == identity), "refuse:member")?;
        let members: Vec<&String> = view.members.iter().filter(|m| *m != identity).collect();
        let mut inp = self.base();
        for (k, v) in [("authority_seed", json!(hex(&authority_seed))), ("seq", json!(u64h(view.seq + 1))), ("pred", json!(hex(&view.chk))), ("members", json!(members))] {
            inp[k] = v;
        }
        let frame = v5::build("view", &inp)?;
        let out = self.adopt_view(&v5::unwrap(&frame)?)?;
        Ok(json!({"verdict": "accept", "view": hex(&frame), "out": out}))
    }

    /// Adopt the view `raw`, already verified. A view that removes members starts a fresh generation, sealed to every remaining peer, and drops what
    /// the session held for the removed ones. Every Keys frame is built before the state changes; if one cannot be built the session ends rather than
    /// go on sending with the generation the removed members hold. A view that only adds members changes no chain: it is sealed again under that view
    /// to every member whose keys are held, and a newcomer gets it when its join request arrives.
    fn adopt_view(&mut self, raw: &[u8]) -> R<Vec<String>> {
        let v = v5::parse_view(raw)?;
        let members: Vec<String> = v.members.iter().map(|m| hex(m)).collect();
        let removed: Vec<String> = self.view()?.members.iter().filter(|m| !members.contains(m)).cloned().collect();
        let me = hex(&self.id);
        if removed.is_empty() {
            // Only additions: the chain stays, and is sealed again under the new view to every member whose keys are held, so a member that dropped
            // Keys of the earlier view as `earlier` gets it. Every frame is built before the state changes.
            let (tx, chk) = (self.tx.clone().ok_or("refuse:terminal")?, v5::sha256(raw));
            let mut out = vec![];
            for m in members.iter().filter(|m| **m != me) {
                if let Some(peer) = self.peers.get(m).cloned() {
                    out.push(hex(&self.seal_for(m, &peer, &chk, &tx)?));
                }
            }
            self.adopt(raw)?;
            return Ok(out);
        }
        let old = self.tx.clone().ok_or("refuse:terminal")?;
        let tx = Chain { g: old.g + 1, n: 0, ck: (self.rand)(32), fk: (self.rand)(32) };
        let chk = v5::sha256(raw);
        let mut out = vec![];
        for m in members.iter().filter(|m| **m != me) {
            let Some(peer) = self.peers.get(m).cloned() else { continue };
            match self.seal_for(m, &peer, &chk, &tx) {
                Ok(f) => out.push(hex(&f)),
                Err(_) => {
                    self.end();
                    return Err("terminal:rotation".into());
                }
            }
        }
        self.adopt(raw)?;
        self.tx = Some(tx);
        for m in &removed {
            self.peers.remove(m);
            self.chains.remove(m);
            self.answered.remove(m);
        }
        Ok(out)
    }

    fn end(&mut self) {
        self.phase = "terminal";
        self.erase();
        self.peers.clear();
        self.lease = None;
        self.queue.clear();
        self.asking = None;
        self.waiting.clear();
    }

    /// One Keys frame, one item, for the recipient `to` (hex) with receive keys `peer`, carrying `tx` under the checkpoint `chk`.
    fn seal_for(&mut self, to: &str, peer: &Peer, chk: &[u8], tx: &Chain) -> R<Vec<u8>> {
        let m = (self.rand)(32);
        let (kct, m_ss) = self.kem.encapsulate(&peer.ek, &m)?;
        let x_ss = v5::x25519_shared(&self.x_seed, &peer.x)?;
        let nonce = (self.rand)(12);
        let view_chk = hex(chk);
        let mut inp = self.base();
        for (k, v) in [("chk", json!(view_chk)), ("se", json!(u32h(self.e))), ("g", json!(u32h(tx.g))), ("n", json!(u32h(tx.n))), ("x_ss", json!(hex(&x_ss))), ("m_ss", json!(hex(&m_ss))),
            ("from_seed", json!(hex(&self.id_seed))), ("items", json!([{"to": to, "re": u32h(peer.e), "kct": hex(&kct), "nonce": hex(&nonce), "pt": hex(&[&tx.ck[..], &tx.fk].concat())}]))] {
            inp[k] = v;
        }
        v5::build("key", &inp)
    }

    // ------------------------------------------------------------ the clock and the lease
    /// Every call that carries a reading reads the clock first. At MAX_TTL the creator sends Close and ends; past its lease deadline a member ends.
    /// Either way the keys are erased.
    fn clock(&mut self, now: Now) -> R<(Vec<String>, Option<Value>)> {
        if let Some(start) = self.start.filter(|_| self.phase != "terminal") {
            if since(start, now) >= MAX_TTL {
                return Ok((vec![self.shut()?], None));
            }
        }
        let Some(lease) = self.lease.as_mut() else { return Ok((vec![], None)) };
        let r = lease.step(&json!({"ev": "tick", "mono": now.mono, "wall": now.wall}), &self.params)?;
        let mut out = vec![];
        for n in r["sent"].as_array().cloned().unwrap_or_default() {
            out.push(hex(&self.lreq(n.as_u64().unwrap_or(0))?));
        }
        if r["status"] == "terminal" && self.phase != "terminal" {
            self.phase = "terminal";
            self.erase();
        }
        Ok((out, Some(r)))
    }

    /// The lease request `n` of the lease machine: the member's identity, its checkpoint and a fresh nonce, under its signature.
    /// Its counter grows by one for every request of this identity over the incarnation, whatever the view; past the last value the session ends.
    fn lreq(&mut self, n: u64) -> R<Vec<u8>> {
        if self.lreq_c == u64::MAX {
            self.end();
            return Err("terminal:exhausted".into());
        }
        let (c, nonce) = (self.lreq_c + 1, (self.rand)(16));
        let mut inp = self.base();
        for (k, v) in [("from_seed", hex(&self.id_seed)), ("chk", hex(&self.view()?.chk)), ("c", u64h(c)), ("nonce", hex(&nonce))] {
            inp[k] = json!(v);
        }
        let frame = v5::build("lreq", &inp)?;
        self.reqs.insert(n, v5::sha256(&v5::unwrap(&frame)?));
        self.lreq_c = c;
        Ok(frame)
    }

    /// Sets the index of this member's next record, so a test can reach the last value of its chain without 2^24 records.
    #[cfg(feature = "testing")]
    pub fn set_send_counter(&mut self, n: u32) {
        if let Some(tx) = self.tx.as_mut() {
            tx.n = n;
        }
    }

    /// Sets the counter of the last lease request sent, so a test can reach the last value without 2^64 requests.
    #[cfg(feature = "testing")]
    pub fn set_lreq_counter(&mut self, c: u64) {
        self.lreq_c = c;
    }

    /// Once the session has ended, a tick is refused and sends nothing.
    pub fn tick(&mut self, now: Now) -> Value {
        if self.phase == "terminal" {
            return json!({"verdict": "refuse:terminal", "out": []});
        }
        let (mut out, r) = match self.clock(now) {
            Ok(x) => x,
            Err(e) => return json!({"verdict": e}),
        };
        if self.phase != "terminal" {
            self.expire(now);
            if self.recovering() {
                match self.ask(now) {
                    Ok(v) => out.extend(v),
                    Err(e) => return json!({"verdict": e}),
                }
            }
        }
        match r {
            Some(r) => json!({"status": r["status"], "deadline": r["deadline"], "pending": r["pending"], "out": out}),
            None => json!({"status": if self.phase == "terminal" { "terminal" } else { "authority" }, "deadline": null, "pending": null, "out": out}),
        }
    }

    /// The creator ends the incarnation: a Close signed by the authority key goes out and its own session ends.
    pub fn close(&mut self, now: Now) -> Value {
        match self.authority_clock(now).and_then(|pre| match pre {
            Some(r) => Ok(r),
            None => Ok(json!({"verdict": "accept", "out": [self.shut()?]})),
        }) {
            Ok(r) => r,
            Err(e) => json!({"verdict": e, "out": []}),
        }
    }

    /// The creator's own operations read the clock first: at MAX_TTL that read sends the automatic Close, and the operation itself does nothing.
    fn authority_clock(&mut self, now: Now) -> R<Option<Value>> {
        if self.phase == "terminal" {
            return Ok(Some(json!({"verdict": "refuse:terminal", "out": []})));
        }
        need(self.authority_seed.is_some() && self.phase == "member", "refuse:not-creator")?;
        let (out, _) = self.clock(now)?;
        Ok((self.phase == "terminal").then(|| json!({"verdict": "refuse:terminal", "out": out})))
    }

    /// Close is built while the authority key is still held; then the session ends and the seed is zeroed and dropped.
    fn shut(&mut self) -> R<String> {
        let seed = self.authority_seed.as_ref().ok_or("refuse:not-creator")?;
        let f = v5::build("close", &json!({"authority_seed": hex(seed), "room_id": hex(&self.room), "incarnation": hex(&self.inc)}))?;
        self.end();
        if let Some(mut seed) = self.authority_seed.take() {
            seed.zeroize();
        }
        Ok(hex(&f))
    }

    #[cfg(feature = "testing")]
    pub fn holds_authority(&self) -> bool {
        self.authority_seed.is_some()
    }

    /// A Close carries no checkpoint: once the authority's signature verifies it ends the session at any view, queue and recovery included, and before
    /// admission, with the authority key of the invitation.
    fn on_close(&mut self, frame: &str) -> R<Value> {
        let verdict = v5::judge(&json!({"kind": "close", "inner": frame, "rx": {"room_id": hex(&self.room), "incarnation": hex(&self.inc), "authority": hex(&self.authority)}}));
        need(verdict == "accept", &verdict)?;
        self.end();
        Ok(json!({"verdict": "terminal:closed"}))
    }

    /// The creator answers a member's request with a lease frame signed by the authority key, only for a counter above the highest it answered for
    /// that identity. The highest is moved only once the answer is built, so a request refused at any step leaves it as it was.
    fn on_lreq(&mut self, frame: &str, cn: &[u8]) -> R<Value> {
        let authority_seed = self.authority_seed.clone().ok_or("refuse:type")?;
        let view = self.view()?;
        let verdict = v5::judge(&json!({"kind": "lreq", "inner": frame, "rx": {"room_id": hex(&self.room), "incarnation": hex(&self.inc), "members": view.members,
            "self": hex(&self.id), "answered": self.answered}}));
        need(verdict == "accept", &verdict)?;
        let (seq, chk) = (view.seq, hex(&view.chk));
        let lease = v5::build("lease", &json!({"authority_seed": hex(&authority_seed), "room_id": hex(&self.room), "incarnation": hex(&self.inc),
            "req_hash": hex(&v5::sha256(cn)), "seq": u64h(seq), "chk_creator": chk}))?;
        self.answered.insert(hex(&cn[42..74]), hex(&cn[106..114]));
        Ok(json!({"verdict": "accept", "out": [hex(&lease)]}))
    }

    fn on_lease(&mut self, frame: &str, now: Now) -> R<Value> {
        let lease = self.lease.as_mut().ok_or("refuse:not-pending")?;
        let p = lease.pending().ok_or("refuse:not-pending")?;
        let (smono, swall) = lease.sent_at(p).ok_or("refuse:not-pending")?;
        let window = self.params["window"].as_i64().unwrap_or(0);
        let view = self.view.as_ref().ok_or("refuse:not-pending")?;
        let verdict = v5::judge(&json!({"kind": "lease", "inner": frame, "rx": {"room_id": hex(&self.room), "incarnation": hex(&self.inc), "authority": hex(&self.authority),
            "pending": hex(self.reqs.get(&p).ok_or("refuse:not-pending")?), "elapsed": (now.mono - smono).max(now.wall - swall), "deadline": window,
            "chk": hex(&view.chk), "seq": view.seq, "history": view.history.iter().map(|h| hex(h)).collect::<Vec<_>>()}}));
        if verdict == "accept" || verdict == "behind" {
            let same = if verdict == "accept" { "same" } else { "other" };
            lease.step(&json!({"ev": "answer", "for": p, "chk": same, "mono": now.mono, "wall": now.wall}), &self.params)?;
        }
        Ok(json!({"verdict": verdict}))
    }

    // ------------------------------------------------------------ views and join requests seen by a member
    /// A view from the authority that follows the held one. One that leaves this member out ends the session (Removed, terminal).
    fn on_view(&mut self, frame: &str, now: Now) -> R<Value> {
        let view = self.view()?;
        let verdict = v5::judge(&json!({"kind": "view", "inner": frame, "rx": {"room_id": hex(&self.room), "incarnation": hex(&self.inc), "rules_hash": hex(&self.rules),
            "authority": hex(&self.authority), "chk": hex(&view.chk), "seq": view.seq, "self": hex(&self.id)}}));
        if verdict == "removed" {
            self.end();
            return Ok(json!({"verdict": verdict}));
        }
        need(verdict == "accept", &verdict)?;
        let mut out = self.adopt_view(&v5::unwrap(&unhex(frame)?)?)?;
        let (drained, more) = self.drain(now)?;
        out.extend(more);
        out.extend(self.joined(now));
        Ok(json!({"verdict": verdict, "out": out, "drained": drained}))
    }

    /// An announcement of another member's receive keys for a later epoch: they replace the held ones, and the queue is processed again for the
    /// Keys that waited for them. For a member of the held view whose keys are not held yet it gives the first ones, and the current chain is sealed
    /// to it, as for a join request; a join request of that member seen later is stale.
    fn on_announce(&mut self, frame: &str, now: Now) -> R<Value> {
        let peers: serde_json::Map<String, Value> = self.peers.iter().map(|(k, p)| (k.clone(), json!({"e": p.e, "keys": hex(&[&p.x[..], &p.ek].concat())}))).collect();
        let verdict = v5::judge(&json!({"kind": "announce", "inner": frame, "rx": {"room_id": hex(&self.room), "incarnation": hex(&self.inc), "members": self.view()?.members,
            "self": hex(&self.id), "peers": peers}}));
        need(verdict == "accept", &verdict)?;
        let cn = v5::unwrap(&unhex(frame)?)?;
        let mut peer = peer_of(&cn[78..78 + v5::JOIN_KEYS]);
        peer.e = be(&cn[74..78]) as u32;
        let who = hex(&cn[42..74]);
        let mut out = vec![];
        if !self.peers.contains_key(&who) {
            let (chk, tx) = (self.view()?.chk.clone(), self.tx.clone().ok_or("refuse:terminal")?);
            out.push(hex(&self.seal_for(&who, &peer, &chk, &tx)?));
        }
        self.peers.insert(who, peer);
        let (drained, more) = self.drain(now)?;
        out.extend(more);
        Ok(json!({"verdict": verdict, "out": out, "drained": drained}))
    }

    // ------------------------------------------------------------ the queue of frames from a view not yet held, and view requests
    /// A Keys frame with a valid signature and an unknown checkpoint, or a sender epoch later than the one held. `at` is the time it was first
    /// queued, when it is queued again. Only an unknown checkpoint asks for a view; a later sender epoch waits for the sender's announcement.
    fn hold(&mut self, cn: &[u8], frame: &str, from: &str, now: Now, at: Option<Now>, unknown: bool) -> R<Value> {
        let d = hex(&v5::sha256(cn));
        need(!self.queue.iter().any(|h| h.d == d), "duplicate")?;
        self.expire(now);
        if self.queue.iter().filter(|h| h.from == from).count() >= PER_SENDER {
            if let Some(i) = self.queue.iter().position(|h| h.from == from) {
                self.queue.remove(i);
            }
        }
        if self.queue.len() >= QUEUE {
            self.queue.remove(0);
        }
        self.queue.push(Held { d, unknown, frame: frame.to_string(), from: from.to_string(), at: at.unwrap_or(now) });
        let out = if at.is_some() || !unknown { vec![] } else { self.ask(now)? };
        Ok(json!({"verdict": if unknown { "hold:unknown-signed" } else { "hold:no-announce" }, "out": out}))
    }

    fn recovering(&self) -> bool {
        self.queue.iter().any(|h| h.unknown)
    }

    fn expire(&mut self, now: Now) {
        self.queue.retain(|h| since(h.at, now) < HOLD);
        self.transfers.retain(|_, t| since(t.last, now) < TRANSFER_IDLE);
        if !self.recovering() {
            self.asking = None;
        }
    }

    /// A request for the view after the held one, within the bounds on requests per view, their spacing and the distance from the start of the recovery.
    fn ask(&mut self, now: Now) -> R<Vec<String>> {
        let held = self.view()?.seq;
        let seq = held + 1;
        if self.asking.as_ref().map(|a| a.seq) != Some(seq) {
            let base = self.asking.as_ref().map_or(held, |a| a.base);
            self.asking = Some(Ask { seq, count: 0, last: None, base });
        }
        let a = self.asking.as_mut().ok_or("refuse:terminal")?;
        if seq - a.base > BEHIND || a.count >= ASKS || a.last.is_some_and(|l| since(l, now) < GAP) {
            return Ok(vec![]);
        }
        a.count += 1;
        a.last = Some(now);
        let mut inp = self.base();
        inp["from_seed"] = json!(hex(&self.id_seed));
        inp["seq"] = json!(u64h(seq));
        Ok(vec![hex(&v5::build("vreq", &inp)?)])
    }

    /// After an adoption or an announcement: frames past the expiry are dropped, the others are processed in arrival order; those that still cannot
    /// be opened wait with their first time.
    fn drain(&mut self, now: Now) -> R<(Vec<String>, Vec<String>)> {
        self.expire(now);
        let held = std::mem::take(&mut self.queue);
        let mut drained = vec![];
        for h in held {
            let r = v5::unwrap(&unhex(&h.frame)?).and_then(|cn| self.on_key(&cn, &h.frame, now, Some(h.at)));
            drained.push(match r {
                Ok(v) => v["verdict"].as_str().unwrap_or("").to_string(),
                Err(e) => e,
            });
        }
        if !self.recovering() {
            self.asking = None;
            return Ok((drained, vec![]));
        }
        Ok((drained, self.ask(now)?))
    }

    /// A view request: answered with the signed view asked for, at most once per 10 s per requester.
    fn on_vreq(&mut self, frame: &str, now: Now) -> R<Value> {
        let kept: Vec<Value> = self.kept.iter().map(|k| json!({"seq": k.seq, "members": k.members})).collect();
        let verdict = v5::judge(&json!({"kind": "vreq", "inner": frame, "rx": {"room_id": hex(&self.room), "incarnation": hex(&self.inc), "self": hex(&self.id), "kept": kept}}));
        need(verdict == "accept", &verdict)?;
        let cn = v5::unwrap(&unhex(frame)?)?;
        let q = hex(&cn[42..74]);
        if let Some(last) = self.served.get(&q) {
            need(since(*last, now) >= GAP, "refuse:rate")?;
        }
        let seq = be(&cn[74..82]);
        let f = self.kept.iter().find(|k| k.seq == seq).map(|k| k.frame.clone()).ok_or("refuse:not-held")?;
        self.served.insert(q, now);
        Ok(json!({"verdict": verdict, "out": [f]}))
    }

    /// The join request of another member, forwarded by the relay: its receive keys, signed by its identity. Accepted only for an identity in the
    /// held view; the first accepted keys stay, the same keys again are `duplicate`, other keys under the same identity are refused. On acceptance
    /// the member seals its current chain to the newcomer, after its own current announcement. A verified request of an identity not in the held
    /// view waits (4 requests, 30 s by the larger of the two clocks) and is taken again after the next adoption of a view.
    fn on_join(&mut self, frame: &str, now: Now) -> R<Value> {
        let verdict = v5::judge(&json!({"kind": "join", "inner": frame, "rx": {"room_id": hex(&self.room), "incarnation": hex(&self.inc), "seen": [], "answered": []}}));
        need(verdict == "accept", &verdict)?;
        let cn = v5::unwrap(&unhex(frame)?)?;
        let (identity, keys, _) = v5::parse_join(&cn)?;
        let who = hex(&identity);
        let view = self.view()?;
        if !view.members.contains(&who) {
            let d = hex(&v5::sha256(&cn));
            self.waiting.retain(|h| since(h.at, now) < HOLD);
            if !self.waiting.iter().any(|h| h.d == d) {
                if self.waiting.len() >= WAITING {
                    self.waiting.remove(0);
                }
                self.waiting.push(Held { d, unknown: false, frame: frame.to_string(), from: who, at: now });
            }
            return Err("hold:not-member".into());
        }
        need(identity != self.id, "duplicate")?;
        if let Some(p) = self.peers.get(&who) {
            need(p.e == EPOCH, "refuse:stale")?;
            need([&p.x[..], &p.ek].concat() == keys, "refuse:equivocation")?;
            return Err("duplicate".into());
        }
        let (peer, chk, tx) = (peer_of(&keys), view.chk.clone(), self.tx.clone().ok_or("refuse:terminal")?);
        let key = self.seal_for(&who, &peer, &chk, &tx)?;
        self.peers.insert(who, peer);
        let out: Vec<String> = self.announced.iter().cloned().chain([hex(&key)]).collect();
        Ok(json!({"verdict": "accept", "out": out}))
    }

    /// After an adoption: the waiting join requests whose identity the view now names are taken in arrival order; the others wait until they expire.
    fn joined(&mut self, now: Now) -> Vec<String> {
        let mut out = vec![];
        for h in std::mem::take(&mut self.waiting).into_iter().filter(|h| since(h.at, now) < HOLD) {
            if !self.view.as_ref().is_some_and(|v| v.members.contains(&h.from)) {
                self.waiting.push(h);
            } else if let Ok(r) = self.on_join(&h.frame, now) {
                out.extend(r["out"].as_array().into_iter().flatten().filter_map(|f| f.as_str().map(str::to_string)));
            }
        }
        out
    }

    // ------------------------------------------------------------ admission of a joiner
    fn on_approval(&mut self, frame: &str, now: Now) -> R<Value> {
        let j = self.joining.as_ref().ok_or("hold:pending")?;
        let binding = hex(&v5::sha256(&[&self.id[..], &self.keys].concat()));
        let verdict = v5::judge(&json!({"kind": "approval", "inner": frame, "rx": {"room_id": hex(&self.room), "incarnation": hex(&self.inc), "authority": hex(&self.authority),
            "challenge": hex(&j.challenge), "binding": binding}}));
        if verdict != "approval-verified" {
            return Ok(json!({"verdict": verdict}));
        }
        let has_view = j.view.is_some();
        self.joining.as_mut().ok_or("hold:pending")?.approval = Some(frame.to_string());
        if has_view {
            return self.admission(now);
        }
        Ok(json!({"verdict": verdict}))
    }

    fn on_view_pending(&mut self, cn: &[u8], now: Now) -> R<Value> {
        let v = v5::parse_view(cn)?;
        need(v.ver == v5::VER, "refuse:version")?;
        need(v.room == self.room && v.inc == self.inc, "refuse:context")?;
        need(v.auth == self.authority, "refuse:authority")?;
        need(v5::verify_sig(&v.auth, &v.sig, &[&v5::label("cw5view")[..], &cn[1..cn.len() - 64]].concat()), "refuse:signature")?;
        need(v.members.contains(&self.id), "refuse:membership")?;
        let j = self.joining.as_mut().ok_or("hold:pending")?;
        j.view = Some(cn.to_vec());
        if j.approval.is_none() {
            return Ok(json!({"verdict": "pending:approval"}));
        }
        self.admission(now)
    }

    /// Approval and view together. The client leaves `pending` only when the judge of the codec says `admitted`, and only while the lease it
    /// would start (from the send of its join request) has not run out at `now`: past it the client ends as expired, with no frame.
    fn admission(&mut self, now: Now) -> R<Value> {
        let j = self.joining.as_ref().ok_or("hold:pending")?;
        let (approval, view, sent) = (j.approval.clone().ok_or("hold:pending")?, j.view.clone().ok_or("hold:pending")?, j.sent.ok_or("hold:pending")?);
        let verdict = v5::judge(&json!({"kind": "admission", "inner": approval, "view": hex(&view), "rx": {"room_id": hex(&self.room), "incarnation": hex(&self.inc),
            "authority": hex(&self.authority), "challenge": hex(&j.challenge), "identity": hex(&self.id), "keys": hex(&self.keys)}}));
        if verdict != "admitted" {
            self.joining.as_mut().ok_or("hold:pending")?.view = None;
            return Ok(json!({"verdict": verdict}));
        }
        let window = self.params["window"].as_i64().unwrap_or(0);
        if (now.mono - sent.mono).max(now.wall - sent.wall) >= window {
            self.end();
            return Ok(json!({"verdict": "terminal:expired", "out": []}));
        }
        self.adopt(&view)?;
        self.phase = "member";
        self.joining = None;
        self.lease = Some(Lease::start(&json!({"mono": sent.mono, "wall": sent.wall}))?);
        self.new_chain();
        self.announced = Some(self.announcement(self.e, &self.keys)?);
        let mut out = vec![];
        let (me, chk, tx) = (hex(&self.id), self.view()?.chk.clone(), self.tx.clone().ok_or("refuse:terminal")?);
        for m in self.view()?.members.clone() {
            if let Some(peer) = self.peers.get(&m).cloned().filter(|_| m != me) {
                out.push(hex(&self.seal_for(&m, &peer, &chk, &tx)?));
            }
        }
        Ok(json!({"verdict": verdict, "out": out}))
    }

    // ------------------------------------------------------------ keys and records
    /// Order of checks for a Keys frame: version, sender, recipient, epochs, checkpoint, generation, signature, and only then the decapsulation.
    fn on_key(&mut self, cn: &[u8], frame: &str, now: Now, at: Option<Now>) -> R<Value> {
        let k = v5::parse_key(cn)?;
        need(k.ver == v5::VER, "refuse:version")?;
        let from = hex(&k.from);
        let view = self.view()?;
        need(from != hex(&self.id) && view.members.contains(&from) && self.peers.contains_key(&from), "refuse:sender")?;
        let it = k.items.iter().find(|i| i.to == self.id).ok_or("refuse:recipient")?;
        let re = be(&it.re);
        let (x_seed, m_seed) = if re == self.e as u64 {
            (self.x_seed.clone(), self.m_seed.clone())
        } else {
            self.old.iter().find(|o| o.e as u64 == re).map(|o| (o.x_seed.clone(), o.m_seed.clone())).ok_or("refuse:epoch")?
        };
        let held = self.peers[&from].e as u64;
        need(be(&k.se) >= held, "refuse:epoch")?;
        let ahead = be(&k.se) > held;
        let unknown = k.chk != view.chk;
        need(!(unknown && view.history.contains(&k.chk)), "classify:earlier")?;
        need(unknown || be(&k.g) > self.chains.get(&from).map_or(0, |c| c.g as u64), "refuse:stale")?;
        let ctx = v5::ctx_key(&self.room, &self.inc, &self.rules, &k.chk, &k.from, &it.to, &k.se, &it.re, &k.g, &k.n);
        need(v5::verify_sig(&k.from, &it.sig, &[&ctx[..], &it.kct, &it.nonce, &it.ct].concat()), "refuse:signature")?;
        if unknown || ahead {
            return self.hold(cn, frame, &from, now, at, unknown);
        }
        let x_ss = v5::x25519_shared(&x_seed, &self.peers[&from].x)?;
        let m_ss = self.kem.decapsulate(&m_seed, &it.kct)?;
        let pt = v5::open_key_item(&ctx, it, &x_ss, &m_ss).filter(|p| p.len() == 64).ok_or("refuse:aead")?;
        self.chains.insert(from, Chain { g: be(&k.g) as u32, n: be(&k.n) as u32, ck: pt[..32].to_vec(), fk: pt[32..].to_vec() });
        Ok(json!({"verdict": "accept"}))
    }

    /// A record moves its chain only after sender, checkpoint, generation, signature, index and AEAD have all passed. A repeat or a record behind the
    /// index is `duplicate`; skipping ahead by more than SKIP records is refused; the skipped records are lost.
    fn on_record(&mut self, cn: &[u8], now: Now) -> R<Value> {
        let r = v5::parse_record(cn)?;
        need(r.ver == v5::VER, "refuse:version")?;
        let from = hex(&r.from);
        let view = self.view()?;
        need(from != hex(&self.id) && view.members.contains(&from), "refuse:sender")?;
        if r.chk != view.chk {
            return Err(if view.history.contains(&r.chk) { "classify:earlier" } else { "hold:unknown-no-signal" }.to_string());
        }
        let g = be(&r.g) as u32;
        let (ck0, n0) = match self.chains.get(&from) {
            None => return Err("hold:no-chain".into()),
            Some(c) if g < c.g => return Err("refuse:stale".into()),
            Some(c) if g > c.g => return Err("hold:no-chain".into()),
            Some(c) => (c.ck.clone(), c.n),
        };
        let members: Vec<Vec<u8>> = view.members.iter().map(|m| unhex(m)).collect::<R<_>>()?;
        let ctx = v5::ctx_rec(&self.room, &self.inc, &self.rules, &r.chk, &v5::scope_of(&members), &r.from, &r.g, &r.n);
        need(v5::verify_sig(&r.from, &r.sig, &[&ctx[..], &r.nonce, &r.ct].concat()), "refuse:signature")?;
        let idx = be(&r.n) as u32;
        need(idx >= n0, "duplicate")?;
        need(idx - n0 <= SKIP, "refuse:gap")?;
        let mut ck = ck0;
        for _ in n0..idx {
            ck = v5::hmac256(&ck, 2)?;
        }
        let body = v5::open_record(&ck, &r, &ctx).ok_or("refuse:aead")?;
        let c = self.chains.get_mut(&from).ok_or("hold:no-chain")?;
        c.ck = v5::hmac256(&ck, 2)?;
        c.n = idx + 1;
        // The chain has moved: a payload refused from here on still uses up its index.
        let p = v5::parse_payload(v5::record_payload(&body)?)?;
        let mut out = json!({"verdict": "accept", "payload": p});
        self.transfers.retain(|_, t| since(t.last, now) < TRANSFER_IDLE);
        match p["kind"].as_str() {
            Some("file" | "voice") => {
                // The bounds are checked before anything is kept for the transfer.
                need(self.transfers.len() < TRANSFERS && self.transfers.keys().filter(|k| k.0 == from).count() < TRANSFERS_PER_SENDER, "refuse:busy")?;
                let t = Transfer { last: now, ann: p.clone(), size: p["size"].as_u64().unwrap_or(0), count: p["count"].as_u64().unwrap_or(0),
                                   sha: unhex(p["sha256"].as_str().unwrap_or(""))?, parts: BTreeMap::new(), got: 0 };
                self.transfers.insert((from, g, idx), t);
            }
            Some("chunk") => {
                if let Some((ann, data)) = self.on_chunk(&from, g, &p, now)? {
                    out["complete"] = json!({"g": p["ann_g"], "n": p["ann_n"], "announcement": ann, "data": hex(&data)});
                }
            }
            _ => {}
        }
        Ok(out)
    }

    /// A chunk counts only for an announcement of the same sender and generation in the current view (the record has the view's checkpoint and
    /// a transfer does not outlive its view), at an index it has not had, with the length its index requires. The content is returned once,
    /// when the last chunk is in and the digest is the announced one; the transfer then ends.
    fn on_chunk(&mut self, from: &str, g: u32, p: &Value, now: Now) -> R<Option<(Value, Vec<u8>)>> {
        let (ag, an, i) = (p["ann_g"].as_u64().unwrap_or(0), p["ann_n"].as_u64().unwrap_or(0), p["index"].as_u64().unwrap_or(0));
        let data = unhex(p["data"].as_str().unwrap_or(""))?;
        need(ag == g as u64, "refuse:chunk")?;
        let key = (from.to_string(), g, an as u32);
        let t = self.transfers.get_mut(&key).ok_or("refuse:chunk")?;
        need(i < t.count && !t.parts.contains_key(&i), "refuse:chunk")?;
        let want = if i + 1 == t.count { t.size - (t.count - 1) * v5::CHUNK as u64 } else { v5::CHUNK as u64 };
        need(data.len() as u64 == want, "refuse:chunk")?;
        t.got += want;
        t.last = now;
        t.parts.insert(i, data);
        if (t.parts.len() as u64) < t.count {
            return Ok(None);
        }
        let t = self.transfers.remove(&key).ok_or("refuse:chunk")?;
        let all: Vec<u8> = t.parts.into_values().flatten().collect();
        need(v5::sha256(&all) == t.sha, "refuse:digest")?;
        Ok(Some((t.ann, all)))
    }

    /// A record carrying `payload_hex`, which must parse as a payload.
    pub fn send(&mut self, payload_hex: &str, now: Now) -> Value {
        self.send_payload(payload_hex, now, true)
    }

    /// A record carrying any bytes as its payload, to show what a receiver does with a payload that does not parse. For tests only.
    #[cfg(feature = "testing")]
    pub fn send_unchecked_for_test(&mut self, payload_hex: &str, now: Now) -> Value {
        self.send_payload(payload_hex, now, false)
    }

    fn send_payload(&mut self, text_hex: &str, now: Now, check: bool) -> Value {
        if self.phase == "pending" {
            return json!({"verdict": "refuse:pending"});
        }
        let (out, status) = match self.clock(now) {
            Ok((out, r)) => (out, r.map(|r| r["status"].as_str().unwrap_or("").to_string())),
            Err(e) => return json!({"verdict": e}),
        };
        let refuse = |v: &str| json!({"verdict": v, "out": out});
        if self.phase == "terminal" {
            return refuse("refuse:terminal");
        }
        if status.is_some_and(|s| s != "active") {
            return refuse("refuse:lease");
        }
        let Ok(text) = unhex(text_hex) else { return refuse("refuse:malformed") };
        if text.len() > BODY - 2 {
            return refuse("refuse:length");
        }
        if check && v5::parse_payload(&text).is_err() {
            return refuse("refuse:payload");
        }
        let Some(tx) = self.tx.as_ref() else { return refuse("refuse:terminal") };
        if tx.n >= MAX_N {
            return refuse("refuse:exhausted");
        }
        let Ok(view) = self.view() else { return refuse("refuse:pending") };
        let (chk, members) = (hex(&view.chk), view.members.clone());
        let (g, n, ck) = (tx.g, tx.n, tx.ck.clone());
        let nonce = (self.rand)(12);
        let mut inp = self.base();
        for (k, v) in [("from_seed", json!(hex(&self.id_seed))), ("chk", json!(chk)), ("g", json!(u32h(g))), ("n", json!(u32h(n))), ("ck", json!(hex(&ck))), ("nonce", json!(hex(&nonce))),
            ("members", json!(members)), ("payload", json!(text_hex))] {
            inp[k] = v;
        }
        let frame = match v5::build("record", &inp) {
            Ok(f) => f,
            Err(e) => return refuse(&e),
        };
        let next = match v5::hmac256(&ck, 2) {
            Ok(c) => c,
            Err(e) => return refuse(&e),
        };
        if let Some(tx) = self.tx.as_mut() {
            tx.ck = next;
            tx.n += 1;
        }
        json!({"verdict": "accept", "frame": hex(&frame), "out": out})
    }

    /// New receive keys for the next epoch and their announcement, signed by the member. The keys of the 4 latest epochs stay, so Keys items sealed
    /// to them before the announcement arrived still open.
    pub fn rotate(&mut self, now: Now) -> Value {
        if self.phase == "pending" {
            return json!({"verdict": "refuse:pending"});
        }
        let mut out = vec![];
        match self.try_rotate(now, &mut out) {
            Ok(()) => json!({"verdict": "accept", "out": out}),
            Err(e) => json!({"verdict": e, "out": out}),
        }
    }

    fn try_rotate(&mut self, now: Now, out: &mut Vec<String>) -> R<()> {
        out.extend(self.clock(now)?.0);
        need(self.phase != "terminal", "refuse:terminal")?;
        if self.e == u32::MAX {
            self.end();
            return Err("terminal:exhausted".into());
        }
        let (x_seed, m_seed, keys) = Session::receive_keys(&mut self.rand, self.kem.as_ref())?;
        let frame = self.announcement(self.e + 1, &keys)?;
        let x_old = std::mem::replace(&mut self.x_seed, x_seed);
        let m_old = std::mem::replace(&mut self.m_seed, m_seed);
        self.old.insert(0, Epoch { e: self.e, x_seed: x_old, m_seed: m_old });
        self.old.truncate(EPOCHS - 1);
        self.keys = keys;
        self.e += 1;
        out.push(frame.clone());
        self.announced = Some(frame);
        Ok(())
    }

    #[cfg(feature = "testing")]
    pub fn set_epoch(&mut self, e: u32) {
        self.e = e;
    }

    pub fn receive(&mut self, frame: &str, now: Now) -> Value {
        let mut out: Vec<String> = vec![];
        match self.try_receive(frame, now, &mut out) {
            Ok(mut r) => {
                let own: Vec<String> = r["out"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default();
                r["out"] = json!([out, own].concat());
                r
            }
            Err(e) => json!({"verdict": e, "out": out}),
        }
    }

    fn try_receive(&mut self, frame: &str, now: Now, out: &mut Vec<String>) -> R<Value> {
        let cn = v5::unwrap(&unhex(frame)?);
        if self.phase == "pending" {
            let cn = cn?;
            return match cn.first() {
                Some(&v5::T_CLOSE) => self.on_close(frame),
                Some(&T_APPR) => self.on_approval(frame, now),
                Some(&T_VIEW) => self.on_view_pending(&cn, now),
                _ => Ok(json!({"verdict": "hold:pending"})),
            };
        }
        out.extend(self.clock(now)?.0);
        need(self.phase != "terminal", "refuse:terminal")?;
        let cn = cn?;
        match cn.first() {
            Some(&v5::T_CLOSE) => self.on_close(frame),
            Some(&T_KEY) => self.on_key(&cn, frame, now, None),
            Some(&T_REC) => self.on_record(&cn, now),
            Some(&T_LREQ) => self.on_lreq(frame, &cn),
            Some(&T_LEASE) => self.on_lease(frame, now),
            Some(&T_VIEW) => self.on_view(frame, now),
            Some(&v5::T_VREQ) => self.on_vreq(frame, now),
            Some(&v5::T_ANNOUNCE) => self.on_announce(frame, now),
            Some(&v5::T_JOIN) => self.on_join(frame, now),
            _ => Ok(json!({"verdict": "refuse:unsupported"})),
        }
    }

    /// What a client needs around the session: its identity, its phase, the members of the adopted view, and the frame keys of its own chain and of
    /// each peer's chain it holds (the keys of the outer sender class).
    pub fn id(&self) -> &[u8] {
        &self.id
    }

    pub fn phase(&self) -> &'static str {
        self.phase
    }

    pub fn members(&self) -> Vec<String> {
        self.view.as_ref().map(|v| v.members.clone()).unwrap_or_default()
    }

    /// Whether this member holds the receive keys of every other member of its view.
    pub fn holds_all_keys(&self) -> bool {
        let me = hex(&self.id);
        self.view.as_ref().is_some_and(|v| v.members.iter().all(|m| *m == me || self.peers.contains_key(m)))
    }

    /// The lease deadline, in seconds of the monotonic reading.
    pub fn deadline(&self) -> Option<i64> {
        self.lease.as_ref().map(|l| l.deadline(self.params["window"].as_i64().unwrap_or(0)))
    }

    /// The reading `(mono, wall)` at the send of the last accepted lease request, and the deadline it sets.
    pub fn lease_clock(&self) -> Option<(i64, i64, i64)> {
        let l = self.lease.as_ref()?;
        let (mono, wall) = l.accepted();
        Some((mono, wall, l.deadline(self.params["window"].as_i64().unwrap_or(0))))
    }

    /// Whether the lease deadline has passed at `now`, by the larger of the two readings since the send of the last accepted request. It reads
    /// and changes nothing: the next call that carries a reading ends the session.
    pub fn past_deadline(&self, now: Now) -> bool {
        let window = self.params["window"].as_i64().unwrap_or(0);
        self.lease.as_ref().is_some_and(|l| {
            let (mono, wall) = l.accepted();
            (now.mono - mono).max(now.wall - wall) >= window
        })
    }

    /// The generation of this member's own chain, and the sequence number of the view it holds.
    pub fn own_generation(&self) -> Option<u32> {
        self.tx.as_ref().map(|c| c.g)
    }

    /// The position `(g, n)` the next record of this member's chain takes.
    pub fn own_position(&self) -> Option<(u32, u32)> {
        self.tx.as_ref().map(|c| (c.g, c.n))
    }

    pub fn view_seq(&self) -> Option<u64> {
        self.view.as_ref().map(|v| v.seq)
    }

    /// The checkpoint of the view this member holds.
    pub fn view_chk(&self) -> Option<&[u8]> {
        self.view.as_ref().map(|v| &v.chk[..])
    }

    pub fn own_frame_key(&self) -> Option<&[u8]> {
        self.tx.as_ref().map(|c| &c.fk[..])
    }

    pub fn peer_frame_keys(&self) -> Vec<&[u8]> {
        self.chains.values().map(|c| &c.fk[..]).collect()
    }

    pub fn state(&self) -> Value {
        let chain = |c: &Chain| json!({"g": c.g, "n": c.n, "ck": hex(&v5::sha256(&c.ck))});
        let chains: serde_json::Map<String, Value> = self.chains.iter().map(|(k, c)| (k.clone(), chain(c))).collect();
        let transfers: Vec<Value> = self.transfers.iter().map(|((f, g, n), t)| json!({"from": f, "g": g, "n": n, "got": t.got, "chunks": t.parts.len(), "last": t.last.mono})).collect();
        let window = self.params["window"].as_i64().unwrap_or(0);
        let epochs: Vec<u32> = std::iter::once(self.e).chain(self.old.iter().map(|o| o.e)).collect();
        json!({"phase": self.phase, "view": self.view.as_ref().map(|v| json!({"seq": v.seq, "chk": hex(&v.chk)})), "members": self.view.as_ref().map_or(0, |v| v.members.len()),
               "send": self.tx.as_ref().map(chain), "chains": chains, "transfers": transfers,
               "lease": self.lease.as_ref().map(|l| json!({"status": l.status(), "deadline": l.deadline(window), "pending": l.pending()})), "answered": self.answered,
               "queue": self.queue.iter().map(|h| h.d.clone()).collect::<Vec<_>>(), "waiting": self.waiting.iter().map(|h| h.d.clone()).collect::<Vec<_>>(),
               "peers": self.peers.iter().map(|(k, p)| (k.clone(), json!({"e": p.e, "keys": hex(&v5::sha256(&[&p.x[..], &p.ek].concat()))}))).collect::<serde_json::Map<String, Value>>(),
               "joins": self.joining.as_ref().map(|j| j.sends),
               "held": self.joining.as_ref().map(|j| json!({"approval": j.approval.is_some(), "view": j.view.as_ref().and_then(|v| v5::parse_view(v).ok()).map(|v| v.seq)})),
               "epochs": epochs, "asking": self.asking.as_ref().map(|a| json!({"seq": a.seq, "count": a.count}))})
    }
}

/// One load of the client: the joiners it may create. The count is not kept across a reload; the bound on loads is an operating premise.
#[derive(Default)]
pub struct Load {
    identities: u32,
}

impl Load {
    pub fn joiner(&mut self, rand: Box<dyn FnMut(usize) -> Vec<u8>>, kem: Box<dyn Kem>, params: Value, invite: &Value) -> R<Session> {
        need(self.identities < IDENTITIES, "refuse:budget")?;
        let s = Session::joiner(rand, kem, params, invite)?;
        self.identities += 1;
        Ok(s)
    }
}
