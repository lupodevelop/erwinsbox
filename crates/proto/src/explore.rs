//! State exploration for the protocol.
//!
//! Drives the real `Session` code. B is the receiver under observation, A its peer, C a third
//! member. The adversary holds every key of A, B and C (G2 has no freshness condition), so besides
//! replaying and reordering honest frames it builds cryptographically valid frames with arbitrary
//! fields: identity, e, se, re, g, n, s. Only B's real guards decide what is accepted.
//!
//! After every step, on B's real state, for peer A:
//! - e, g and hb as stored by B never decrease while A is a peer;
//! - the chain position (g, n) never decreases in lexicographic order;
//! - B delivers each (A, g, n) at most once (each message body names its frame's g and n);
//! - once B has retired A, A is never a peer of B again;
//! - B never panics.
//!
//! Bounds: one receiver, one observed peer, one third identity; exhaustive sequences up to
//! G2_DEPTH (default 3) over a reduced alphabet with values relative to B's view; random walks
//! (G2_RUNS walks of G2_STEPS steps, seed G2_SEED) over full domains including 0, u32::MAX - 1,
//! u32::MAX, the MAX_SKIP edge and the OLD_KEYS window. Not covered: other sessions of B,
//! members that never saw the departure (P05b), convergence (P10).
use super::*;
use std::fmt;
use std::panic::{catch_unwind, AssertUnwindSafe};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Who {
    A,
    C,
    B,
}

/// A value relative to B's current view of A (saturating), or an absolute edge.
#[derive(Clone, Copy, Debug)]
enum V {
    Rel(i64),
    Abs(u32),
}

#[derive(Clone, Copy, Debug)]
enum Act {
    ASend,
    ARotate,
    ATick,
    BRotate,
    BExpire,
    /// Deliver a frame offered to B: index from the newest (0) backwards, so replays included.
    DeliverB(usize),
    DeliverAAll,
    Hello(Who, V),
    Rekey(Who, V),
    /// se, g, n, re (re relative to B's own epoch).
    Keys(Who, V, V, V, V),
    /// g, n, which known chain (modulo their number).
    Msg(Who, V, V, usize),
    /// Labelled (g, n) but encrypted with the key at (kg, kn) of a chain the adversary knows.
    MsgKey(Who, V, V, V, V),
    Hb(Who, V, V, V),
    Bye(Who),
}

/// A G2 violation: a stable violation kind and the
/// details of this occurrence. Kinds: reset (B lost A's state during the honest join),
/// readmitted, e-decreased, g-decreased, chain-decreased, hb-decreased, duplicate, and panic
/// (a panic caught inside B's Session::handle or Session::tick).
#[derive(Debug)]
pub struct Violation(&'static str, String);

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "[{}]: {}", self.0, self.1)
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
struct View {
    e: u32,
    g: u32,
    n: u32,
    hb: u32,
}

struct World {
    a: Session,
    b: Session,
    c: Session,
    to_b: Vec<Vec<u8>>,
    to_a: Vec<Vec<u8>>,
    /// X25519 secrets the adversary holds, by public key (honest epochs of A, B, C and forged ones).
    dh: Vec<([u8; 32], StaticSecret)>,
    /// Chains the adversary knows: (sender id, g, chain key at index n0, n0).
    chains: Vec<(Id, u32, [u8; 32], u32)>,
    /// Frame keys the adversary delivered in forged Keys items, oldest first.
    fks: Vec<[u8; 32]>,
    now: u64,
    uid: u64,
    prev: Option<View>,
    retired: bool,
    delivered: HashSet<(u32, u32)>,
    steps: u64,
    cov: Cov,
}

/// How often B's real state actually moved, so that "no violation" is not vacuous.
#[derive(Default, Debug, Clone, Copy)]
pub struct Cov {
    e_up: u64,
    g_up: u64,
    n_up: u64,
    hb_up: u64,
    delivered: u64,
    retired: u64,
    forged_keys_accepted: u64,
    forged_msgs_delivered: u64,
}

impl Cov {
    fn add(&mut self, o: Cov) {
        self.e_up += o.e_up;
        self.g_up += o.g_up;
        self.n_up += o.n_up;
        self.hb_up += o.hb_up;
        self.delivered += o.delivered;
        self.retired += o.retired;
        self.forged_keys_accepted += o.forged_keys_accepted;
        self.forged_msgs_delivered += o.forged_msgs_delivered;
    }
}

fn pump(s: [&mut Session; 3], mut q: Vec<(usize, Vec<u8>)>) {
    while let Some((from, f)) = q.pop() {
        for i in 0..3 {
            if i != from {
                let (out, _) = s[i].handle(&f, 0);
                q.extend(out.into_iter().map(|o| (i, o)));
            }
        }
    }
}

impl World {
    fn new() -> Self {
        let secret = new_secret();
        let (mut a, mut b, mut c) =
            (Session::new(&secret, "", "A", 0), Session::new(&secret, "", "B", 0), Session::new(&secret, "", "C", 0));
        // A and C announce; B answers both with its reply hello, as a member that joined first would.
        for i in [0, 2] {
            let h = [&a, &b, &c][i].hello(false).unwrap();
            pump([&mut a, &mut b, &mut c], vec![(i, h)]);
        }
        // With the real guards B holds A's chain here; losing it means B's stored state of A was
        // reset by a hello during the honest join.
        if !(b.peers.contains_key(&a.id) && b.peers[&a.id].ck.is_some()) {
            panic!("G2 violation [reset]: B's stored state of A was reset during the honest join (chain lost)\njoin of a new world");
        }
        let mut w = World { a, b, c, to_b: vec![], to_a: vec![], dh: vec![], chains: vec![], fks: vec![], now: 0, uid: 0, prev: None, retired: false, delivered: HashSet::new(), steps: 0, cov: Cov::default() };
        w.learn();
        w.prev = w.view();
        w
    }

    /// The adversary copies every key the three sessions hold now.
    fn learn(&mut self) {
        for s in [&self.a, &self.b, &self.c] {
            for k in std::iter::once(&s.keys).chain(s.old.iter()) {
                let p = PublicKey::from(&k.dh).to_bytes();
                if !self.dh.iter().any(|(q, _)| *q == p) {
                    self.dh.push((p, k.dh.clone()));
                }
            }
            if !self.chains.iter().any(|c| c.0 == s.id && c.1 == s.g && c.3 == s.n) {
                self.chains.push((s.id, s.g, *s.ck, s.n));
            }
        }
    }

    fn view(&self) -> Option<View> {
        self.b.peers.get(&self.a.id).map(|p| View { e: p.e, g: p.g, n: p.n, hb: p.hb })
    }

    fn signer(&self, w: Who) -> &Session {
        match w {
            Who::A => &self.a,
            Who::B => &self.b,
            Who::C => &self.c,
        }
    }

    fn val(&self, v: V, base: u32) -> u32 {
        match v {
            V::Rel(d) => (base as i64 + d).clamp(0, u32::MAX as i64) as u32,
            V::Abs(x) => x,
        }
    }

    /// Base values for relative fields: B's stored view of the signer, else zeros.
    fn base(&self, w: Who) -> View {
        let id = self.signer(w).id;
        self.b.peers.get(&id).map(|p| View { e: p.e, g: p.g, n: p.n, hb: p.hb }).unwrap_or(View { e: 0, g: 0, n: 0, hb: 0 })
    }

    fn forge_announce(&mut self, w: Who, e: u32, hello: bool) -> Vec<u8> {
        let k = EpochKeys::new();
        let (dh, kem) = k.public();
        self.dh.push((dh, k.dh.clone()));
        let s = self.signer(w);
        let m = if hello {
            let nick = "x".to_string();
            let sig = s.sign(&cat(&[b"cw4hello", &s.room_id, &be(e), &dh, &kem, nick.as_bytes()]));
            Inner::Hello { id: b64(&s.id), dh: b64(&dh), kem: b64(&kem), e, nick, reply: true, sig }
        } else {
            let sig = s.sign(&cat(&[b"cw4rekey", &s.room_id, &s.id, &be(e), &dh, &kem]));
            Inner::Rekey { from: b64(&s.id), dh: b64(&dh), kem: b64(&kem), e, sig }
        };
        s.frame(&m).unwrap()
    }

    /// A Keys item to B, valid whenever B's stored dh for the signer and B's key at re exist.
    fn forge_keys(&mut self, w: Who, se: u32, g: u32, n: u32, re: u32) -> Vec<u8> {
        let s = self.signer(w);
        let their = self.b.peers.get(&s.id).map(|p| p.dh).unwrap_or(PublicKey::from(&s.keys.dh).to_bytes());
        let mine = self.b.keys_at(re).unwrap_or(&self.b.keys).public();
        let sec = self.dh.iter().find(|(p, _)| *p == their).map(|(_, k)| k.clone()).unwrap_or(StaticSecret::random_from_rng(OsRng));
        let x = Zeroizing::new(*sec.diffie_hellman(&PublicKey::from(mine.0)).as_bytes());
        let (_, ek) = parse_ek(&b64(&mine.1)).expect("B's own ek");
        let (kct, ss) = ek.encapsulate();
        let ss = <[u8; 32]>::from(ss);
        let k = s.hybrid(&x, &ss, &kct);
        let (ck, fk) = (rand::<32>(), rand::<32>());
        let (nonce, ct) = seal(&k, &s.key_ad(&s.id, &self.b.id, se, re, g, n), &cat(&[&ck, &fk]));
        let item = KeyItem { to: b64(&self.b.id), re, kct: b64(&kct), nonce: b64(&nonce), ct: b64(&ct) };
        let f = s.frame(&Inner::Keys { from: b64(&s.id), se, g, n, items: vec![item] }).unwrap();
        self.chains.push((s.id, g, ck, n));
        self.fks.push(fk);
        f
    }

    /// A message labelled (g, n), encrypted with the key at index kn of a chain kg the adversary
    /// knows for the signer (a random key if it knows none).
    fn forge_msg(&mut self, w: Who, g: u32, n: u32, kg: u32, kn: u32, pick: usize) -> Vec<u8> {
        self.uid += 1;
        let s = self.signer(w);
        let known: Vec<_> = self.chains.iter().filter(|c| c.0 == s.id && c.1 == kg && c.3 <= kn && kn - c.3 <= 3 * MAX_SKIP).collect();
        let ck = Zeroizing::new(match known.get(pick % known.len().max(1)) {
            Some(c) => {
                let mut k = Zeroizing::new(c.2);
                for _ in c.3..kn {
                    k = hmac(&k, 2);
                }
                *k
            }
            None => rand(),
        });
        let j = serde_json::to_vec(&Body { text: Some(format!("{g}:{n}:{}", self.uid)), ..Body::default() }).unwrap();
        let mut pt = vec![0u8; BODY];
        pt[..4].copy_from_slice(&(j.len() as u32).to_be_bytes());
        pt[4..4 + j.len()].copy_from_slice(&j);
        let (nonce, ct) = seal(&hmac(&ck, 1), &cat(&[b"cw4msg", &s.id, &be(g), &be(n)]), &pt);
        let sig = s.sign(&cat(&[b"cw4msg", &s.room_id, &s.id, &be(g), &be(n), &nonce, &ct]));
        s.frame(&Inner::Msg { from: b64(&s.id), g, n, nonce: b64(&nonce), ct: b64(&ct), sig }).unwrap()
    }

    fn forge_hb(&self, w: Who, sv: u32, g: u32, n: u32) -> Vec<u8> {
        let s = self.signer(w);
        let sig = s.sign(&cat(&[b"cw4hb", &s.room_id, &s.id, &be(sv), &be(g), &be(n)]));
        s.frame(&Inner::Hb { from: b64(&s.id), s: sv, g, n, sig }).unwrap()
    }

    fn forge_bye(&self, w: Who) -> Vec<u8> {
        let s = self.signer(w);
        let sig = s.sign(&cat(&[b"cw4bye", &s.room_id, &s.id]));
        s.frame(&Inner::Bye { from: b64(&s.id), sig }).unwrap()
    }

    fn b_handle(&mut self, f: &[u8]) -> Result<(), Violation> {
        let now = self.now;
        let b = &mut self.b;
        let (out, ev) = catch_unwind(AssertUnwindSafe(|| b.handle(f, now))).map_err(|_| Violation("panic", "B panicked in handle".into()))?;
        self.to_a.extend(out);
        self.observe(ev)
    }

    fn step(&mut self, act: Act) -> Result<(), Violation> {
        self.steps += 1;
        match act {
            Act::ASend => {
                self.uid += 1;
                let t = format!("{}:{}:h{}", self.a.g, self.a.n, self.uid);
                if let Ok(f) = self.a.send(&t, 0, false) {
                    self.to_b.extend(f);
                }
            }
            Act::ARotate => {
                let f = self.a.rotate();
                self.to_b.extend(f);
            }
            Act::ATick => {
                self.now += 2_000;
                let (f, _) = self.a.tick(self.now);
                self.to_b.extend(f);
            }
            Act::BRotate => {
                let f = self.b.rotate();
                self.to_a.extend(f);
            }
            Act::BExpire => {
                self.now += EXPIRE_MS + 1;
                let now = self.now;
                let b = &mut self.b;
                let (out, ev) = catch_unwind(AssertUnwindSafe(|| b.tick(now))).map_err(|_| Violation("panic", "B panicked in tick".into()))?;
                self.to_a.extend(out);
                self.observe(ev)?;
            }
            Act::DeliverB(k) => {
                if let Some(f) = self.to_b.len().checked_sub(1 + k).map(|i| self.to_b[i].clone()) {
                    self.b_handle(&f)?;
                }
            }
            Act::DeliverAAll => {
                for f in std::mem::take(&mut self.to_a) {
                    let (out, _) = self.a.handle(&f, self.now);
                    self.to_b.extend(out);
                }
            }
            Act::Hello(w, e) => {
                let e = self.val(e, self.base(w).e);
                let f = self.forge_announce(w, e, true);
                self.b_handle(&f)?;
            }
            Act::Rekey(w, e) => {
                let e = self.val(e, self.base(w).e);
                let f = self.forge_announce(w, e, false);
                self.b_handle(&f)?;
            }
            Act::Keys(w, se, g, n, re) => {
                let v = self.base(w);
                let (se, g, n, re) = (self.val(se, v.e), self.val(g, v.g), self.val(n, v.n), self.val(re, self.b.e));
                let f = self.forge_keys(w, se, g, n, re);
                let before = self.b.peers.get(&self.signer(w).id).map(|p| p.fks.first().map(|k| **k));
                self.b_handle(&f)?;
                let after = self.b.peers.get(&self.signer(w).id).map(|p| p.fks.first().map(|k| **k));
                self.cov.forged_keys_accepted += (after.is_some() && after != before) as u64;
            }
            Act::Msg(w, g, n, pick) => {
                let v = self.base(w);
                let (g, n) = (self.val(g, v.g), self.val(n, v.n));
                let f = self.forge_msg(w, g, n, g, n, pick);
                self.to_b.push(f.clone());
                let before = self.cov.delivered;
                self.b_handle(&f)?;
                self.cov.forged_msgs_delivered += self.cov.delivered - before;
            }
            Act::MsgKey(w, g, n, kg, kn) => {
                let v = self.base(w);
                let (g, n, kg, kn) = (self.val(g, v.g), self.val(n, v.n), self.val(kg, v.g), self.val(kn, v.n));
                let f = self.forge_msg(w, g, n, kg, kn, 0);
                self.to_b.push(f.clone());
                let before = self.cov.delivered;
                self.b_handle(&f)?;
                self.cov.forged_msgs_delivered += self.cov.delivered - before;
            }
            Act::Hb(w, s, g, n) => {
                let v = self.base(w);
                let f = self.forge_hb(w, self.val(s, v.hb), self.val(g, v.g), self.val(n, v.n));
                self.b_handle(&f)?;
            }
            Act::Bye(w) => {
                let f = self.forge_bye(w);
                self.b_handle(&f)?;
            }
        }
        self.learn();
        self.check()
    }

    fn observe(&mut self, ev: Vec<Event>) -> Result<(), Violation> {
        let fa = fingerprint(&self.a.id);
        for e in ev {
            if let Event::Msg { fp, text, .. } = e {
                if fp != fa {
                    continue;
                }
                let mut it = text.split(':').map(|x| x.parse::<u32>().ok());
                let (Some(Some(g)), Some(Some(n))) = (it.next(), it.next()) else { continue };
                if !self.delivered.insert((g, n)) {
                    return Err(Violation("duplicate", format!("delivered (A, g={g}, n={n}) twice")));
                }
                self.cov.delivered += 1;
            }
        }
        Ok(())
    }

    fn check(&mut self) -> Result<(), Violation> {
        if self.b.retired.contains(&self.a.id) && !self.retired {
            self.retired = true;
            self.cov.retired += 1;
        }
        let v = self.view();
        if self.retired && v.is_some() {
            return Err(Violation("readmitted", "A readmitted by B after B retired it".into()));
        }
        if let (Some(p), Some(v)) = (self.prev, v) {
            self.cov.e_up += (v.e > p.e) as u64;
            self.cov.g_up += (v.g > p.g) as u64;
            self.cov.n_up += ((v.g, v.n) > (p.g, p.n)) as u64;
            self.cov.hb_up += (v.hb > p.hb) as u64;
            if v.e < p.e {
                return Err(Violation("e-decreased", format!("stored e decreased {} -> {}", p.e, v.e)));
            }
            if v.g < p.g {
                return Err(Violation("g-decreased", format!("stored g decreased {} -> {}", p.g, v.g)));
            }
            if (v.g, v.n) < (p.g, p.n) {
                return Err(Violation("chain-decreased", format!("chain position decreased ({}, {}) -> ({}, {})", p.g, p.n, v.g, v.n)));
            }
            if v.hb < p.hb {
                return Err(Violation("hb-decreased", format!("stored hb decreased {} -> {}", p.hb, v.hb)));
            }
        }
        self.prev = v;
        Ok(())
    }
}

/// Reduced alphabet for the exhaustive phase: values relative to B's view.
fn small_alphabet() -> Vec<Act> {
    use Act::*;
    use V::Rel;
    let mut v = vec![ASend, ARotate, ATick, BRotate, BExpire, DeliverB(0), DeliverB(1), DeliverB(3), DeliverAAll, Hello(Who::A, Rel(0)), Bye(Who::A)];
    for d in [-1, 0, 1] {
        v.push(Rekey(Who::A, Rel(d)));
        v.push(Hb(Who::A, Rel(d), Rel(0), Rel(0)));
        v.push(Msg(Who::A, Rel(0), Rel(d), 0));
    }
    v.push(Msg(Who::A, Rel(-1), Rel(0), 0));
    // B's current key under an older label: an older index, an older generation.
    v.push(MsgKey(Who::A, Rel(0), Rel(-1), Rel(0), Rel(0)));
    v.push(MsgKey(Who::A, Rel(-1), Rel(0), Rel(0), Rel(0)));
    for se in [0, 1] {
        for g in [-1, 0, 1] {
            for n in [-1, 0] {
                v.push(Keys(Who::A, Rel(se), Rel(g), Rel(n), Rel(0)));
            }
        }
    }
    v
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[(self.next() % xs.len() as u64) as usize]
    }
}

/// Full domains for random walks, edges included.
fn random_act(r: &mut Rng) -> Act {
    use V::*;
    let who = r.pick(&[Who::A, Who::A, Who::A, Who::C, Who::B]);
    let small = [Rel(-2), Rel(-1), Rel(0), Rel(1), Rel(2), Abs(0)];
    let edge = [Rel(-1), Rel(0), Rel(1), Abs(0), Abs(u32::MAX - 1), Abs(u32::MAX)];
    let n = [Rel(-1), Rel(0), Rel(1), Rel(MAX_SKIP as i64), Rel(MAX_SKIP as i64 + 1), Abs(0), Abs(u32::MAX - 1), Abs(u32::MAX)];
    let re = [Rel(0), Rel(-1), Rel(-(OLD_KEYS as i64)), Rel(-(OLD_KEYS as i64) - 1), Rel(1)];
    match r.next() % 16 {
        0 => Act::ASend,
        1 => Act::ARotate,
        2 => Act::ATick,
        3 => Act::BRotate,
        4 => Act::BExpire,
        5 | 6 | 7 => Act::DeliverB((r.next() % 8) as usize),
        8 => Act::DeliverAAll,
        9 => Act::Hello(who, r.pick(&small)),
        10 => Act::Rekey(who, r.pick(&edge)),
        11 | 12 => Act::Keys(who, r.pick(&small), r.pick(&edge), r.pick(&n), r.pick(&re)),
        13 => Act::Msg(who, r.pick(&small), r.pick(&n), (r.next() % 4) as usize),
        14 => Act::MsgKey(who, r.pick(&small), r.pick(&n), r.pick(&small), r.pick(&n)),
        _ => {
            if r.next() % 4 == 0 {
                Act::Bye(who)
            } else {
                Act::Hb(who, r.pick(&edge), r.pick(&small), r.pick(&n))
            }
        }
    }
}

/// A bound from the environment: the default when unset, a panic (not a violation) when set but
/// not a u64, so a malformed value can never fall back to the default silently.
fn env(k: &str, d: u64) -> u64 {
    match std::env::var(k) {
        Err(std::env::VarError::NotPresent) => d,
        Ok(v) => v.parse().unwrap_or_else(|_| panic!("explorer setup: {k}={v:?} is not a u64")),
        Err(e) => panic!("explorer setup: {k}: {e}"),
    }
}

/// -> (exhaustive sequences, random walks, steps, coverage). Panics with the first violation.
pub fn explore_g2() -> (u64, u64, u64, Cov) {
    let mut cov = Cov::default();
    let alpha = small_alphabet();
    let depth = u32::try_from(env("G2_DEPTH", 3)).unwrap_or_else(|_| panic!("explorer setup: G2_DEPTH too large"));
    let (runs, len, seed) = (env("G2_RUNS", 300), env("G2_STEPS", 40), env("G2_SEED", 0x9e3779b97f4a7c15));
    println!("G2 bounds: depth={depth} alphabet={} walks={runs} steps_per_walk={len} seed={seed}", alpha.len());
    let mut seqs = 0;
    let mut steps = 0;
    let total = (alpha.len() as u64)
        .checked_pow(depth)
        .unwrap_or_else(|| panic!("explorer setup: {}^{depth} sequences overflow u64", alpha.len()));
    for code in 0..total {
        let mut w = World::new();
        let mut c = code;
        let mut trace = vec![];
        for _ in 0..depth {
            let a = alpha[(c % alpha.len() as u64) as usize];
            c /= alpha.len() as u64;
            trace.push(a);
            if let Err(v) = w.step(a) {
                panic!("G2 violation {v}\nsequence {code}, step {}\ntrace: {trace:?}", trace.len());
            }
        }
        seqs += 1;
        steps += w.steps;
        cov.add(w.cov);
    }
    for run in 0..runs {
        let mut r = Rng(seed ^ (run + 1).wrapping_mul(0x2545f4914f6cdd1d));
        let mut w = World::new();
        let mut trace = vec![];
        for _ in 0..len {
            let a = random_act(&mut r);
            trace.push(a);
            if let Err(v) = w.step(a) {
                panic!("G2 violation {v}\nwalk {run}, seed {seed}, step {}\ntrace: {trace:?}", trace.len());
            }
        }
        steps += w.steps;
        cov.add(w.cov);
    }
    (seqs, runs, steps, cov)
}

#[test]
#[ignore = "exhaustive exploration"]
fn g2_explorer() {
    let (seqs, walks, steps, cov) = explore_g2();
    println!("G2 explorer: {seqs} exhaustive sequences, {walks} random walks, {steps} steps, no violation");
    println!("coverage: {cov:?}");
    assert!(cov.e_up > 0 && cov.g_up > 0 && cov.n_up > 0 && cov.hb_up > 0 && cov.retired > 0, "vacuous: {cov:?}");
    assert!(cov.forged_keys_accepted > 0 && cov.forged_msgs_delivered > 0, "forged frames never accepted: {cov:?}");
}

/// Quick smoke run of the same explorer (depth 1, a few short walks) in the normal test suite.
#[test]
fn g2_explorer_smoke() {
    let alpha = small_alphabet();
    for a in &alpha {
        let mut w = World::new();
        w.step(*a).unwrap_or_else(|v| panic!("G2 violation {v} on {a:?}"));
    }
    let mut r = Rng(7);
    let mut w = World::new();
    for _ in 0..15 {
        let a = random_act(&mut r);
        w.step(a).unwrap_or_else(|v| panic!("G2 violation {v} on {a:?}"));
    }
    // A forged Keys item at a higher g, then a forged message on that chain, are accepted.
    use V::Rel;
    let mut w = World::new();
    w.step(Act::Keys(Who::A, Rel(0), Rel(1), Rel(0), Rel(0))).unwrap();
    w.step(Act::Msg(Who::A, Rel(0), Rel(0), 99)).unwrap();
    assert_eq!((w.cov.forged_keys_accepted, w.cov.forged_msgs_delivered), (1, 1), "{:?}", w.cov);
}

/// The real window edges, one by one (MAX_SKIP, OLD_KEYS, PEER_FKS).
#[test]
fn g2_window_edges() {
    use V::Rel;
    // MAX_SKIP: a jump of exactly MAX_SKIP indexes is accepted, one more is refused.
    for (skip, ok) in [(MAX_SKIP as i64, 1), (MAX_SKIP as i64 + 1, 0)] {
        let mut w = World::new();
        w.step(Act::Keys(Who::A, Rel(0), Rel(1), Rel(0), Rel(0))).unwrap();
        w.step(Act::Msg(Who::A, Rel(0), Rel(skip), 99)).unwrap();
        assert_eq!(w.cov.forged_msgs_delivered, ok, "skip {skip}");
    }
    // OLD_KEYS: an item for B's epoch e - OLD_KEYS is still opened, e - OLD_KEYS - 1 is not.
    for (back, ok) in [(OLD_KEYS as i64, 1), (OLD_KEYS as i64 + 1, 0)] {
        let mut w = World::new();
        for _ in 0..=OLD_KEYS {
            w.step(Act::BRotate).unwrap();
        }
        assert!(w.b.keys_at(w.b.e - OLD_KEYS as u32).is_some() && w.b.keys_at(w.b.e - OLD_KEYS as u32 - 1).is_none());
        w.step(Act::Keys(Who::A, Rel(0), Rel(1), Rel(0), Rel(-back))).unwrap();
        assert_eq!(w.cov.forged_keys_accepted, ok, "re = e - {back}");
    }
    // PEER_FKS: frames under A's PEER_FKS newest frame keys are read, under an older one not.
    let mut w = World::new();
    for _ in 0..=PEER_FKS {
        w.step(Act::Keys(Who::A, Rel(0), Rel(1), Rel(0), Rel(0))).unwrap();
    }
    assert_eq!(w.fks.len(), PEER_FKS + 1);
    let hb = serde_json::to_vec(&Inner::Bye { from: b64(&w.a.id), sig: String::new() }).unwrap();
    for (i, fk) in w.fks.iter().enumerate() {
        let f = w.a.frame_bytes(fk, &hb).unwrap();
        assert_eq!(w.b.unframe(&f).is_some(), i >= 1, "frame key {i} of {}", w.fks.len());
    }
}

/// TLC counterexample (g2p10-sync-any): a Keys frame delivered before its rekey is dropped
/// (`se != p.e`): after the rekey B has A's new epoch but the old generation. A's next rotation,
/// delivered in order, restores new messages; the ones sent on the lost generation stay lost.
#[test]
fn p10_keys_before_rekey_loses_the_generation_until_the_next_rotation() {
    let mut w = World::new();
    let f = w.a.rotate();
    assert_eq!(f.len(), 2, "rekey, then one Keys frame with the items for B and C");
    let a_id = w.a.id;
    w.b.handle(&f[1], 0);
    w.b.handle(&f[0], 0);
    assert_eq!((w.b.peers[&a_id].e, w.b.peers[&a_id].g), (1, 0), "B has A's new epoch but not its new chain");
    let m = w.a.send("lost", 0, false).unwrap();
    assert!(w.b.handle(&m[0], 0).1.is_empty(), "A's message on the new chain is not readable by B");
    for f in w.a.rotate() {
        w.b.handle(&f, 0);
    }
    let m = w.a.send("back", 0, false).unwrap();
    assert_eq!(w.b.handle(&m[0], 0).1.len(), 1, "after the next rotation B reads A again");
}

/// TLC counterexample (g2p10-sync-fifo): B's Keys item for A targets A's epoch as B knows it. If A
/// rotates more than OLD_KEYS times before the item arrives, A no longer holds that key and drops
/// it, even with in-order channels. B's next rotation, after B learned A's current epoch and while
/// A still holds it, restores new messages; the ones sent on the lost generation stay lost.
#[test]
fn p10_keys_for_a_retired_epoch_are_lost_until_the_next_rotation() {
    let mut w = World::new();
    let b_frames = w.b.rotate();
    let mut a_frames = vec![];
    for _ in 0..=OLD_KEYS {
        a_frames.extend(w.a.rotate());
    }
    let b_id = w.b.id;
    for f in &b_frames {
        w.a.handle(f, 0);
    }
    assert_eq!((w.a.peers[&b_id].e, w.a.peers[&b_id].g), (1, 0), "A has B's epoch, not its new chain");
    let m = w.b.send("lost", 0, false).unwrap();
    assert!(w.a.handle(&m[0], 0).1.is_empty(), "B's message on the new chain is not readable by A");
    for f in &a_frames {
        w.b.handle(f, 0);
    }
    for f in w.b.rotate() {
        w.a.handle(&f, 0);
    }
    let m = w.b.send("back", 0, false).unwrap();
    assert_eq!(w.a.handle(&m[0], 0).1.len(), 1, "after B's next rotation A reads B again");
}

/// Control for the test above: with at most OLD_KEYS rotations of A in flight the item is kept.
#[test]
fn p10_keys_within_the_old_keys_window_are_kept() {
    let mut w = World::new();
    let b_frames = w.b.rotate();
    for _ in 0..OLD_KEYS {
        w.a.rotate();
    }
    let b_id = w.b.id;
    for f in &b_frames {
        w.a.handle(f, 0);
    }
    assert_eq!(w.a.peers[&b_id].g, 1, "A holds B's new chain");
}

/// Correspondence with the TLC model (property KeysOnlyToPeers): after a departure the receiver
/// retires the leaver before it rotates, so the rotation carries Keys items for the remaining
/// peers only, none for the leaver.
#[test]
fn bye_rotation_sends_no_keys_item_to_the_leaver() {
    let mut w = World::new();
    let (a_id, c_id) = (b64(&w.a.id), b64(&w.c.id));
    let (out, _) = w.b.handle(&w.a.bye(), 0);
    assert!(!w.b.peers.contains_key(&w.a.id), "B retired A");
    let to: Vec<String> = out
        .iter()
        .filter_map(|f| match w.b.unframe(f) {
            Some(Inner::Keys { items, .. }) => Some(items.into_iter().map(|i| i.to)),
            _ => None,
        })
        .flatten()
        .collect();
    assert!(to.contains(&c_id), "the rotation carries an item for C");
    assert!(!to.contains(&a_id), "no Keys item for the member that left");
}
