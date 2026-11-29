//! erwinsbox wire protocol v4. Mirrored byte-for-byte by `web/boxcrypto.js`.
//!
//! Room secret S (32 bytes) lives only in the invite link fragment (with flags `.k`, `.c`). An optional keyword K,
//! chosen by whoever opens the box, is mixed in: ikm = S || PBKDF2-SHA256(NFC(K), "erwinsbox/v4/keyword"||S, 600k).
//!   room_id  = HKDF-SHA256(ikm, salt="", "erwinsbox/v4/room-id")   -> hex, the only thing the server sees
//!   room_key = HKDF-SHA256(ikm, salt="", "erwinsbox/v4/room-key")
//! Every frame on the wire: nonce(12) || AES-256-GCM(room_key, pad(json), ad=room_id), exactly FRAME bytes.
//!
//! Members: ephemeral Ed25519 identity + X25519 key + ML-KEM-768 key at epoch `e`, in a signed hello.
//! Each member has a sender chain (generation `g`, index `n`) delivered pairwise under a hybrid key
//! HKDF(X25519(sender_e, recipient_e) || ML-KEM-768 shared secret || KEM ciphertext): it stays secret
//! if either X25519 or ML-KEM holds (harvest-now-decrypt-later). Message keys are HMAC-ratcheted.
//! Signatures stay Ed25519 (classical authentication, as in Signal's PQXDH).
//! Every 1-4 minutes (drawn at random each time, never tied to activity), on a leave, or when a
//! peer times out, a member draws new X25519 and ML-KEM-768 keys, a new chain and a new frame key,
//! and delivers chain and frame key under a fresh hybrid key (post-compromise healing).
//! Two outer layers: the room key (from link and keyword) seals only hello, rekey and keys frames.
//! Everything else (messages, chunks, heartbeats, bye, padding) is sealed under the sender's own
//! frame key, known only to members: holding the link and keyword shows who is in the box, never
//! when anyone talks, nor which frames are padding. Signed heartbeats carry (g, n): a peer
//! learns about dropped messages even when nothing follows them.
//! Message bodies are JSON {text | file, ttl}. Files travel as chunk frames under a one-time key
//! announced inside a signed message, together with the file's SHA-256.
//! The group safety code hashes every identity in the member's view: equal codes mean no
//! man in the middle and the same membership for everyone.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Key, Nonce,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::{Decapsulate, DecapsulationKey768, Encapsulate, EncapsulationKey768, KeyExport};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use unicode_normalization::UnicodeNormalization;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

pub const INNER: usize = 4096;
pub const FRAME: usize = 12 + INNER + 16;
pub const HEARTBEAT_MS: u64 = 20_000;
pub const MAX_FILE: usize = 5 * 1024 * 1024;
pub const MAX_TTL: u32 = 7 * 24 * 3600;
pub const KEYWORD_ROUNDS: u32 = 600_000;

/// Cover traffic: shortest gap between frames (keeps a member under the relay's 30 frames/s).
pub const COVER_MIN_GAP_MS: f64 = 40.0;
/// Cover traffic: longest gap between frames.
pub const COVER_MAX_GAP_MS: f64 = 1000.0;
/// Cover traffic: the mean gap drifts at random inside this range (about 6 to 16 frames/s).
pub const COVER_MEAN_MS: (f64, f64) = (60.0, 160.0);

/// Cover-traffic clock. Send slots arrive as a Poisson process, with exponential gaps as in
/// Loopix. The rate itself drifts at random every 50 to 150 slots, so the noise has no fixed
/// beat. Each slot carries one frame: a real one if queued, padding otherwise. The schedule
/// never depends on what is being said.
pub struct CoverClock { mean: f64, left: u32 }

impl Default for CoverClock {
    fn default() -> Self { CoverClock { mean: 0.0, left: 0 } }
}

impl CoverClock {
    /// Milliseconds until the next send slot.
    pub fn next_gap_ms(&mut self) -> u64 {
        if self.left == 0 {
            self.mean = COVER_MEAN_MS.0 + unit() * (COVER_MEAN_MS.1 - COVER_MEAN_MS.0);
            self.left = 50 + (OsRng.next_u32() % 101);
        }
        self.left -= 1;
        (-self.mean * (1.0 - unit()).ln()).clamp(COVER_MIN_GAP_MS, COVER_MAX_GAP_MS) as u64
    }
}

/// Without cover traffic: milliseconds until the next fake message (Poisson, mean 2 s,
/// within 200 ms - 10 s), so real messages still hide among fakes.
pub fn chaff_gap_ms() -> u64 {
    (-2000.0 * (1.0 - unit()).ln()).clamp(200.0, 10_000.0) as u64
}

/// Uniform in [lo, hi].
fn between((lo, hi): (u64, u64)) -> u64 { lo + OsRng.next_u64() % (hi - lo + 1) }

/// Uniform in [0, 1) from 53 random bits.
fn unit() -> f64 { (OsRng.next_u64() >> 11) as f64 / (1u64 << 53) as f64 }
const EXPIRE_MS: u64 = 65_000;
/// A member rotates after a random time in this range (ms). Never on a message count: the
/// rotation schedule is visible to whoever holds the link and must not reveal activity.
const REKEY_MS: (u64, u64) = (60_000, 240_000);
/// Frame keys kept per peer, for frames still in flight across its rotations.
const PEER_FKS: usize = 3;
const MAX_SKIP: u32 = 2000;
const MAX_NICK: usize = 32;
const KEYS_PER_FRAME: usize = 2; // each item carries a 1088-byte ML-KEM ciphertext
/// Old epoch keys kept for key frames still in flight (a peer may rotate twice meanwhile).
const OLD_KEYS: usize = 4;
const CHUNK: usize = 2048;
/// Every message body (text, file announcement, file piece, chaff) is padded to this size before
/// encryption: all `msg` frames look the same, even to someone holding a member's old frame keys.
const BODY: usize = 2832;
const MAX_INCOMING: usize = 8;
/// Unfinished transfers one member may hold open, so nobody can take every slot.
const MAX_INCOMING_PER_PEER: usize = 2;
/// A transfer with no new piece for this long (ms) is dropped.
const STALL_MS: u64 = 60_000;
const EXHAUSTED: &str = "session exhausted: leave and rejoin the room";
/// Peers per session: the relay's 64 members minus ourselves.
const MAX_PEERS: usize = 63;
/// Tombstones per session. Admission reserves one for every active peer, so this is never
/// exceeded and no tombstone is ever evicted (evicting one would let its hello be replayed).
const MAX_RETIRED: usize = 4096;
/// Hellos that reach signature and KEM work: a burst, then one per refill period.
const HELLO_BURST: u64 = 64;
const HELLO_REFILL_MS: u64 = 1000;
/// Frames a client may hold waiting to be sent (about 17 MB): one 5 MB file plus margin.
pub const MAX_QUEUE: usize = 4096;

/// Append frames to a client's send queue, refusing (and appending nothing) past `MAX_QUEUE`.
/// Clients end the session on refusal: the pacer alone does not bound memory.
pub fn enqueue(queue: &mut VecDeque<Vec<u8>>, frames: Vec<Vec<u8>>) -> Result<(), &'static str> {
    if queue.len() + frames.len() > MAX_QUEUE {
        return Err("send queue full: leaving the box");
    }
    queue.extend(frames);
    Ok(())
}

/// As `enqueue`, but a frame `urgent` says is urgent goes after the urgent ones already at the head, ahead of the rest: urgent frames leave in
/// the order they came, and so do the others.
pub fn enqueue_with(queue: &mut VecDeque<Vec<u8>>, frames: Vec<Vec<u8>>, urgent: impl Fn(&[u8]) -> bool) -> Result<(), &'static str> {
    if queue.len() + frames.len() > MAX_QUEUE {
        return Err("send queue full: leaving the box");
    }
    let mut front = queue.iter().take_while(|f| urgent(f)).count();
    for f in frames {
        if urgent(&f) {
            queue.insert(front, f);
            front += 1;
        } else {
            queue.push_back(f);
        }
    }
    Ok(())
}

/// Most frames `send_file` makes for `len` bytes: announcement and pieces, plus one rotation (rekey
/// and key frames for up to `MAX_PEERS`) in case the chain runs out midway. Reserve this much first.
pub fn file_frames(len: usize) -> usize {
    len.div_ceil(CHUNK) + 1 + 1 + MAX_PEERS.div_ceil(KEYS_PER_FRAME)
}
pub(crate) const B32: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// 256 single-codepoint emoji for the visual safety code (one per byte). Same list in boxcrypto.js.
pub(crate) const SAS_EMOJI: &str = "🐶🐱🐭🐹🐰🦊🐻🐼🐨🐯🦁🐮🐷🐸🐵🐔🐧🐦🐤🦆🦅🦉🦇🐺🐗🐴🦄🐝🐛🦋🐌🐞🐜🦗🦂🐢🐍🦎🦖🦕🐙🦑🦐🦞🦀🐡🐠🐟🐬🐳🐋🦈🐊🐅🐆🦓🦍🐘🦛🦏🐪🐫🦒🦘🐃🐂🐄🐎🐖🐏🐑🦙🐐🦌🐕🐩🐈🐓🦃🦚🦜🦢🐇🦝🦡🐁🐀🦔🍏🍎🍐🍊🍋🍌🍉🍇🍓🍈🍒🍑🥭🍍🥥🥝🍅🍆🥑🥦🥬🥒🌽🥕🥔🍠🥐🥯🍞🥖🥨🧀🥚🍳🥞🥓🥩🍗🍖🌭🍔🍟🍕🥪🥙🌮🌯🥗🥘🥫🍝🍜🍲🍛🍣🍱🥟🍤🍙🍚🍘🍥🥠🥮🍢🍡🍧🍨🍦🥧🧁🍰🎂🍮🍭🍬🍫🍿🍩🍪🌰🥜🍯🥛🍼☕🍵🥤🍶🍺🍻🥂🍷🥃🍸🍹🍾⚽🏀🏈⚾🥎🎾🏐🏉🎱🏓🏸🥅🏒🏑🥍🏏⛳🏹🎣🥊🥋🎽🛹🛷🥌🎿🌵🎄🌲🌳🌴🌱🌿🍀🎍🎋🍃🍂🍁🍄🐚🌾💐🌷🌹🥀🌺🌸🌼🌻🌞🌝🌛🌜🌚🌕🌙🌎💫⭐🌟✨⚡🔥🌈⛅⛄🌊💧🎈🎁";

type Id = [u8; 32];

/// Our key-exchange keys for one epoch: X25519 + ML-KEM-768 (both zeroized on drop).
struct EpochKeys {
    dh: StaticSecret,
    dk: DecapsulationKey768,
}

impl EpochKeys {
    fn new() -> Self {
        let seed = Zeroizing::new(rand::<64>());
        EpochKeys { dh: StaticSecret::random_from_rng(OsRng), dk: DecapsulationKey768::from_seed((*seed).into()) }
    }

    fn public(&self) -> ([u8; 32], Vec<u8>) {
        (PublicKey::from(&self.dh).to_bytes(), self.dk.encapsulation_key().to_bytes().to_vec())
    }
}

/// -> (raw bytes as signed, parsed key); None unless a valid ML-KEM-768 encapsulation key.
fn parse_ek(s: &str) -> Option<(Vec<u8>, Box<EncapsulationKey768>)> {
    let raw = B64.decode(s).ok()?;
    let key = ml_kem::Key::<EncapsulationKey768>::try_from(raw.as_slice()).ok()?;
    let ek = EncapsulationKey768::new(&key).ok()?;
    Some((raw, Box::new(ek)))
}

fn hkdf(ikm: &[u8], salt: &[u8], info: &str) -> [u8; 32] {
    let mut o = [0u8; 32];
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info.as_bytes(), &mut o)
        .expect("32 bytes is a valid HKDF length");
    o
}

fn hmac(k: &[u8; 32], d: u8) -> Zeroizing<[u8; 32]> {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(k).expect("any key length");
    m.update(&[d]);
    Zeroizing::new(m.finalize().into_bytes().into())
}

fn seal(key: &[u8; 32], ad: &[u8], pt: &[u8]) -> ([u8; 12], Vec<u8>) {
    let mut n = [0u8; 12];
    OsRng.fill_bytes(&mut n);
    let ct = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key))
        .encrypt(Nonce::from_slice(&n), Payload { msg: pt, aad: ad })
        .expect("aes-gcm encrypt");
    (n, ct)
}

fn open(key: &[u8; 32], n: &[u8], ad: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    if n.len() != 12 {
        return None;
    }
    Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key))
        .decrypt(Nonce::from_slice(n), Payload { msg: ct, aad: ad })
        .ok()
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn be(n: u32) -> [u8; 4] {
    n.to_be_bytes()
}

fn b64(b: &[u8]) -> String {
    B64.encode(b)
}

/// First of two passes over a received frame or body. The derived deserializers accept a JSON
/// array in place of a struct and, inside members they ignore, invalid UTF-8, lone surrogate
/// escapes, overflowing numbers and unlimited nesting; the JS client refuses all of these, so we
/// refuse them here too. This pass parses the whole text as a `Value` (which checks the text and
/// caps nesting at 127 levels) and returns its top-level object. The caller checks that nested
/// structs are objects, then deserializes the typed struct from the original bytes: the `Value`
/// has already lost repeated member names and how numbers were written.
fn json_object(j: &[u8]) -> Option<serde_json::Map<String, Value>> {
    match serde_json::from_slice(j) {
        Ok(Value::Object(m)) => Some(m),
        _ => None,
    }
}

fn unb64<const N: usize>(s: &str) -> Option<[u8; N]> {
    B64.decode(s).ok()?.try_into().ok()
}

fn rand<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    OsRng.fill_bytes(&mut b);
    b
}

/// Spaces trimmed from both ends of a keyword. Spelled out, and identical in boxcrypto.js, so
/// Rust and JavaScript always derive the same room (`str::trim` and `String.trim` differ).
pub(crate) fn keyword_space(c: char) -> bool {
    matches!(c, '\t'..='\r' | ' ' | '\u{85}' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}')
}

pub fn new_secret() -> [u8; 32] {
    rand()
}

/// Options carried by the invite link fragment (never the keyword itself).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Flags {
    /// The box also needs a keyword.
    pub keyword: bool,
    /// Crowd mode: connect to a bucket shared by 1/256 of all boxes, not to this box.
    pub crowd: bool,
    /// Box rule: cover traffic for every member (crowd boxes always have it).
    pub cover: bool,
    /// Box rule: messages stay blurred on every member's screen until pointed at.
    pub blur: bool,
    /// Extra bridged nodes (http[s]:// base URLs) clients hop between, besides the link's own.
    pub nodes: Vec<String>,
}

pub const MAX_NODES: usize = 8;

fn valid_node(n: &str) -> bool {
    (n.starts_with("http://") || n.starts_with("https://")) && n.len() <= 200 && n.bytes().all(|b| b.is_ascii_graphic())
}

/// Invite link fragment: `<b64 secret>` then `.k` keyword, `.c` crowd, `.t` cover traffic, `.b` blur, `.n<b64 nodes>`.
pub fn fragment(secret: &[u8; 32], f: &Flags) -> String {
    let mut s = b64(secret);
    if f.keyword {
        s += ".k";
    }
    if f.crowd {
        s += ".c";
    }
    if f.cover {
        s += ".t";
    }
    if f.blur {
        s += ".b";
    }
    if !f.nodes.is_empty() {
        s += &format!(".n{}", b64(f.nodes.join("\n").as_bytes()));
    }
    s
}

pub fn parse_fragment(s: &str) -> Option<([u8; 32], Flags)> {
    let mut parts = s.split('.');
    let secret = unb64(parts.next()?)?;
    let mut f = Flags::default();
    for p in parts {
        match p {
            "k" => f.keyword = true,
            "c" => f.crowd = true,
            "t" => f.cover = true,
            "b" => f.blur = true,
            p if p.starts_with('n') => {
                let list = String::from_utf8(B64.decode(&p[1..]).ok()?).ok()?;
                f.nodes = list.split('\n').map(str::to_string).collect();
                if f.nodes.len() > MAX_NODES || !f.nodes.iter().all(|n| valid_node(n)) {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some((secret, f))
}

/// First 16 bytes of SHA-256(identity key), "ABCD 1234 ..." — compare out of band.
pub fn fingerprint(id: &Id) -> String {
    let h = Sha256::digest(id);
    h[..16]
        .chunks(2)
        .map(|c| format!("{:02X}{:02X}", c[0], c[1]))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn clean_nick(n: &str) -> String {
    let n: String = n.chars().filter(|c| !c.is_control()).take(MAX_NICK).collect();
    if n.is_empty() { "anon".into() } else { n }
}

/// A received file name can never be a path.
pub fn clean_file_name(n: &str) -> String {
    let n: String = n.chars().filter(|c| !c.is_control() && !matches!(c, '/' | '\\' | ':')).take(100).collect();
    let n = n.trim().trim_start_matches('.').to_string();
    if n.is_empty() { "file".into() } else { n }
}

fn clean_mime(m: &str) -> String {
    let ok = !m.is_empty() && m.len() <= 64 && m.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"/.+-".contains(&b));
    if ok { m.into() } else { "application/octet-stream".into() }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "lowercase")]
enum Inner {
    Hello { id: String, dh: String, kem: String, e: u32, nick: String, reply: bool, sig: String },
    Rekey { from: String, dh: String, kem: String, e: u32, sig: String },
    Keys { from: String, se: u32, g: u32, n: u32, items: Vec<KeyItem> },
    Msg { from: String, g: u32, n: u32, nonce: String, ct: String, sig: String },
    Hb { from: String, s: u32, g: u32, n: u32, sig: String },
    Bye { from: String, sig: String },
}

#[derive(Serialize, Deserialize)]
struct KeyItem {
    to: String,
    re: u32,
    kct: String,
    nonce: String,
    ct: String,
}

/// Plaintext of a `msg`, encrypted under the sender chain.
#[derive(Serialize, Deserialize, Default)]
struct Body {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    file: Option<FileMeta>,
    #[serde(default)]
    ttl: u32,
    /// View once: shown sealed, opened once, then gone.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    once: bool,
    /// One piece of a file announced earlier, on the same chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chunk: Option<ChunkBody>,
    /// A fake message: a real signed frame on the chain, which every receiver discards.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    chaff: bool,
}

#[derive(Serialize, Deserialize)]
struct ChunkBody {
    fid: String,
    i: u32,
    data: String,
}

#[derive(Serialize, Deserialize)]
struct FileMeta {
    id: String,
    name: String,
    mime: String,
    size: u32,
    sha: String,
}

struct Peer {
    nick: String,
    dh: [u8; 32],
    kem: Box<EncapsulationKey768>,
    e: u32,
    ck: Option<Zeroizing<[u8; 32]>>,
    /// The peer's frame keys, newest first.
    fks: Vec<Zeroizing<[u8; 32]>>,
    g: u32,
    n: u32,
    reported: u32,
    seen: u64,
    hb: u32,
}

struct Incoming {
    nick: String,
    fp: String,
    name: String,
    mime: String,
    size: usize,
    sha: [u8; 32],
    ttl: u32,
    once: bool,
    /// When the last piece (or the announcement) arrived, in `now` milliseconds.
    last: u64,
    chunks: Vec<Option<Vec<u8>>>,
    missing: usize,
}

#[derive(Debug, PartialEq)]
pub enum Event {
    Join { nick: String, fp: String },
    Leave { nick: String, fp: String },
    /// `ttl` seconds after display the message must vanish (0 = keep for the session).
    Msg { nick: String, fp: String, text: String, ttl: u32, once: bool },
    FileStart { nick: String, fp: String, name: String, size: usize },
    File { nick: String, fp: String, name: String, mime: String, data: Vec<u8>, ttl: u32, once: bool },
    /// Messages from this peer that never arrived (dropped by the server or the network).
    Gap { nick: String, fp: String, missed: u32 },
}

pub struct Session {
    room_id: [u8; 32],
    room_key: Zeroizing<[u8; 32]>,
    sk: SigningKey,
    id: Id,
    nick: String,
    keys: EpochKeys,
    old: VecDeque<EpochKeys>,
    e: u32,
    ck: Zeroizing<[u8; 32]>,
    /// Outer key for our own traffic in this generation.
    fk: Zeroizing<[u8; 32]>,
    g: u32,
    n: u32,
    /// When the timed rotation is due (0 = schedule at the next tick).
    rekey_at: u64,
    hb_s: u32,
    last_hb: u64,
    peers: HashMap<Id, Peer>,
    incoming: HashMap<[u8; 16], Incoming>,
    /// Identities that left or timed out. They never come back: a relay replaying their old
    /// hello, keys and messages would otherwise make old messages reappear as new.
    /// `retired.len() + peers.len() <= MAX_RETIRED`, enforced at admission.
    retired: HashSet<Id>,
    /// Hello budget (see HELLO_BURST) and when it was last refilled.
    hello_tokens: u64,
    hello_at: u64,
    /// A counter (e, g or hb_s) reached u32::MAX: no fresh chain is possible, so the session
    /// sends nothing more under its keys (bye excepted).
    exhausted: bool,
}

type Out = (Vec<Vec<u8>>, Vec<Event>);

impl Session {
    /// `keyword` may be empty. `now` is milliseconds from any monotonic clock (heartbeats, timeouts).
    /// With a keyword this takes ~0.5 s on purpose (PBKDF2, 600k rounds).
    pub fn new(secret: &[u8; 32], keyword: &str, nick: &str, now: u64) -> Self {
        let kw = keyword.trim_matches(keyword_space).nfc().collect::<String>();
        let ikm = Zeroizing::new(if kw.is_empty() {
            secret.to_vec()
        } else {
            let mut k = Zeroizing::new([0u8; 32]);
            let salt = cat(&[b"erwinsbox/v4/keyword", secret]);
            pbkdf2::pbkdf2_hmac::<Sha256>(kw.as_bytes(), &salt, KEYWORD_ROUNDS, k.as_mut());
            cat(&[secret, k.as_ref()])
        });
        let sk = SigningKey::generate(&mut OsRng);
        Session {
            room_id: hkdf(&ikm, &[], "erwinsbox/v4/room-id"),
            room_key: Zeroizing::new(hkdf(&ikm, &[], "erwinsbox/v4/room-key")),
            id: sk.verifying_key().to_bytes(),
            sk,
            nick: clean_nick(nick),
            keys: EpochKeys::new(),
            old: VecDeque::new(),
            e: 0,
            ck: Zeroizing::new(rand()),
            fk: Zeroizing::new(rand()),
            g: 0,
            n: 0,
            rekey_at: 0,
            hb_s: 0,
            last_hb: now,
            peers: HashMap::new(),
            incoming: HashMap::new(),
            retired: HashSet::new(),
            hello_tokens: HELLO_BURST,
            hello_at: now,
            exhausted: false,
        }
    }

    pub fn room_hex(&self) -> String {
        self.room_id.iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn fingerprint(&self) -> String {
        fingerprint(&self.id)
    }

    /// Server route: the full room id, or in crowd mode only its first byte, so the server
    /// cannot tell which box (of the ~1/256 sharing the bucket) a connection belongs to.
    /// Frames of other boxes in the bucket fail AES-GCM and are dropped by `handle`.
    pub fn route(&self, crowd: bool) -> String {
        let h = self.room_hex();
        if crowd { h[..2].to_string() } else { h }
    }

    /// Own nickname, as peers see it.
    pub fn nick(&self) -> &str { &self.nick }

    pub fn peers(&self) -> Vec<(String, String)> {
        self.peers.iter().map(|(id, p)| (p.nick.clone(), fingerprint(id))).collect()
    }

    /// 16 Crockford base32 characters (80 bits) over every identity this member sees.
    /// Read aloud: all must match.
    pub fn safety_code(&self) -> String {
        let v = self.sas()[..10].iter().fold(0u128, |a, b| a << 8 | *b as u128);
        let c: Vec<u8> = (0..16).map(|i| B32[(v >> (75 - 5 * i) & 31) as usize]).collect();
        c.chunks(4).map(|g| String::from_utf8_lossy(g).into_owned()).collect::<Vec<_>>().join("-")
    }

    /// 8 emoji (64 bits) from the same hash as the safety code: quicker to compare at a glance.
    pub fn safety_emoji(&self) -> String {
        self.sas()[..8].iter().map(|b| SAS_EMOJI.chars().nth(*b as usize).expect("256 emoji")).collect::<Vec<_>>().iter().collect()
    }

    fn sas(&self) -> [u8; 32] {
        let mut ids: Vec<&Id> = self.peers.keys().chain([&self.id]).collect();
        ids.sort();
        let mut h = Sha256::new();
        h.update(b"cw4sas");
        h.update(self.room_id);
        ids.iter().for_each(|i| h.update(i));
        h.finalize().into()
    }

    fn sign(&self, data: &[u8]) -> String {
        b64(&self.sk.sign(data).to_bytes())
    }

    fn verify(&self, id: &Id, sig: &str, data: &[u8]) -> bool {
        let (Ok(vk), Some(sig)) = (VerifyingKey::from_bytes(id), unb64::<64>(sig)) else { return false };
        vk.verify_strict(data, &Signature::from_bytes(&sig)).is_ok()
    }

    fn frame_bytes(&self, key: &[u8; 32], j: &[u8]) -> Result<Vec<u8>, &'static str> {
        if j.len() > INNER - 4 {
            return Err("message too long");
        }
        let mut p = Zeroizing::new(vec![0u8; INNER]);
        p[..4].copy_from_slice(&(j.len() as u32).to_be_bytes());
        p[4..4 + j.len()].copy_from_slice(j);
        let (n, ct) = seal(key, &self.room_id, &p);
        Ok(cat(&[&n, &ct]))
    }

    /// Under the room key: hello, rekey and keys, which a newcomer or a lagging member must read.
    fn frame(&self, m: &Inner) -> Result<Vec<u8>, &'static str> {
        self.frame_bytes(&self.room_key, &serde_json::to_vec(m).map_err(|_| "encode")?)
    }

    /// Under our own frame key: everything else, readable by members only.
    fn frame_own(&self, m: &Inner) -> Result<Vec<u8>, &'static str> {
        self.frame_bytes(&self.fk, &serde_json::to_vec(m).map_err(|_| "encode")?)
    }

    fn unframe(&self, f: &[u8]) -> Option<Inner> {
        if f.len() != FRAME {
            return None;
        }
        // shortcut: trial decryption, one AES-GCM per known frame key (<= 3 per peer); add a
        // per-frame key hint if boxes ever grow past a few dozen members.
        let keys = self.peers.values().flat_map(|p| p.fks.iter().map(|k| &**k)).chain([&*self.room_key]);
        let p = Zeroizing::new(keys.into_iter().find_map(|k| open(k, &f[..12], &self.room_id, &f[12..]))?);
        let len = u32::from_be_bytes(p[..4].try_into().ok()?) as usize;
        let j = p.get(4..4 + len)?;
        let shaped = |m: &serde_json::Map<_, _>| {
            m.get("t").and_then(Value::as_str) != Some("keys") || m.get("items").and_then(Value::as_array).is_none_or(|a| a.iter().all(Value::is_object))
        };
        if !json_object(j).as_ref().is_some_and(shaped) {
            return None;
        }
        serde_json::from_slice(j).ok()
    }

    /// Chaff for cover traffic: a real signed message on our chain, padded like every other,
    /// that receivers decrypt and discard. Nobody without our chain key can tell it from a real one.
    /// With no index left on the chain, random bytes of the same size take its place.
    pub fn pad(&mut self) -> Vec<u8> {
        if self.exhausted || self.n == u32::MAX {
            return rand::<FRAME>().to_vec();
        }
        self.send_body(&Body { chaff: true, ..Body::default() }).expect("chaff fits").remove(0)
    }

    fn keys_at(&self, my_e: u32) -> Option<&EpochKeys> {
        match my_e {
            e if e == self.e => Some(&self.keys),
            e if e < self.e => self.old.get((self.e - e - 1) as usize),
            _ => None,
        }
    }

    /// X25519 between our key at epoch `my_e` and a peer's public key; None if non-contributory.
    fn x25519(&self, my_e: u32, their: &[u8; 32]) -> Option<Zeroizing<[u8; 32]>> {
        let sh = self.keys_at(my_e)?.dh.diffie_hellman(&PublicKey::from(*their));
        sh.was_contributory().then(|| Zeroizing::new(*sh.as_bytes()))
    }

    fn hybrid(&self, x: &[u8; 32], ss: &[u8], kct: &[u8]) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(hkdf(&Zeroizing::new(cat(&[x, ss, kct])), &self.room_id, "erwinsbox/v4/pair"))
    }

    /// Sender side: fresh ML-KEM encapsulation to the peer, combined with X25519.
    fn pair_send(&self, p: &Peer) -> Option<(Vec<u8>, Zeroizing<[u8; 32]>)> {
        let x = self.x25519(self.e, &p.dh)?;
        let (kct, ss) = p.kem.encapsulate();
        let ss = Zeroizing::new(<[u8; 32]>::from(ss));
        Some((kct.to_vec(), self.hybrid(&x, ss.as_ref(), &kct)))
    }

    /// Receiver side: our keys at epoch `my_e`, the peer's X25519 key, the KEM ciphertext.
    fn pair_recv(&self, my_e: u32, their: &[u8; 32], kct: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
        let x = self.x25519(my_e, their)?;
        let ss = Zeroizing::new(<[u8; 32]>::from(self.keys_at(my_e)?.dk.decapsulate_slice(kct).ok()?));
        Some(self.hybrid(&x, ss.as_ref(), kct))
    }

    pub fn hello(&self, reply: bool) -> Result<Vec<u8>, &'static str> {
        if self.exhausted {
            return Err(EXHAUSTED);
        }
        let (dh, kem) = self.keys.public();
        let sig = self.sign(&cat(&[b"cw4hello", &self.room_id, &be(self.e), &dh, &kem, self.nick.as_bytes()]));
        self.frame(&Inner::Hello { id: b64(&self.id), dh: b64(&dh), kem: b64(&kem), e: self.e, nick: self.nick.clone(), reply, sig })
    }

    fn key_ad(&self, from: &Id, to: &Id, se: u32, re: u32, g: u32, n: u32) -> Vec<u8> {
        cat(&[b"cw4key", &self.room_id, from, to, &be(se), &be(re), &be(g), &be(n)])
    }

    /// Our current chain key for each given peer, batched into as few frames as possible.
    fn keys_frames<'a>(&self, to: impl Iterator<Item = (&'a Id, &'a Peer)>) -> Vec<Vec<u8>> {
        let mut items: Vec<KeyItem> = to
            .filter_map(|(id, p)| {
                let (kct, k) = self.pair_send(p)?;
                let secret = Zeroizing::new(cat(&[self.ck.as_ref(), self.fk.as_ref()]));
                let (nonce, ct) = seal(&k, &self.key_ad(&self.id, id, self.e, p.e, self.g, self.n), &secret);
                Some(KeyItem { to: b64(id), re: p.e, kct: b64(&kct), nonce: b64(&nonce), ct: b64(&ct) })
            })
            .collect();
        let mut out = vec![];
        while !items.is_empty() {
            let rest = items.split_off(items.len().min(KEYS_PER_FRAME));
            out.extend(self.frame(&Inner::Keys { from: b64(&self.id), se: self.e, g: self.g, n: self.n, items }));
            items = rest;
        }
        out
    }

    /// New X25519 key and new chain: whoever stole our old state loses access from here on.
    fn rotate(&mut self) -> Vec<Vec<u8>> {
        if self.e == u32::MAX || self.g == u32::MAX {
            self.exhausted = true;
            return vec![];
        }
        self.old.push_front(std::mem::replace(&mut self.keys, EpochKeys::new()));
        self.old.truncate(OLD_KEYS);
        self.e += 1;
        self.ck = Zeroizing::new(rand());
        self.fk = Zeroizing::new(rand());
        self.g += 1;
        self.n = 0;
        self.rekey_at = 0;
        let (dh, kem) = self.keys.public();
        let sig = self.sign(&cat(&[b"cw4rekey", &self.room_id, &self.id, &be(self.e), &dh, &kem]));
        let mut out: Vec<_> =
            self.frame(&Inner::Rekey { from: b64(&self.id), dh: b64(&dh), kem: b64(&kem), e: self.e, sig }).into_iter().collect();
        out.extend(self.keys_frames(self.peers.iter()));
        out
    }

    fn send_body(&mut self, body: &Body) -> Result<Vec<Vec<u8>>, &'static str> {
        if self.exhausted {
            return Err(EXHAUSTED);
        }
        let j = Zeroizing::new(serde_json::to_vec(body).map_err(|_| "encode")?);
        if j.len() > BODY - 4 {
            return Err("message too long");
        }
        // Index u32::MAX is never used: move to a fresh chain first.
        let mut out = vec![];
        if self.n == u32::MAX {
            out = self.rotate();
            if self.exhausted {
                return Err(EXHAUSTED);
            }
        }
        let mut pt = Zeroizing::new(vec![0u8; BODY]);
        pt[..4].copy_from_slice(&(j.len() as u32).to_be_bytes());
        pt[4..4 + j.len()].copy_from_slice(&j);
        let mk = hmac(&self.ck, 1);
        let (nonce, ct) = seal(&mk, &cat(&[b"cw4msg", &self.id, &be(self.g), &be(self.n)]), &pt);
        let sig = self.sign(&cat(&[b"cw4msg", &self.room_id, &self.id, &be(self.g), &be(self.n), &nonce, &ct]));
        let f = self.frame_own(&Inner::Msg { from: b64(&self.id), g: self.g, n: self.n, nonce: b64(&nonce), ct: b64(&ct), sig })?;
        // Commit the ratchet only once the frame exists; the old chain key is zeroized on drop.
        self.ck = hmac(&self.ck, 2);
        self.n += 1;
        out.push(f);
        Ok(out)
    }

    /// Frames for one text message (plus rekey frames when one is due).
    pub fn send(&mut self, text: &str, ttl: u32, once: bool) -> Result<Vec<Vec<u8>>, &'static str> {
        self.send_body(&Body { text: Some(text.into()), ttl: ttl.min(MAX_TTL), once, ..Body::default() })
    }

    /// Frames for a file: one signed announcement, then one message per piece, all on our chain.
    /// Pace them (the server drops connections above 30 frames/s).
    pub fn send_file(&mut self, name: &str, mime: &str, data: &[u8], ttl: u32, once: bool) -> Result<Vec<Vec<u8>>, &'static str> {
        if data.is_empty() || data.len() > MAX_FILE {
            return Err("file must be 1 byte to 5 MB");
        }
        // On the last chain, refuse up front rather than send an announcement without its pieces.
        let frames = data.len().div_ceil(CHUNK) as u64 + 1;
        if self.exhausted || ((self.e == u32::MAX || self.g == u32::MAX) && self.n as u64 + frames > u32::MAX as u64) {
            return Err(EXHAUSTED);
        }
        let fid = b64(&rand::<16>());
        let meta = FileMeta {
            id: fid.clone(),
            name: clean_file_name(name),
            mime: clean_mime(mime),
            size: data.len() as u32,
            sha: b64(&Sha256::digest(data)),
        };
        let mut out = self.send_body(&Body { file: Some(meta), ttl: ttl.min(MAX_TTL), once, ..Body::default() })?;
        for (i, c) in data.chunks(CHUNK).enumerate() {
            let chunk = ChunkBody { fid: fid.clone(), i: i as u32, data: b64(c) };
            out.extend(self.send_body(&Body { chunk: Some(chunk), ..Body::default() })?);
        }
        Ok(out)
    }

    pub fn bye(&self) -> Vec<u8> {
        let sig = self.sign(&cat(&[b"cw4bye", &self.room_id, &self.id]));
        self.frame_own(&Inner::Bye { from: b64(&self.id), sig }).expect("bye fits")
    }

    /// Call about once a second: sends heartbeats, drops peers silent for too long.
    pub fn tick(&mut self, now: u64) -> Out {
        let mut out = vec![];
        let mut ev = vec![];
        if now.saturating_sub(self.last_hb) >= HEARTBEAT_MS {
            self.last_hb = now;
            if self.hb_s == u32::MAX {
                self.exhausted = true;
            }
            self.hb_s = self.hb_s.saturating_add(1);
            let sig = self.sign(&cat(&[b"cw4hb", &self.room_id, &self.id, &be(self.hb_s), &be(self.g), &be(self.n)]));
            out.extend(self.frame_own(&Inner::Hb { from: b64(&self.id), s: self.hb_s, g: self.g, n: self.n, sig }));
        }
        let dead: Vec<Id> = self.peers.iter().filter(|(_, p)| now.saturating_sub(p.seen) > EXPIRE_MS).map(|(id, _)| *id).collect();
        for id in &dead {
            ev.push(self.retire(id));
        }
        self.incoming.retain(|_, i| now.saturating_sub(i.last) <= STALL_MS);
        if !dead.is_empty() || (self.rekey_at != 0 && now >= self.rekey_at) {
            out.extend(self.rotate());
        }
        if self.rekey_at == 0 {
            self.rekey_at = now + between(REKEY_MS);
        }
        if self.exhausted {
            out.clear();
        }
        (out, ev)
    }

    /// Spend one unit of hello budget, refilled one per HELLO_REFILL_MS up to HELLO_BURST.
    fn hello_token(&mut self, now: u64) -> bool {
        let refill = now.saturating_sub(self.hello_at) / HELLO_REFILL_MS;
        self.hello_tokens = (self.hello_tokens + refill).min(HELLO_BURST);
        self.hello_at += refill * HELLO_REFILL_MS;
        let ok = self.hello_tokens > 0;
        self.hello_tokens -= ok as u64;
        ok
    }

    /// Remove a member for good: its unfinished transfers go too, and it can never rejoin.
    fn retire(&mut self, id: &Id) -> Event {
        let p = self.peers.remove(id).expect("caller checked");
        let fp = fingerprint(id);
        self.incoming.retain(|_, i| i.fp != fp);
        self.retired.insert(*id);
        Event::Leave { nick: p.nick, fp }
    }

    fn on_body(&mut self, nick: String, fp: String, pt: &[u8], now: u64, ev: &mut Vec<Event>) {
        let Some(len) = pt.get(..4).map(|l| u32::from_be_bytes(l.try_into().expect("4")) as usize) else { return };
        let Some(j) = pt.get(4..4 + len) else { return };
        let shaped = |m: &serde_json::Map<_, _>| ["file", "chunk"].iter().all(|k| m.get(*k).is_none_or(|v| v.is_object() || v.is_null()));
        if !json_object(j).as_ref().is_some_and(shaped) {
            return;
        }
        let Ok(b) = serde_json::from_slice::<Body>(j) else { return };
        let ttl = b.ttl.min(MAX_TTL);
        if b.chaff {
            return;
        }
        if let Some(c) = b.chunk {
            let (Some(fid), Ok(data)) = (unb64::<16>(&c.fid), B64.decode(&c.data)) else { return };
            // Pieces count only from the member who announced the file.
            let Some(inc) = self.incoming.get_mut(&fid).filter(|inc| inc.fp == fp) else { return };
            if data.len() > CHUNK || inc.chunks.get(c.i as usize).is_none_or(|c| c.is_some()) {
                return;
            }
            inc.chunks[c.i as usize] = Some(data);
            inc.last = now;
            inc.missing -= 1;
            if inc.missing == 0 {
                let inc = self.incoming.remove(&fid).expect("present");
                let data: Vec<u8> = inc.chunks.into_iter().flatten().flatten().collect();
                // The hash came inside the signed announcement.
                if data.len() == inc.size && Sha256::digest(&data)[..] == inc.sha {
                    ev.push(Event::File { nick: inc.nick, fp: inc.fp, name: inc.name, mime: inc.mime, data, ttl: inc.ttl, once: inc.once });
                }
            }
        } else if let Some(text) = b.text {
            ev.push(Event::Msg { nick, fp, text, ttl, once: b.once });
        } else if let Some(f) = b.file {
            let (Some(fid), Some(sha)) = (unb64::<16>(&f.id), unb64::<32>(&f.sha)) else { return };
            let size = f.size as usize;
            let mine = self.incoming.values().filter(|i| i.fp == fp).count();
            if size == 0 || size > MAX_FILE || self.incoming.len() >= MAX_INCOMING || mine >= MAX_INCOMING_PER_PEER || self.incoming.contains_key(&fid) {
                return;
            }
            let n = size.div_ceil(CHUNK);
            let name = clean_file_name(&f.name);
            ev.push(Event::FileStart { nick: nick.clone(), fp: fp.clone(), name: name.clone(), size });
            self.incoming.insert(fid, Incoming { nick, fp, name, mime: clean_mime(&f.mime), size, sha, ttl, once: b.once, last: now, chunks: vec![None; n], missing: n });
        }
    }

    /// Process one frame from the server: returns frames to send back and events to show.
    pub fn handle(&mut self, f: &[u8], now: u64) -> Out {
        let mut out = vec![];
        let mut ev = vec![];
        let Some(m) = self.unframe(f) else { return (out, ev) };
        match m {
            Inner::Hello { id, dh, kem, e, nick, reply, sig } => {
                let (Some(id), Some(dh), Some((kem_raw, kem))) = (unb64::<32>(&id), unb64::<32>(&dh), parse_ek(&kem)) else { return (out, ev) };
                if id == self.id || self.peers.contains_key(&id) || self.retired.contains(&id) {
                    return (out, ev);
                }
                // Before any signature or KEM work. Refused identities get nothing back.
                if self.peers.len() >= MAX_PEERS || self.retired.len() + self.peers.len() >= MAX_RETIRED || !self.hello_token(now) {
                    return (out, ev);
                }
                if !self.verify(&id, &sig, &cat(&[b"cw4hello", &self.room_id, &be(e), &dh, &kem_raw, nick.as_bytes()])) {
                    return (out, ev);
                }
                if self.x25519(self.e, &dh).is_none() {
                    return (out, ev);
                }
                let peer = Peer { nick: clean_nick(&nick), dh, kem, e, ck: None, fks: vec![], g: 0, n: 0, reported: 0, seen: now, hb: 0 };
                // Hello first: the newcomer must know us before our key frame arrives.
                if !reply {
                    out.extend(self.hello(true));
                }
                out.extend(self.keys_frames([(&id, &peer)].into_iter()));
                ev.push(Event::Join { nick: peer.nick.clone(), fp: fingerprint(&id) });
                self.peers.insert(id, peer);
            }
            Inner::Rekey { from, dh, kem, e, sig } => {
                let (Some(from), Some(dh), Some((kem_raw, kem))) = (unb64::<32>(&from), unb64::<32>(&dh), parse_ek(&kem)) else { return (out, ev) };
                if !self.verify(&from, &sig, &cat(&[b"cw4rekey", &self.room_id, &from, &be(e), &dh, &kem_raw])) || self.x25519(self.e, &dh).is_none() {
                    return (out, ev);
                }
                if let Some(p) = self.peers.get_mut(&from).filter(|p| e > p.e) {
                    (p.dh, p.kem, p.e, p.seen) = (dh, kem, e, now);
                }
            }
            Inner::Keys { from, se, g, n, items } => {
                let Some(from) = unb64::<32>(&from) else { return (out, ev) };
                let Some(p) = self.peers.get(&from) else { return (out, ev) };
                // Older generations are replays: accepting one would rewind the chain.
                if se != p.e || (p.ck.is_some() && g <= p.g) {
                    return (out, ev);
                }
                let me = b64(&self.id);
                let Some(it) = items.iter().find(|i| i.to == me) else { return (out, ev) };
                let (Ok(kct), Ok(nb), Ok(ctb)) = (B64.decode(&it.kct), B64.decode(&it.nonce), B64.decode(&it.ct)) else { return (out, ev) };
                let Some(k) = self.pair_recv(it.re, &p.dh, &kct) else { return (out, ev) };
                let ad = self.key_ad(&from, &self.id, se, it.re, g, n);
                let secret = open(&k, &nb, &ad, &ctb).map(Zeroizing::new);
                if let Some((ck, fk)) = secret.as_ref().filter(|v| v.len() == 64).map(|v| v.split_at(32)) {
                    let p = self.peers.get_mut(&from).expect("checked above");
                    (p.ck, p.g, p.n, p.reported, p.seen) = (Some(Zeroizing::new(ck.try_into().expect("32"))), g, n, n, now);
                    p.fks.insert(0, Zeroizing::new(fk.try_into().expect("32")));
                    p.fks.truncate(PEER_FKS);
                }
            }
            Inner::Msg { from, g, n, nonce, ct, sig } => {
                let Some(from) = unb64::<32>(&from) else { return (out, ev) };
                let (Ok(nb), Ok(ctb)) = (B64.decode(&nonce), B64.decode(&ct)) else { return (out, ev) };
                if !self.verify(&from, &sig, &cat(&[b"cw4msg", &self.room_id, &from, &be(g), &be(n), &nb, &ctb])) {
                    return (out, ev);
                }
                let Some(p) = self.peers.get_mut(&from) else { return (out, ev) };
                let Some(ck0) = p.ck.as_ref() else { return (out, ev) };
                // The sender never uses index u32::MAX (it rotates first).
                if g != p.g || n == u32::MAX || n < p.n || n - p.n > MAX_SKIP {
                    return (out, ev);
                }
                let mut ck = Zeroizing::new(**ck0);
                for _ in p.n..n {
                    ck = hmac(&ck, 2);
                }
                let Some(pt) = open(&hmac(&ck, 1), &nb, &cat(&[b"cw4msg", &from, &be(g), &be(n)]), &ctb) else { return (out, ev) };
                let pt = Zeroizing::new(pt);
                let fp = fingerprint(&from);
                if n > p.n.max(p.reported) {
                    ev.push(Event::Gap { nick: p.nick.clone(), fp: fp.clone(), missed: n - p.n.max(p.reported) });
                }
                (p.ck, p.n, p.reported, p.seen) = (Some(hmac(&ck, 2)), n + 1, p.reported.max(n + 1), now);
                let nick = p.nick.clone();
                self.on_body(nick, fp, &pt, now, &mut ev);
            }
            Inner::Hb { from, s, g, n, sig } => {
                let Some(from) = unb64::<32>(&from) else { return (out, ev) };
                if !self.verify(&from, &sig, &cat(&[b"cw4hb", &self.room_id, &from, &be(s), &be(g), &be(n)])) {
                    return (out, ev);
                }
                if let Some(p) = self.peers.get_mut(&from).filter(|p| s > p.hb) {
                    (p.hb, p.seen) = (s, now);
                    // The peer says it sent n messages on this chain: report any we never got.
                    if p.ck.is_some() && g == p.g && n > p.n.max(p.reported) {
                        ev.push(Event::Gap { nick: p.nick.clone(), fp: fingerprint(&from), missed: n - p.n.max(p.reported) });
                        p.reported = n;
                    }
                }
            }
            Inner::Bye { from, sig } => {
                let Some(from) = unb64::<32>(&from) else { return (out, ev) };
                if !self.verify(&from, &sig, &cat(&[b"cw4bye", &self.room_id, &from])) {
                    return (out, ev);
                }
                if !self.peers.contains_key(&from) {
                    return (out, ev);
                }
                ev.push(self.retire(&from));
                // The leaver knew our chain key and our pairwise keys: start fresh.
                out.extend(self.rotate());
            }
        }
        if self.exhausted {
            out.clear();
        }
        (out, ev)
    }
}

pub mod v5;
pub mod v5_session;
pub mod v5_client;

#[cfg(test)]
mod explore;

#[cfg(test)]
mod parsers;

#[cfg(test)]
mod tests {
    use super::*;

    /// Broadcast hub: deliver every frame to everyone but the sender, feed replies back in.
    fn pump(s: &mut [Session], mut q: Vec<(usize, Vec<u8>)>) -> Vec<Vec<Event>> {
        let mut evs: Vec<Vec<Event>> = s.iter().map(|_| vec![]).collect();
        while !q.is_empty() {
            let (from, f) = q.remove(0);
            for i in 0..s.len() {
                if i != from {
                    let (out, ev) = s[i].handle(&f, 0);
                    evs[i].extend(ev);
                    q.extend(out.into_iter().map(|o| (i, o)));
                }
            }
        }
        evs
    }

    fn send(s: &mut [Session], i: usize, t: &str) -> Vec<Vec<Event>> {
        let q = s[i].send(t, 0, false).unwrap().into_iter().map(|f| (i, f)).collect();
        pump(s, q)
    }

    fn texts(ev: &[Event]) -> Vec<&str> {
        ev.iter().filter_map(|e| if let Event::Msg { text, .. } = e { Some(text.as_str()) } else { None }).collect()
    }

    fn join(s: &mut Vec<Session>, secret: &[u8; 32], kw: &str, nick: &str) {
        s.push(Session::new(secret, kw, nick, 0));
        let i = s.len() - 1;
        let h = s[i].hello(false).unwrap();
        pump(s, vec![(i, h)]);
    }

    fn group(n: usize) -> (Vec<Session>, [u8; 32]) {
        let secret = new_secret();
        let mut s = vec![];
        for i in 0..n {
            join(&mut s, &secret, "", &format!("p{i}"));
        }
        (s, secret)
    }

    #[test]
    fn group_chat_history_replay_tamper() {
        let (mut s, secret) = group(2);
        assert_eq!(texts(&send(&mut s, 0, "ciao 🐺")[1]), vec!["ciao 🐺"]);

        // Newcomer cannot read history, but reads what follows.
        let old = s[0].send("prima", 0, false).unwrap().remove(0);
        join(&mut s, &secret, "", "c");
        assert!(texts(&s[2].handle(&old, 0).1).is_empty());
        let ev = send(&mut s, 0, "dopo");
        assert_eq!(texts(&ev[1]), vec!["dopo"]);
        assert_eq!(texts(&ev[2]), vec!["dopo"]);

        // Replay is rejected.
        let m = s[1].send("uno", 0, false).unwrap().remove(0);
        assert_eq!(texts(&s[0].handle(&m, 0).1), vec!["uno"]);
        assert!(s[0].handle(&m, 0).1.is_empty());

        // Tampered frame is dropped.
        let mut m = s[1].send("due", 0, false).unwrap().remove(0);
        m[100] ^= 1;
        assert!(s[0].handle(&m, 0).1.is_empty());

        // Wrong room secret sees nothing.
        let mut eve = Session::new(&new_secret(), "", "eve", 0);
        assert!(eve.handle(&s[0].send("x", 0, false).unwrap()[0], 0).1.is_empty());
    }

    #[test]
    fn keyword_separates_rooms() {
        let secret = new_secret();
        let a = Session::new(&secret, "lupo", "a", 0);
        let b = Session::new(&secret, " lupo ", "b", 0);
        let c = Session::new(&secret, "gatto", "c", 0);
        let d = Session::new(&secret, "", "d", 0);
        assert_eq!(a.room_hex(), b.room_hex());
        assert_ne!(a.room_hex(), c.room_hex());
        assert_ne!(a.room_hex(), d.room_hex());
        // NFC: "é" precomposed and decomposed are the same keyword.
        assert_eq!(Session::new(&secret, "caf\u{e9}", "x", 0).room_hex(), Session::new(&secret, "cafe\u{301}", "y", 0).room_hex());
        let nodes = vec!["http://a.onion".to_string(), "http://127.0.0.1:8081".to_string()];
        for (keyword, crowd, nodes) in [(false, false, vec![]), (true, false, vec![]), (true, true, nodes.clone()), (false, true, nodes)] {
            let f = Flags { keyword, crowd, nodes, cover: crowd, blur: keyword };
            assert_eq!(parse_fragment(&fragment(&secret, &f)), Some((secret, f)));
        }
        assert_eq!(parse_fragment(&format!("{}.x", fragment(&secret, &Flags::default()))), None);
        let bad = Flags { nodes: vec!["javascript:alert(1)".into()], ..Flags::default() };
        assert_eq!(parse_fragment(&fragment(&secret, &bad)), None);
        assert_eq!(a.route(true).len(), 2);
        assert_eq!(a.route(false), a.room_hex());
    }

    #[test]
    fn ttl_and_files() {
        let (mut s, _) = group(2);
        let q = s[0].send("vanish", 60, false).unwrap().into_iter().map(|f| (0, f)).collect();
        let ev = pump(&mut s, q);
        assert!(matches!(&ev[1][0], Event::Msg { ttl: 60, once: false, .. }));
        let q = s[0].send("peek", 0, true).unwrap().into_iter().map(|f| (0, f)).collect();
        assert!(matches!(&pump(&mut s, q)[1][0], Event::Msg { once: true, .. }));

        let data: Vec<u8> = (0..10_000u32).map(|i| (i * 7) as u8).collect();
        let frames = s[0].send_file("../../etc/passwd", "image/png", &data, 0, false).unwrap();
        assert_eq!(frames.len(), 1 + 5);
        let ev = pump(&mut s, frames.clone().into_iter().map(|f| (0, f)).collect());
        assert!(matches!(&ev[1][0], Event::FileStart { size: 10_000, .. }));
        match &ev[1][1] {
            Event::File { name, mime, data: got, .. } => {
                assert_eq!(name, "etcpasswd");
                assert_eq!(mime, "image/png");
                assert_eq!(got, &data);
            }
            e => panic!("{e:?}"),
        }
        // Chunks replayed after completion are ignored.
        assert!(pump(&mut s, vec![(0, frames[3].clone())])[1].is_empty());

        // A piece of the first file is lost: only the second, complete file is delivered.
        let f1 = s[0].send_file("a", "x/y", &[1u8; 3000], 0, false).unwrap();
        let f2 = s[0].send_file("b", "x/y", &[2u8; 3000], 0, false).unwrap();
        let ev = pump(&mut s, vec![(0, f1[0].clone()), (0, f1[1].clone()), (0, f2[0].clone()), (0, f2[1].clone()), (0, f2[2].clone())]);
        assert_eq!(ev[1].iter().filter(|e| matches!(e, Event::File { .. })).count(), 1);
        assert!(s[0].send_file("big", "x/y", &vec![0u8; MAX_FILE + 1], 0, false).is_err());
    }

    #[test]
    fn leave_rotates_and_excludes() {
        let (mut s, _) = group(3);
        let bye = s[2].bye();
        let ev = pump(&mut s, vec![(2, bye)]);
        assert!(matches!(ev[0][0], Event::Leave { .. }));
        let m = s[0].send("senza c", 0, false).unwrap().remove(0);
        assert!(s[2].handle(&m, 0).1.is_empty());
        assert_eq!(texts(&s[1].handle(&m, 0).1), vec!["senza c"]);
        assert_eq!(s[0].e, 1);
    }

    #[test]
    fn periodic_rekey_keeps_everyone_in_sync() {
        let (mut s, _) = group(3);
        for i in 0..200 {
            if i % 25 == 24 {
                let q = s[i % 3].rotate().into_iter().map(|f| (i % 3, f)).collect();
                pump(&mut s, q);
            }
            let ev = send(&mut s, i % 3, &format!("m{i}"));
            for (j, e) in ev.iter().enumerate() {
                if j != i % 3 {
                    assert_eq!(texts(e), vec![format!("m{i}").as_str()], "member {j} missed m{i}");
                    assert!(!e.iter().any(|x| matches!(x, Event::Gap { .. })));
                }
            }
        }
        assert!(s.iter().all(|x| x.e >= 2), "everyone rotated their X25519 key");
    }

    #[test]
    fn replayed_old_keys_cannot_rewind_a_chain() {
        let secret = new_secret();
        let mut a = Session::new(&secret, "", "a", 0);
        let mut b = Session::new(&secret, "", "b", 0);
        let hb = b.hello(false).unwrap();
        let out_a = a.handle(&hb, 0).0; // [hello reply, keys g=0]
        for f in &out_a {
            for r in b.handle(f, 0).0 {
                a.handle(&r, 0);
            }
        }
        let old_keys = out_a[1].clone();
        let m0 = a.send("vecchio", 0, false).unwrap();
        assert_eq!(texts(&b.handle(&m0[0], 0).1), vec!["vecchio"]);
        for f in a.rotate() {
            b.handle(&f, 0);
        }
        assert!(b.handle(&old_keys, 0).0.is_empty());
        assert!(texts(&b.handle(&m0[0], 0).1).is_empty(), "old message replay must stay dead");
        assert_eq!(texts(&b.handle(&a.send("nuovo", 0, false).unwrap()[0], 0).1), vec!["nuovo"]);
    }

    /// The Keys frame of the current generation, replayed once the chain has moved on, must not
    /// reset the chain: the epoch matches, so only the generation guard refuses it.
    #[test]
    fn replayed_current_keys_cannot_rewind_a_chain() {
        let secret = new_secret();
        let mut a = Session::new(&secret, "", "a", 0);
        let mut b = Session::new(&secret, "", "b", 0);
        let out_a = a.handle(&b.hello(false).unwrap(), 0).0; // [hello reply, keys g=0]
        for f in &out_a {
            for r in b.handle(f, 0).0 {
                a.handle(&r, 0);
            }
        }
        let keys = out_a[1].clone();
        let m0 = a.send("primo", 0, false).unwrap();
        assert_eq!(texts(&b.handle(&m0[0], 0).1), vec!["primo"]);
        assert!(b.handle(&keys, 0).0.is_empty());
        assert!(texts(&b.handle(&m0[0], 0).1).is_empty(), "the replayed Keys frame rewound the chain");
        assert_eq!(texts(&b.handle(&a.send("secondo", 0, false).unwrap()[0], 0).1), vec!["secondo"]);
    }

    /// A peer's announced keys, as the receiver holds them: what a replayed rekey must not change.
    fn announced(s: &Session, of: &Session) -> (u32, [u8; 32], u64) {
        let p = &s.peers[&of.id];
        (p.e, p.dh, p.seen)
    }

    /// P04, rekey: an older rekey replayed after a newer one is dropped. The receiver's record of the
    /// peer (epoch, X25519 key, last-seen time) is read directly, not inferred from emitted events.
    #[test]
    fn p04_replayed_rekey_cannot_rewind_the_announced_keys() {
        let (mut s, _) = group(2);
        let first = s[0].rotate();
        for f in &first {
            s[1].handle(f, 10);
        }
        let second = s[0].rotate();
        for f in &second {
            s[1].handle(f, 20);
        }
        let current = announced(&s[1], &s[0]);
        assert_eq!(current.0, 2, "setup: the receiver follows both rotations");
        for (name, rekey) in [("older", &first[0]), ("current", &second[0])] {
            let (out, ev) = s[1].handle(rekey, 999);
            assert!(out.is_empty() && ev.is_empty(), "a replayed {name} rekey produced output or events");
            assert_eq!(announced(&s[1], &s[0]), current, "a replayed {name} rekey changed the peer's announced keys or last-seen time");
        }
        assert_eq!(texts(&send(&mut s, 0, "still in sync")[1]), vec!["still in sync"]);
    }

    /// P04, heartbeat: an older heartbeat replayed later neither lowers the peer's counter nor refreshes
    /// the time the receiver last heard from it (which would keep a dead peer alive).
    #[test]
    fn p04_replayed_heartbeat_cannot_rewind_or_refresh_a_peer() {
        let (mut s, _) = group(2);
        let hb1 = s[0].tick(HEARTBEAT_MS).0.remove(0);
        let hb2 = s[0].tick(2 * HEARTBEAT_MS).0.remove(0);
        s[1].handle(&hb1, 1_000);
        s[1].handle(&hb2, 2_000);
        let id = s[0].id;
        let state = |x: &Session| (x.peers[&id].hb, x.peers[&id].seen);
        assert_eq!(state(&s[1]), (2, 2_000), "setup: the receiver holds the second heartbeat");
        for (name, hb) in [("older", &hb1), ("current", &hb2)] {
            let (out, ev) = s[1].handle(hb, 3_000);
            assert!(out.is_empty() && ev.is_empty(), "a replayed {name} heartbeat produced output or events");
            assert_eq!(state(&s[1]), (2, 2_000), "a replayed {name} heartbeat changed the peer's counter or last-seen time");
        }
    }

    /// P04, bye: after a departure, the signed bye replayed under the room key (the form a relay holding
    /// the link can send; under the leaver's own frame key it is already unreadable) does not retire a
    /// second time and does not rotate again. The receiver's epoch, generation and peer sets are read directly.
    #[test]
    fn p04_replayed_bye_cannot_retire_or_rotate_again() {
        let (mut s, _) = group(3);
        let bye = s[2].bye();
        let signed = s[0].unframe(&bye).expect("a has the leaver's frame key until the bye");
        let (out, ev) = s[0].handle(&bye, 0);
        assert!(matches!(ev[..], [Event::Leave { .. }]) && !out.is_empty(), "setup: the first bye retires and rotates");
        let state = |s: &Session| (s.e, s.g, s.peers.len(), s.retired.len());
        let before = state(&s[0]);
        assert_eq!(before, (1, 1, 1, 1), "setup: one rotation, one peer left, one retired");
        assert!(s[0].handle(&bye, 0).1.is_empty(), "the original bye is unreadable once the leaver's keys are dropped");
        let rewrapped = s[2].frame(&signed).expect("the leaver holds the room key");
        let (out, ev) = s[0].handle(&rewrapped, 0);
        assert!(out.is_empty() && ev.is_empty(), "a replayed bye produced output or events");
        assert_eq!(state(&s[0]), before, "a replayed bye retired again or rotated again");
    }

    /// Both sides send a burst before hearing each other, rotating twice inside it.
    /// Key frames addressed to older epochs, and frames under older frame keys, must still open.
    #[test]
    fn bursts_with_double_rotation_stay_in_sync() {
        let (mut s, _) = group(2);
        let mut a_out = vec![];
        let mut b_out = vec![];
        for i in 0..70 {
            if i == 30 || i == 60 {
                a_out.extend(s[0].rotate());
                b_out.extend(s[1].rotate());
            }
            a_out.extend(s[0].send(&format!("a{i}"), 0, false).unwrap());
            b_out.extend(s[1].send(&format!("b{i}"), 0, false).unwrap());
        }
        let (mut got_a, mut got_b) = (vec![], vec![]);
        let (mut back_a, mut back_b) = (vec![], vec![]);
        for f in &b_out {
            let (o, e) = s[0].handle(f, 0);
            back_a.extend(o);
            got_a.extend(e);
        }
        for f in a_out.iter().chain(&back_a) {
            let (o, e) = s[1].handle(f, 0);
            back_b.extend(o);
            got_b.extend(e);
        }
        for f in &back_b {
            got_a.extend(s[0].handle(f, 0).1);
        }
        assert_eq!(texts(&got_a).len(), 70, "a got {:?}", texts(&got_a).last());
        assert_eq!(texts(&got_b).len(), 70, "b got {:?}", texts(&got_b).last());
        assert!(s[0].e >= 2 && s[1].e >= 2);
    }

    #[test]
    fn gaps_are_reported_once_including_tail_drops() {
        let (mut s, _) = group(2);
        let _lost = s[0].send("perso", 0, false).unwrap();
        let m = s[0].send("arrivato", 0, false).unwrap().remove(0);
        let ev = s[1].handle(&m, 0).1;
        assert!(matches!(ev[0], Event::Gap { missed: 1, .. }));
        assert_eq!(texts(&ev), vec!["arrivato"]);

        // Tail drop: nothing follows the lost messages, the heartbeat reveals them.
        let _lost = s[0].send("perso 2", 0, false).unwrap();
        let _lost = s[0].send("perso 3", 0, false).unwrap();
        let (hb, _) = s[0].tick(HEARTBEAT_MS);
        let ev = s[1].handle(&hb[0], HEARTBEAT_MS).1;
        assert!(matches!(ev[0], Event::Gap { missed: 2, .. }));
        // The next message does not report the same two again.
        let m = s[0].send("ok", 0, false).unwrap().remove(0);
        let ev = s[1].handle(&m, HEARTBEAT_MS).1;
        assert_eq!(ev.len(), 1);
        assert_eq!(texts(&ev), vec!["ok"]);
    }

    #[test]
    fn heartbeat_keeps_alive_silence_expires() {
        let (mut s, _) = group(2);
        let (hb, _) = s[1].tick(HEARTBEAT_MS);
        assert_eq!(hb.len(), 1);
        s[0].handle(&hb[0], HEARTBEAT_MS);
        assert!(s[0].tick(HEARTBEAT_MS + EXPIRE_MS).1.is_empty());
        let (out, ev) = s[0].tick(HEARTBEAT_MS + EXPIRE_MS + 1);
        assert!(matches!(ev[0], Event::Leave { .. }));
        assert!(!out.is_empty(), "expiry triggers a rotation");
        s[0].handle(&hb[0], HEARTBEAT_MS + EXPIRE_MS + 2);
        assert!(s[0].peers.is_empty(), "a replayed heartbeat resurrects nobody");
    }

    #[test]
    fn safety_code_matches_only_with_same_view() {
        let (mut s, secret) = group(3);
        let code = s[0].safety_code();
        assert_eq!(code, s[1].safety_code());
        assert_eq!(code, s[2].safety_code());
        assert_eq!(code.len(), 19);
        let emo = s[0].safety_emoji();
        assert_eq!(emo.chars().count(), 8);
        assert_eq!(emo, s[2].safety_emoji());
        assert_eq!(SAS_EMOJI.chars().count(), 256);
        assert!(code.bytes().all(|b| b == b'-' || B32.contains(&b)));
        assert_ne!(Session::new(&secret, "", "x", 0).safety_code(), code);
        let pad = s[1].pad();
        assert!(s[0].handle(&pad, 0) == (vec![], vec![]));
    }

    /// Stable-toolchain fuzzing: hostile inner JSON, correctly encrypted, must never panic.
    #[test]
    fn hostile_frames_never_panic() {
        let (mut s, _) = group(2);
        let seeds: Vec<Vec<u8>> = vec![
            br#"{"t":"msg","from":"","g":0,"n":4294967295,"nonce":"","ct":"","sig":""}"#.to_vec(),
            br#"{"t":"keys","from":"AA","se":0,"g":0,"n":0,"items":[{"to":"","re":4294967295,"nonce":"","ct":""}]}"#.to_vec(),
            br#"{"t":"chunk","fid":"AAAAAAAAAAAAAAAAAAAAAA","i":4294967295,"nonce":"","ct":""}"#.to_vec(),
            br#"{"t":"hello","id":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","dh":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","e":0,"nick":"","reply":false,"sig":""}"#.to_vec(),
            br#"{"t":"hb","from":"x","s":1,"g":1,"n":1,"sig":"y"}"#.to_vec(),
            br#"{"t":"pad"}"#.to_vec(),
        ];
        let mut rng = 0x9E3779B97F4A7C15u64;
        for round in 0..5_000 {
            let mut j = seeds[round % seeds.len()].clone();
            for _ in 0..(round % 6) {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let pos = (rng as usize) % j.len();
                j[pos] = (rng >> 32) as u8;
            }
            let f = s[0].frame_bytes(&s[0].room_key, &j).unwrap();
            let _ = s[1].handle(&f, 0);
        }
        // Valid frames from real members, mutated after encryption, are dropped too.
        let real = s[0].send_file("f", "a/b", &[7u8; 5000], 0, false).unwrap();
        for f in &real {
            for k in [0, 11, 12, 500, FRAME - 1] {
                let mut m = f.clone();
                m[k] ^= 0x80;
                assert!(s[1].handle(&m, 0).1.is_empty());
            }
        }
    }

    #[test]
    fn cover_clock_is_noisy_and_bounded() {
        let mut c = CoverClock::default();
        let gaps: Vec<u64> = (0..20_000).map(|_| c.next_gap_ms()).collect();
        assert!(gaps.iter().all(|&g| (40..=1000).contains(&g)));
        let mean = gaps.iter().sum::<u64>() as f64 / gaps.len() as f64;
        assert!((60.0..180.0).contains(&mean), "mean {mean}");
        let distinct: std::collections::HashSet<_> = gaps.iter().collect();
        assert!(distinct.len() > 200);
        // At most 25 frames in any one second, under the relay's limit of 30.
        let mut t = 0u64; let ts: Vec<u64> = gaps.iter().map(|g| { t += g; t }).collect();
        let mut j = 0;
        for i in 0..ts.len() { while ts[i] - ts[j] >= 1000 { j += 1 } assert!(i - j < 26) }
    }

    #[test]
    fn quiet_box_still_rotates_on_a_random_timer() {
        let (mut s, _) = group(2);
        let mut evs = vec![];
        // Nobody writes for 13 minutes; heartbeats keep both alive.
        for t in (1..=40u64).map(|k| k * HEARTBEAT_MS) {
            for i in 0..2 {
                let mut q: Vec<(usize, Vec<u8>)> = s[i].tick(t).0.into_iter().map(|f| (i, f)).collect();
                while !q.is_empty() {
                    let (from, f) = q.remove(0);
                    let (out, ev) = s[1 - from].handle(&f, t);
                    evs.extend(ev);
                    q.extend(out.into_iter().map(|o| (1 - from, o)));
                }
            }
        }
        assert!(evs.is_empty(), "no leave, no gap");
        assert!(s[0].e >= 2 && s[1].e >= 2, "both rotated at least twice: {} {}", s[0].e, s[1].e);
        assert_ne!(s[0].rekey_at, s[1].rekey_at, "the timers are random");
        assert_eq!(texts(&send(&mut s, 0, "still here")[1]), vec!["still here"]);
        assert_eq!(texts(&send(&mut s, 1, "me too")[0]), vec!["me too"]);
    }

    #[test]
    fn link_and_keyword_alone_never_show_traffic() {
        let secret = new_secret();
        let mut s = vec![];
        for n in ["a", "b", "c"] {
            join(&mut s, &secret, "kw", n);
        }
        // Holds link and keyword but never knocks: sees the box, not the talk.
        let lurker = Session::new(&secret, "kw", "eve", 0);
        let mut frames = vec![];
        frames.extend(s[0].send("segreto", 0, false).unwrap());
        frames.extend(s[1].send_file("x.txt", "text/plain", &[7u8; 5000], 0, false).unwrap());
        frames.push(s[2].pad());
        frames.push(s[2].pad());
        frames.extend(s[0].tick(HEARTBEAT_MS).0);
        frames.extend(s[1].rotate());
        frames.push(s[2].bye());
        let seen: Vec<&str> = frames.iter().filter_map(|f| lurker.unframe(f)).map(|m| match m {
            Inner::Hello { .. } => "hello", Inner::Rekey { .. } => "rekey", Inner::Keys { .. } => "keys", _ => "TRAFFIC",
        }).collect();
        assert!(seen.contains(&"rekey") && !seen.contains(&"TRAFFIC"), "{seen:?}");
        // Members still read everything, across the rotation and its new frame key.
        let mut q: Vec<(usize, Vec<u8>)> = s[1].rotate().into_iter().map(|f| (1, f)).collect();
        q.extend(s[1].send("dopo la rotazione", 0, false).unwrap().into_iter().map(|f| (1, f)));
        let ev = pump(&mut s, q);
        assert_eq!(texts(&ev[0]), vec!["dopo la rotazione"]);
        assert_eq!(texts(&ev[2]), vec!["dopo la rotazione"]);
    }

    #[test]
    fn chaff_and_real_messages_look_the_same_and_vanish() {
        let (mut s, _) = group(2);
        let mut frames = vec![s[0].pad()];
        frames.extend(s[0].send("vero", 0, false).unwrap());
        frames.push(s[0].pad());
        frames.extend(s[0].send_file("f.bin", "", &[1u8; 3000], 0, false).unwrap());
        // Even with the sender's frame key (a member's old state), every frame is a msg of one size.
        let shapes: Vec<(usize, bool)> = frames.iter().map(|f| match s[1].unframe(f) {
            Some(Inner::Msg { ct, .. }) => (ct.len(), true),
            _ => (0, false),
        }).collect();
        assert!(shapes.iter().all(|&(l, m)| m && l == shapes[0].0), "{shapes:?}");
        let mut ev = vec![];
        for f in &frames {
            ev.extend(s[1].handle(f, 0).1);
        }
        assert_eq!(texts(&ev), vec!["vero"]);
        assert!(ev.iter().any(|e| matches!(e, Event::File { data, .. } if data.len() == 3000)));
        assert!(!ev.iter().any(|e| matches!(e, Event::Gap { .. })), "chaff advances the chain, no false gaps");
    }

    #[test]
    fn largest_file_piece_fits_the_fixed_body() {
        let (mut s, _) = group(2);
        let frames = s[0].send_file("big", "", &vec![9u8; MAX_FILE], 0, false).unwrap();
        assert_eq!(frames.len(), 1 + MAX_FILE.div_ceil(CHUNK));
        assert!(frames.iter().all(|f| f.len() == FRAME));
    }

    #[test]
    fn departed_members_cannot_be_replayed_back() {
        let secret = new_secret();
        let mut a = Session::new(&secret, "", "a", 0);
        let mut b = Session::new(&secret, "", "b", 0);
        let hello_b = b.hello(false).unwrap();
        let mut replay = vec![hello_b.clone()];
        for f in a.handle(&hello_b, 0).0 {
            let back = b.handle(&f, 0).0;
            replay.extend(back.iter().cloned());
            for r in back {
                a.handle(&r, 0);
            }
        }
        let m = b.send("una volta sola", 30, true).unwrap();
        assert_eq!(a.handle(&m[0], 0).1.len(), 1);
        replay.extend(m);
        // b goes silent and times out; a relay then replays everything b ever sent.
        assert!(matches!(a.tick(EXPIRE_MS + 1).1[..], [Event::Leave { .. }]));
        for f in &replay {
            assert!(a.handle(f, EXPIRE_MS + 2).1.is_empty(), "replay brought something back");
        }
        assert!(a.peers.is_empty());
    }

    #[test]
    fn stalled_or_orphaned_transfers_free_their_slots() {
        let (mut s, _) = group(3);
        // c announces many files and never sends the pieces.
        let mut q = vec![];
        for k in 0..10 {
            let f = s[2].send_file(&format!("f{k}"), "", &[k as u8; 5000], 0, false).unwrap();
            q.push((2, f[0].clone()));
        }
        pump(&mut s, q);
        assert_eq!(s[0].incoming.len(), MAX_INCOMING_PER_PEER, "one member cannot take every slot");
        // Another member's file still gets through.
        let f = s[1].send_file("ok", "", &[1u8; 5000], 0, false).unwrap();
        let ev = pump(&mut s, f.into_iter().map(|x| (1, x)).collect());
        assert!(ev[0].iter().any(|e| matches!(e, Event::File { name, .. } if name == "ok")));
        // Stalled transfers expire; a leaver's transfers go with it.
        for x in s.iter_mut() {
            x.tick(STALL_MS + 1);
        }
        assert!(s[0].incoming.is_empty() && s[1].incoming.is_empty());
        let f = s[2].send_file("half", "", &[3u8; 5000], 0, false).unwrap();
        pump(&mut s, vec![(2, f[0].clone())]);
        assert_eq!(s[1].incoming.len(), 1);
        let bye = s[2].bye();
        pump(&mut s, vec![(2, bye)]);
        assert!(s[1].incoming.is_empty());
    }

    /// P01: a frame that opens under the sender's frame key but carries a forged inner signature
    /// is dropped by the Ed25519 check alone, and does not move the receiver's ratchet.
    #[test]
    fn forged_inner_signature_is_dropped_by_ed25519() {
        let (mut s, _) = group(2);
        let real = s[1].send("real", 0, false).unwrap().remove(0);
        let Some(Inner::Msg { from, g, n, nonce, ct, .. }) = s[0].unframe(&real) else { panic!("msg") };
        let sig = s[1].sign(b"something else");
        let forged = s[1].frame_own(&Inner::Msg { from, g, n, nonce, ct, sig }).unwrap();
        assert!(s[0].unframe(&forged).is_some(), "outer layer must open, so only the signature can reject it");
        assert_eq!(s[0].handle(&forged, 0), (vec![], vec![]));
        assert_eq!(texts(&s[0].handle(&real, 0).1), vec!["real"]);
    }

    /// C04: a correctly signed hello or rekey with a low-order X25519 key is refused.
    #[test]
    fn non_contributory_x25519_keys_are_refused() {
        let (mut s, secret) = group(2);
        let eve = Session::new(&secret, "", "eve", 0);
        let (_, kem) = eve.keys.public();
        for dh in [[0u8; 32], { let mut one = [0u8; 32]; one[0] = 1; one }] {
            let sig = eve.sign(&cat(&[b"cw4hello", &eve.room_id, &be(0), &dh, &kem, b"eve"]));
            let hello = eve.frame(&Inner::Hello { id: b64(&eve.id), dh: b64(&dh), kem: b64(&kem), e: 0, nick: "eve".into(), reply: false, sig }).unwrap();
            assert_eq!(s[0].handle(&hello, 0), (vec![], vec![]));
            let id1 = s[1].id;
            let sig = s[1].sign(&cat(&[b"cw4rekey", &s[1].room_id, &id1, &be(9), &dh, &kem]));
            let rekey = s[1].frame(&Inner::Rekey { from: b64(&id1), dh: b64(&dh), kem: b64(&kem), e: 9, sig }).unwrap();
            s[0].handle(&rekey, 0);
            assert_eq!(s[0].peers[&id1].e, 0, "rekey with a low-order key must not be adopted");
        }
        assert_eq!(s[0].peers.len(), 1);
    }

    /// C04: an ML-KEM encapsulation key outside the modulus (FIPS 203 section 7.2) is refused in a
    /// signed hello or rekey; the boundary q - 1 = 3328 and any rho (last 32 bytes) are accepted;
    /// either way the next rotation advances the epoch and sends a rekey and a Keys frame. Same
    /// vectors as the C04 block of test/counterexamples.mjs (the JS client stored such a rekey and
    /// then failed every rotation).
    #[test]
    fn out_of_modulus_kem_keys_are_refused() {
        // Coefficient j (0..767) set to c. ByteDecode12: two 12-bit coefficients per 3 bytes,
        // little-endian; bytes 1152..1183 are rho, not coefficients.
        fn coef(k: &[u8], j: usize, c: u16) -> Vec<u8> {
            let (mut b, i) = (k.to_vec(), 3 * (j / 2));
            if j % 2 == 0 {
                (b[i], b[i + 1]) = (c as u8, (b[i + 1] & 0xf0) | (c >> 8) as u8);
            } else {
                (b[i + 1], b[i + 2]) = ((b[i + 1] & 0x0f) | ((c & 0x0f) << 4) as u8, (c >> 4) as u8);
            }
            b
        }
        let mut cases: Vec<(String, Box<dyn Fn(&[u8]) -> Vec<u8>>, bool)> = vec![];
        for j in [0usize, 1, 766, 767] {
            for (c, valid) in [(3328u16, true), (3329, false), (0xfff, false)] {
                cases.push((format!("coefficient {j} = {c}"), Box::new(move |k: &[u8]| coef(k, j, c)), valid));
            }
        }
        cases.push(("rho all 0xff".into(), Box::new(|k: &[u8]| { let mut b = k.to_vec(); b[1152..].fill(0xff); b }), true));
        for (name, edit, valid) in cases {
            let (mut s, secret) = group(2);
            let eve = Session::new(&secret, "", "eve", 0);
            let (dh, kem) = eve.keys.public();
            let kem = edit(&kem);
            let sig = eve.sign(&cat(&[b"cw4hello", &eve.room_id, &be(0), &dh, &kem, b"eve"]));
            let hello = eve.frame(&Inner::Hello { id: b64(&eve.id), dh: b64(&dh), kem: b64(&kem), e: 0, nick: "eve".into(), reply: false, sig }).unwrap();
            let (out, _) = s[0].handle(&hello, 0);
            assert_eq!((out.len(), s[0].peers.len() == 2), (if valid { 2 } else { 0 }, valid), "hello, {name}");
            if valid {
                assert!(matches!(s[0].unframe(&out[0]), Some(Inner::Hello { .. })), "hello reply, {name}");
                assert!(matches!(s[0].unframe(&out[1]), Some(Inner::Keys { .. })), "hello Keys, {name}");
            }
            let id1 = s[1].id;
            let (dh1, kem1) = s[1].keys.public();
            let kem1 = edit(&kem1);
            let sig = s[1].sign(&cat(&[b"cw4rekey", &s[1].room_id, &id1, &be(9), &dh1, &kem1]));
            let rekey = s[1].frame(&Inner::Rekey { from: b64(&id1), dh: b64(&dh1), kem: b64(&kem1), e: 9, sig }).unwrap();
            assert_eq!(s[0].handle(&rekey, 0), (vec![], vec![]), "rekey, {name}");
            assert_eq!(s[0].peers[&id1].e == 9, valid, "rekey stored, {name}");
            let e0 = s[0].e;
            let rot = s[0].rotate();
            assert!(s[0].e == e0 + 1 && rot.len() >= 2, "rotation after {name}: epoch {e0} -> {}, {} frames", s[0].e, rot.len());
            assert!(matches!(s[0].unframe(&rot[0]), Some(Inner::Rekey { .. })), "rotation rekey, {name}");
            assert!(rot[1..].iter().all(|f| matches!(s[0].unframe(f), Some(Inner::Keys { .. }))), "rotation Keys, {name}");
        }
    }

    // Known counterexamples. Each test asserts that the flaw is
    // still there, so it fails the day the flaw is fixed: then invert it into a regression test.

    /// P05b: retirement is local. Alice leaves, Bob retires her, Charlie joins later. The relay
    /// replays Alice's old hello to Charlie, who admits her and hands her his chain and frame key:
    /// Alice, who kept her old state, reads Charlie's new messages. Bob never readmits her.
    #[test]
    fn counterexample_p05b_newcomer_readmits_a_departed_member() {
        let (mut s, secret) = group(1);
        let (mut alice, mut bob) = (s.remove(0), Session::new(&secret, "", "bob", 0));
        let alice_hello = alice.hello(false).unwrap();
        let mut both = vec![alice, bob];
        pump(&mut both, vec![(0, alice_hello.clone())]);
        (alice, bob) = (both.remove(0), both.remove(0));
        bob.handle(&alice.bye(), 0);
        assert!(bob.peers.is_empty() && bob.retired.len() == 1);

        let mut charlie = Session::new(&secret, "", "charlie", 0);
        let mut live = vec![bob, charlie];
        let h = live[1].hello(false).unwrap();
        pump(&mut live, vec![(1, h.clone())]);
        // Alice only listens: she learns Charlie from his hello, and whatever she answers is dropped.
        alice.handle(&h, 0);
        (bob, charlie) = (live.remove(0), live.remove(0));

        let (keys_to_alice, ev) = charlie.handle(&alice_hello, 0);
        assert!(matches!(&ev[..], [Event::Join { .. }]), "replayed hello admitted");
        for f in &keys_to_alice {
            alice.handle(f, 0);
        }
        let m = charlie.send("for bob only", 0, false).unwrap().remove(0);
        assert_eq!(texts(&alice.handle(&m, 0).1), vec!["for bob only"], "departed member reads new traffic");
        assert_eq!(texts(&bob.handle(&m, 0).1), vec!["for bob only"]);
        assert_ne!(bob.safety_code(), charlie.safety_code(), "only the safety code shows it");
    }

    /// Audit item 10 (fixed), Rust side of a shared vector (JS side in `test/counterexamples.mjs`;
    /// the full set is the parser corpus, `parsers.rs`): frames with a valid signature that only
    /// the JS client used to accept. A hello without `reply` (not signed), with `e` written as
    /// `0.0`, or with a repeated key; a message body whose ttl is a string, dropped after the
    /// ratchet advanced. Both clients drop them.
    #[test]
    fn audit10_frames_js_used_to_accept() {
        let secret = new_secret();
        let b = Session::new(&secret, "", "b", 0);
        let f = b.hello(false).unwrap();
        let p = open(&b.room_key, &f[..12], &b.room_id, &f[12..]).unwrap();
        let len = u32::from_be_bytes(p[..4].try_into().unwrap()) as usize;
        let hello = String::from_utf8(p[4..4 + len].to_vec()).unwrap();
        assert!(hello.contains(r#""e":0,"#) && hello.contains(r#","reply":false,"#));
        for (name, j) in [
            ("control", hello.clone()),
            ("no reply", hello.replace(r#","reply":false"#, "")),
            ("e as 0.0", hello.replace(r#""e":0,"#, r#""e":0.0,"#)),
            ("repeated key", hello.replace(r#","reply":false"#, r#","reply":false,"reply":false"#)),
        ] {
            let mut a = Session::new(&secret, "", "a", 0);
            let joined = a.handle(&b.frame_bytes(&b.room_key, j.as_bytes()).unwrap(), 0).1.iter().any(|e| matches!(e, Event::Join { .. }));
            assert_eq!(joined, name == "control", "{name}");
        }

        let (mut s, _) = group(2);
        let j = br#"{"text":"hi","ttl":"x"}"#;
        let a = &s[0];
        let mut pt = vec![0u8; BODY];
        pt[..4].copy_from_slice(&(j.len() as u32).to_be_bytes());
        pt[4..4 + j.len()].copy_from_slice(j);
        let (nonce, ct) = seal(&hmac(&a.ck, 1), &cat(&[b"cw4msg", &a.id, &be(a.g), &be(a.n)]), &pt);
        let sig = a.sign(&cat(&[b"cw4msg", &a.room_id, &a.id, &be(a.g), &be(a.n), &nonce, &ct]));
        let f = a.frame_own(&Inner::Msg { from: b64(&a.id), g: a.g, n: a.n, nonce: b64(&nonce), ct: b64(&ct), sig }).unwrap();
        let before = s[1].peers[&s[0].id].n;
        assert!(texts(&s[1].handle(&f, 0).1).is_empty());
        assert_eq!(s[1].peers[&s[0].id].n, before + 1, "the chain advanced");
    }

    /// P13: box rules live only in the link fragment. Two links with the same secret and different
    /// rules open the same room, with the same safety code.
    #[test]
    fn counterexample_p13_rules_are_not_agreed() {
        let secret = new_secret();
        let strict = fragment(&secret, &Flags { cover: true, blur: true, ..Flags::default() });
        let loose = fragment(&secret, &Flags::default());
        let (a, fa) = parse_fragment(&strict).unwrap();
        let (b, fb) = parse_fragment(&loose).unwrap();
        assert_ne!(fa, fb);
        let mut s = vec![Session::new(&a, "", "strict", 0), Session::new(&b, "", "loose", 0)];
        assert_eq!(s[0].room_hex(), s[1].room_hex());
        let h = s[0].hello(false).unwrap();
        pump(&mut s, vec![(0, h)]);
        assert_eq!(s[0].safety_code(), s[1].safety_code());
    }

    /// C02: Rust and JavaScript trim the same set around a keyword (same vectors in
    /// test/counterexamples.mjs, which also checks the JS side).
    #[test]
    fn keyword_trim_matches_js() {
        let secret = new_secret();
        let room = |k: &str| Session::new(&secret, k, "x", 0).room_hex();
        let plain = room("lupo");
        for k in ["lupo\u{85}", "\u{feff}lupo", "\u{3000}lupo\u{2029}", "\tlupo\u{a0}"] {
            assert_eq!(room(k), plain, "{k:?}");
        }
        assert_ne!(room("lu po"), plain);
        assert_ne!(room("lupo\u{200b}"), plain, "zero-width space is not a space");
    }

    /// D4 helper: `a` starts with its chain index at `n`, then `b` joins and learns it.
    fn pair_at_index(n: u32) -> Vec<Session> {
        let secret = new_secret();
        let mut s = vec![];
        join(&mut s, &secret, "", "a");
        s[0].n = n;
        join(&mut s, &secret, "", "b");
        s
    }

    /// D4: an index is never reused and never wraps: at n == u32::MAX the sender rotates first.
    #[test]
    fn d4_message_index_exhaustion_rotates() {
        let mut s = pair_at_index(u32::MAX - 1);
        assert_eq!(texts(&send(&mut s, 0, "last on the old chain")[1]), vec!["last on the old chain"]);
        assert_eq!((s[0].g, s[0].n), (0, u32::MAX), "the sender is at the reserved index after its last send on the old chain");
        assert_eq!(texts(&send(&mut s, 0, "first on the new chain")[1]), vec!["first on the new chain"], "the first send after the reserved index must be delivered on the new chain");
        assert_eq!((s[0].e, s[0].g, s[0].n), (1, 1, 1), "the send at the reserved index must rotate: epoch 1, generation 1, index 1");
        let a = s[0].id;
        assert_eq!((s[1].peers[&a].g, s[1].peers[&a].n), (1, 1), "the receiver follows the new chain, not the reserved index");
    }

    /// D4: a file whose pieces cross the end of the chain arrives whole; the rotation frames sit
    /// between its pieces in the order a FIFO client queue sends them.
    #[test]
    fn d4_file_across_index_exhaustion_arrives_whole() {
        let mut s = pair_at_index(u32::MAX - 2);
        let data: Vec<u8> = (0..5000u32).map(|i| i as u8).collect(); // announcement + 3 pieces
        let q = s[0].send_file("f", "application/octet-stream", &data, 0, false).unwrap().into_iter().map(|f| (0, f)).collect();
        let ev = pump(&mut s, q);
        assert!(ev[1].iter().any(|e| matches!(e, Event::File { data: d, .. } if *d == data)), "the file crossing the end of the chain did not arrive whole");
        assert_eq!(s[0].g, 1, "the sender must have rotated once while the file was cut into pieces");
    }

    /// D4: pieces already queued when a timed rotation happens still arrive (FIFO queue).
    #[test]
    fn d4_queued_file_survives_a_rotation() {
        let (mut s, _) = group(2);
        let data = vec![7u8; 5000];
        let mut q: Vec<(usize, Vec<u8>)> = s[0].send_file("f", "x/y", &data, 0, false).unwrap().into_iter().map(|f| (0, f)).collect();
        s[0].rekey_at = 1; // timed rotation due now; no heartbeat or peer timeout at t = 1 ms
        q.extend(s[0].tick(1).0.into_iter().map(|f| (0, f)));
        assert_eq!(s[0].g, 1, "the timed rotation did not run, so the case is not exercised");
        let ev = pump(&mut s, q);
        assert!(ev[1].iter().any(|e| matches!(e, Event::File { data: d, .. } if *d == data)), "a file queued before a timed rotation did not arrive");
        assert_eq!(texts(&send(&mut s, 0, "after")[1]), vec!["after"], "the chain after the timed rotation does not deliver");
    }

    /// D4: when the epoch or generation is exhausted the session cannot rotate, so it stops
    /// sending: no messages, hellos, key frames or heartbeats; padding carries no key material.
    #[test]
    fn d4_epoch_exhaustion_stops_sending() {
        let (mut s, secret) = group(2);
        (s[0].e, s[0].g) = (u32::MAX, u32::MAX);
        let bye = s[1].bye();
        let (out, ev) = s[0].handle(&bye, 0);
        assert!(matches!(ev[..], [Event::Leave { .. }]));
        assert!(out.is_empty(), "no rekey or key frames under a chain the leaver knew");
        assert_eq!((s[0].e, s[0].g), (u32::MAX, u32::MAX), "the epoch and generation must stay at their end: they must not wrap");
        assert!(s[0].send("x", 0, false).is_err());
        assert!(s[0].send_file("f", "x/y", b"x", 0, false).is_err());
        assert!(s[0].hello(false).is_err());
        assert!(s[0].tick(HEARTBEAT_MS).0.is_empty());
        let c = Session::new(&secret, "", "c", 0);
        let h = c.hello(false).unwrap();
        assert!(s[0].handle(&h, 0).0.is_empty());
        let pad = s[0].pad();
        assert_eq!(pad.len(), FRAME);
        assert!(s[1].handle(&pad, 0).1.is_empty());
    }

    /// D4: the heartbeat counter never wraps; at its end the session stops sending.
    #[test]
    fn d4_heartbeat_exhaustion_stops_sending() {
        let (mut s, _) = group(2);
        s[0].hb_s = u32::MAX;
        assert!(s[0].tick(HEARTBEAT_MS).0.is_empty(), "a heartbeat went out at the end of the counter");
        assert_eq!(s[0].hb_s, u32::MAX, "the heartbeat counter must stay at its end: it must not wrap");
        assert!(s[0].send("x", 0, false).is_err(), "a session whose heartbeat counter ended must stop sending");
    }

    /// D4: a file that would need more indexes than an exhausted-epoch chain has left is refused
    /// before any frame is made, so no announcement goes out without its pieces.
    #[test]
    fn d4_file_refused_when_the_last_chain_is_too_short() {
        let mut s = pair_at_index(u32::MAX - 2);
        s[0].e = u32::MAX; // no rotation left; g unchanged so b still follows the chain
        assert!(s[0].send_file("f", "x/y", &[1u8; 5000], 0, false).is_err(), "a file longer than the last chain was accepted");
        assert_eq!(s[0].n, u32::MAX - 2, "a refused file consumed indexes");
        assert_eq!(texts(&send(&mut s, 0, "still fits")[1]), vec!["still fits"]);
    }

    /// What `send_body` would emit at index `s.n` without the exhaustion check.
    fn forge_msg(s: &Session, text: &str) -> Vec<u8> {
        let j = serde_json::to_vec(&Body { text: Some(text.into()), ..Body::default() }).unwrap();
        let mut pt = vec![0u8; BODY];
        pt[..4].copy_from_slice(&(j.len() as u32).to_be_bytes());
        pt[4..4 + j.len()].copy_from_slice(&j);
        let (nonce, ct) = seal(&hmac(&s.ck, 1), &cat(&[b"cw4msg", &s.id, &be(s.g), &be(s.n)]), &pt);
        let sig = s.sign(&cat(&[b"cw4msg", &s.room_id, &s.id, &be(s.g), &be(s.n), &nonce, &ct]));
        s.frame_own(&Inner::Msg { from: b64(&s.id), g: s.g, n: s.n, nonce: b64(&nonce), ct: b64(&ct), sig }).unwrap()
    }

    /// D4 receiver side: index u32::MAX is never valid, so a frame claiming it is dropped.
    /// Before the fix such a frame was accepted once; its replay was already refused, because
    /// the chain key had advanced. The replay check here guards the new rule, not an old bug.
    #[test]
    fn d4_receiver_refuses_the_last_index() {
        let mut s = pair_at_index(u32::MAX - 1);
        send(&mut s, 0, "ok");
        assert_eq!(s[0].n, u32::MAX);
        let f = forge_msg(&s[0], "at the last index");
        let a = s[0].id;
        let before = (s[1].peers[&a].g, s[1].peers[&a].n);
        let first = s[1].handle(&f, 0).1;
        let replay = s[1].handle(&f, 0).1;
        assert!(texts(&first).is_empty() && texts(&replay).is_empty(), "a frame at the reserved index was delivered");
        assert_eq!((s[1].peers[&a].g, s[1].peers[&a].n), before, "a frame at the reserved index moved the receiver's chain position");
    }

    /// Urgent frames go after the urgent ones already at the head, ahead of the rest, in the order they came; the others keep theirs, and the
    /// bound counts them all.
    #[test]
    fn urgent_frames_go_ahead_in_their_order() {
        let mut q = VecDeque::new();
        let urgent = |f: &[u8]| f[0] >= 100;
        enqueue_with(&mut q, vec![vec![1], vec![2]], urgent).unwrap();
        enqueue_with(&mut q, vec![vec![100], vec![3]], urgent).unwrap();
        enqueue_with(&mut q, vec![vec![101], vec![4]], urgent).unwrap();
        assert_eq!(q.iter().map(|f| f[0]).collect::<Vec<_>>(), vec![100, 101, 1, 2, 3, 4]);
        q.pop_front();
        enqueue_with(&mut q, vec![vec![102], vec![5], vec![103]], urgent).unwrap();
        assert_eq!(q.iter().map(|f| f[0]).collect::<Vec<_>>(), vec![101, 102, 103, 1, 2, 3, 4, 5], "two urgent frames of one batch keep their order");
        let room = MAX_QUEUE - q.len();
        assert!(enqueue_with(&mut q, vec![vec![103]; room + 1], urgent).is_err());
        assert_eq!(q.len(), MAX_QUEUE - room, "a refused batch places nothing");
    }

    #[test]
    fn d3_send_queue_is_bounded() {
        let mut q = VecDeque::new();
        assert!(enqueue(&mut q, vec![vec![0u8; 1]; MAX_QUEUE - 1]).is_ok());
        assert!(enqueue(&mut q, vec![vec![0u8; 1]; 2]).is_err());
        assert_eq!(q.len(), MAX_QUEUE - 1, "a refused batch appends nothing");
        assert!(enqueue(&mut q, vec![vec![0u8; 1]]).is_ok());
        let (mut s, _) = group(1);
        assert!(s[0].send_file("f", "x/y", &vec![1u8; MAX_FILE], 0, false).unwrap().len() <= file_frames(MAX_FILE));
        assert!(file_frames(MAX_FILE) < MAX_QUEUE);
    }

    /// D3 (was K08): at most 63 peers; a refused identity gets no hello and no keys.
    #[test]
    fn d3_peer_cap_refuses_without_keys() {
        let secret = new_secret();
        let mut r = Session::new(&secret, "", "r", 0);
        let (mut answered, mut refused) = (0, 0);
        for i in 0..80 {
            let h = Session::new(&secret, "", &format!("s{i}"), 0).hello(false).unwrap();
            let out = r.handle(&h, 0).0.len();
            if i < 63 { answered += out } else { refused += out }
        }
        assert_eq!((r.peers.len(), answered, refused), (63, 126, 0));
    }

    /// D3: hello work is budgeted before any signature or KEM operation (burst 64, then one per
    /// second), so hellos with bad signatures also spend it.
    #[test]
    fn d3_hello_budget_bounds_signature_work() {
        let secret = new_secret();
        let mut r = Session::new(&secret, "", "r", 0);
        for i in 0..64 {
            let s = Session::new(&secret, "", "x", 0);
            let (dh, kem) = s.keys.public();
            let bad = s.frame(&Inner::Hello { id: b64(&s.id), dh: b64(&dh), kem: b64(&kem), e: 0, nick: format!("x{i}"), reply: false, sig: b64(&[0u8; 64]) }).unwrap();
            assert!(r.handle(&bad, 0).0.is_empty());
        }
        let h = Session::new(&secret, "", "late", 0).hello(false).unwrap();
        assert!(r.handle(&h, 0).0.is_empty() && r.peers.is_empty(), "budget spent: refused, no keys");
        assert_eq!(r.handle(&h, 1000).0.len(), 2, "one token back after a second");
    }

    /// D3: an identity is admitted only if its tombstone will fit later, so every active peer can
    /// leave and be retired without evicting anyone (4096 tombstones at most).
    #[test]
    fn d3_retired_space_is_reserved_at_admission() {
        let secret = new_secret();
        let mut r = Session::new(&secret, "", "r", 0);
        for i in 0..4094u32 {
            let mut id = [0u8; 32];
            id[..4].copy_from_slice(&i.to_be_bytes());
            r.retired.insert(id);
        }
        let hs: Vec<_> = (0..3).map(|i| Session::new(&secret, "", &format!("s{i}"), 0).hello(false).unwrap()).collect();
        assert_eq!(r.handle(&hs[0], 0).0.len(), 2);
        assert_eq!(r.handle(&hs[1], 0).0.len(), 2);
        assert!(r.handle(&hs[2], 0).0.is_empty(), "no tombstone left for a third");
        assert_eq!(r.peers.len(), 2);
        r.tick(EXPIRE_MS + 1);
        assert_eq!((r.peers.len(), r.retired.len()), (0, 4096), "both retired, none evicted");
        assert!(r.handle(&hs[2], EXPIRE_MS + 1).0.is_empty());
        assert!(r.send("still works", 0, false).is_ok());
    }

    /// D3: `file_frames` reserves room for the rotation a file may cross (rekey plus key frames
    /// for up to 63 peers), so a file admitted by the check never overflows the queue.
    #[test]
    fn d3_file_reservation_covers_a_rotation() {
        let mut s = pair_at_index(u32::MAX - 2);
        let frames = s[0].send_file("f", "x/y", &[1u8; 5000], 0, false).unwrap().len();
        assert_eq!(frames, 6, "announcement + 3 pieces + rekey + 1 key frame");
        assert!(frames <= file_frames(5000));

        let secret = new_secret();
        let mut r = Session::new(&secret, "", "r", 0);
        for i in 0..63 {
            r.handle(&Session::new(&secret, "", &format!("s{i}"), 0).hello(false).unwrap(), 0);
        }
        r.n = u32::MAX - 2;
        let frames = r.send_file("f", "x/y", &[1u8; 5000], 0, false).unwrap().len();
        assert_eq!(frames, 4 + 1 + 32);
        assert!(frames <= file_frames(5000));
    }
}
