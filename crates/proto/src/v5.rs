//! Reader of the v5 frames and verifier of the shared vector corpus: canonical inner frames, the context bytes that
//! signature, associated data and key derivation share, the stage order of every verdict, and the lease machine.
//! Every verdict is a string; a frame that does not parse, a missing field or bad hex is "refuse:malformed".
use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit, Nonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const VER: u8 = 5;
pub const INNER: usize = 4096;
pub const FRAME: usize = 12 + INNER + 16;
const BODY: usize = 2832;
const ITEM: usize = 1280;
const KEY_HEADER: usize = 79;
const REC_FIXED: usize = 150;
const T_VIEW: u8 = 1;
pub const T_KEY: u8 = 3;
const T_REC: u8 = 4;
const T_APPR: u8 = 7;
pub const T_LEASE: u8 = 9;
pub const T_CLOSE: u8 = 10;
pub const T_LREQ: u8 = 8;
pub const T_JOIN: u8 = 12;
pub const T_VREQ: u8 = 11;
pub const T_ANNOUNCE: u8 = 2;
pub const JOIN_KEYS: usize = 32 + 1184;
/// Members of a view, the creator included (W7).
pub const MAX_MEMBERS: usize = 64;
const JOIN_LEN: usize = 2 + 32 + 8 + 32 + 4 + JOIN_KEYS + 32 + 64;
const LREQ_LEN: usize = 2 + 32 + 8 + 32 + 32 + 8 + 16 + 64;
const VREQ_LEN: usize = 2 + 32 + 8 + 32 + 8 + 64;
const ANNOUNCE_LEN: usize = 2 + 32 + 8 + 32 + 4 + JOIN_KEYS + 64;
const ROOM_CLASS: [u8; 11] = [1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12];
const SENDER_CLASS: [u8; 1] = [4];

type R<T> = Result<T, String>;

fn fail<T>(verdict: &str) -> R<T> {
    Err(verdict.to_string())
}

fn need(ok: bool, verdict: &str) -> R<()> {
    if ok {
        Ok(())
    } else {
        fail(verdict)
    }
}

fn malformed<T>() -> R<T> {
    fail("refuse:malformed")
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex(s: &str) -> R<Vec<u8>> {
    if s.len() % 2 != 0 || !s.is_ascii() {
        return malformed();
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).or_else(|_| malformed())).collect()
}

pub fn sha256(b: &[u8]) -> Vec<u8> {
    Sha256::digest(b).to_vec()
}

fn be(b: &[u8]) -> u64 {
    b.iter().fold(0, |a, x| (a << 8) | *x as u64)
}

pub fn label(name: &str) -> Vec<u8> {
    [&[name.len() as u8][..], name.as_bytes()].concat()
}

pub fn ctx_key(room: &[u8], inc: &[u8], rules: &[u8], chk: &[u8], frm: &[u8], to: &[u8], se: &[u8], re: &[u8], g: &[u8], n: &[u8]) -> Vec<u8> {
    [&label("cw5key")[..], &[VER], room, inc, rules, chk, frm, to, se, re, g, n, &[T_KEY]].concat()
}

pub fn ctx_rec(room: &[u8], inc: &[u8], rules: &[u8], chk: &[u8], scope: &[u8], frm: &[u8], g: &[u8], n: &[u8]) -> Vec<u8> {
    [&label("cw5rec")[..], &[VER], room, inc, rules, chk, scope, frm, g, n, &[T_REC]].concat()
}

pub fn scope_of(members: &[Vec<u8>]) -> Vec<u8> {
    let mut m = members.to_vec();
    m.sort();
    sha256(&m.concat())
}

/// `u32 length || canonical || zero padding` up to `INNER`.
pub fn wrap(canonical: &[u8]) -> R<Vec<u8>> {
    if 4 + canonical.len() > INNER {
        return malformed();
    }
    let mut v = (canonical.len() as u32).to_be_bytes().to_vec();
    v.extend_from_slice(canonical);
    v.resize(INNER, 0);
    Ok(v)
}

pub fn unwrap(inner: &[u8]) -> R<Vec<u8>> {
    need(inner.len() == INNER, "refuse:length")?;
    let n = be(&inner[..4]) as usize;
    need(4 + n <= INNER && inner[4 + n..].iter().all(|b| *b == 0), "refuse:canonical")?;
    Ok(inner[4..4 + n].to_vec())
}

/// X25519 of a 32-byte seed and a peer public key. An all-zero output means the peer key has small order: it is refused whatever the key is.
pub fn x25519_shared(seed: &[u8], peer: &[u8]) -> R<Vec<u8>> {
    let (Ok(seed), Ok(peer)) = (<[u8; 32]>::try_from(seed), <[u8; 32]>::try_from(peer)) else { return malformed() };
    let shared = x25519_dalek::StaticSecret::from(seed).diffie_hellman(&x25519_dalek::PublicKey::from(peer));
    need(shared.was_contributory(), "refuse:x25519")?;
    Ok(shared.as_bytes().to_vec())
}

pub fn verify_sig(pk: &[u8], sig: &[u8], data: &[u8]) -> bool {
    let Ok(pk) = <[u8; 32]>::try_from(pk) else { return false };
    let Ok(key) = VerifyingKey::from_bytes(&pk) else { return false };
    Signature::from_slice(sig).map(|s| key.verify(data, &s).is_ok()).unwrap_or(false)
}

fn open(key: &[u8], nonce: &[u8], ct: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    let c = Aes256Gcm::new_from_slice(key).ok()?;
    if nonce.len() != 12 {
        return None;
    }
    c.decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad }).ok()
}

// ---------------------------------------------------------------- frames
/// The public key and a signature of an Ed25519 key from its 32-byte seed.
pub fn ed25519_public(seed: &[u8]) -> R<Vec<u8>> {
    let seed = <[u8; 32]>::try_from(seed).or_else(|_| malformed())?;
    Ok(SigningKey::from_bytes(&seed).verifying_key().to_bytes().to_vec())
}

pub fn ed25519_sign(seed: &[u8], data: &[u8]) -> R<Vec<u8>> {
    let seed = <[u8; 32]>::try_from(seed).or_else(|_| malformed())?;
    Ok(SigningKey::from_bytes(&seed).sign(data).to_bytes().to_vec())
}

/// The plaintext of a Keys item (`ck || fk`), or None; `ctx` is the context of that item.
pub fn open_key_item(ctx: &[u8], it: &KeyItem, x_ss: &[u8], m_ss: &[u8]) -> Option<Vec<u8>> {
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&sha256(ctx)), &[x_ss, m_ss, &it.kct].concat()).expand(b"erwinsbox/v5/key-item", &mut key).ok()?;
    open(&key, &it.nonce, &it.ct, ctx)
}

/// The body of a record under chain key `ck`, or None; `ctx` is the context of that record.
pub fn open_record(ck: &[u8], r: &RecFrame, ctx: &[u8]) -> Option<Vec<u8>> {
    open(&hmac256(ck, 1).ok()?, &r.nonce, &r.ct, ctx)
}

/// The payload inside a record body `len(2) ‖ payload ‖ zeros`.
pub fn record_payload(pt: &[u8]) -> R<&[u8]> {
    let n = (*pt.first().ok_or("refuse:payload")? as usize) << 8 | *pt.get(1).ok_or("refuse:payload")? as usize;
    need(2 + n <= pt.len() && pt[2 + n..].iter().all(|b| *b == 0), "refuse:payload")?;
    Ok(&pt[2..2 + n])
}

pub const MAX_PAYLOAD: usize = BODY - 2;
pub const MAX_TTL_S: u64 = 604_800;
/// Data bytes in every chunk of a file or voice message but the last.
pub const CHUNK: usize = 2816;
pub const MAX_FILE: u64 = 5 << 20;
pub const MAX_VOICE: u64 = 512 << 10;
pub const MAX_CHUNKS: u64 = MAX_FILE.div_ceil(CHUNK as u64);
const ANN_FIXED: usize = 1 + 4 + 1 + 4 + 4 + 32 + 1;
const CHUNK_FIXED: usize = 1 + 4 + 4 + 4;
pub const AUDIO_TYPES: [&str; 3] = ["audio/webm", "audio/ogg", "audio/mp4"];
pub const FILE_TYPES: [&str; 8] = ["image/png", "image/jpeg", "image/gif", "image/webp", "audio/webm", "audio/ogg", "audio/mp4", "application/octet-stream"];
const PAYLOAD_KINDS: [&str; 5] = ["text", "file", "voice", "chunk", "pad"];

/// The fields of a record payload as JSON, or "refuse:payload". Only what the payload alone decides: whether a chunk belongs to an
/// announcement of the same sender, checkpoint and generation, its index against the count and its length are the receiver's checks.
pub fn parse_payload(p: &[u8]) -> R<Value> {
    let bad = || "refuse:payload".to_string();
    let ok = |c: bool| if c { Ok(()) } else { Err(bad()) };
    let utf8 = |b: &[u8]| std::str::from_utf8(b).map(str::to_owned).map_err(|_| bad());
    ok((1..=MAX_PAYLOAD).contains(&p.len()) && (1..=5).contains(&p[0]))?;
    let kind = PAYLOAD_KINDS[p[0] as usize - 1];
    match kind {
        "pad" => {
            ok(p.len() == 1)?;
            return Ok(json!({"kind": kind}));
        }
        "chunk" => {
            ok(p.len() > CHUNK_FIXED && p.len() <= CHUNK_FIXED + CHUNK)?;
            let index = be(&p[9..13]);
            ok(index < MAX_CHUNKS)?;
            return Ok(json!({"kind": kind, "ann_g": be(&p[1..5]), "ann_n": be(&p[5..9]), "index": index, "data": hex(&p[13..])}));
        }
        _ => {}
    }
    ok(p.len() >= 6)?;
    let (ttl, flags) = (be(&p[1..5]), p[5]);
    ok(ttl <= MAX_TTL_S && flags <= 1)?;
    if kind == "text" {
        ok(p.len() > 6)?;
        utf8(&p[6..])?;
        return Ok(json!({"kind": kind, "ttl": ttl, "flags": flags, "text": hex(&p[6..])}));
    }
    ok(p.len() >= ANN_FIXED)?;
    let (size, count, ml) = (be(&p[6..10]), be(&p[10..14]), p[46] as usize);
    ok(p.len() > ANN_FIXED + ml)?;
    let (mime, nl, name) = (&p[ANN_FIXED..ANN_FIXED + ml], p[ANN_FIXED + ml] as usize, &p[ANN_FIXED + ml + 1..]);
    ok(name.len() == nl)?;
    let max = if kind == "file" { MAX_FILE } else { MAX_VOICE };
    ok((1..=max).contains(&size) && count == size.div_ceil(CHUNK as u64))?;
    let mime = utf8(mime)?;
    ok(mime.is_ascii() && if kind == "file" { FILE_TYPES.contains(&mime.as_str()) } else { AUDIO_TYPES.contains(&mime.as_str()) })?;
    if kind == "voice" {
        ok(nl == 0)?;
    } else {
        ok(nl >= 1 && !utf8(name)?.chars().any(|c| c.is_control() || "/\\:".contains(c)))?;
    }
    Ok(json!({"kind": kind, "ttl": ttl, "flags": flags, "size": size, "count": count, "sha256": hex(&p[14..46]), "mime": mime, "name": hex(name)}))
}

/// A text payload: `kind ‖ ttl ‖ flags ‖ text`, flag bit 0 for read-once.
pub fn text_payload(text: &[u8], ttl: u32, once: bool) -> Vec<u8> {
    [&[1u8][..], &ttl.to_be_bytes(), &[once as u8], text].concat()
}

/// The bytes of a payload from its fields, in the form `parse_payload` gives them.
pub fn encode_payload(f: &Value) -> R<Vec<u8>> {
    let num = |k: &str| f[k].as_u64().ok_or_else(|| "refuse:malformed".to_string());
    let u32b = |k: &str| num(k).and_then(|v| u32::try_from(v).map(u32::to_be_bytes).or_else(|_| malformed()));
    let kind = f["kind"].as_str().unwrap_or("");
    let code = PAYLOAD_KINDS.iter().position(|k| *k == kind).map_or_else(malformed, |i| Ok(i as u8 + 1))?;
    Ok(match kind {
        "pad" => vec![code],
        "chunk" => [&[code][..], &u32b("ann_g")?, &u32b("ann_n")?, &u32b("index")?, &jhex(f, "data")?].concat(),
        "text" => [&[code][..], &u32b("ttl")?, &[num("flags")? as u8], &jhex(f, "text")?].concat(),
        _ => {
            let (mime, name) = (f["mime"].as_str().map_or_else(malformed, Ok)?.as_bytes().to_vec(), jhex(f, "name")?);
            [&[code][..], &u32b("ttl")?, &[num("flags")? as u8], &u32b("size")?, &u32b("count")?, &fixed(f, "sha256", 32)?, &[mime.len() as u8], &mime, &[name.len() as u8], &name].concat()
        }
    })
}

pub struct KeyItem {
    pub to: Vec<u8>,
    pub re: Vec<u8>,
    pub kct: Vec<u8>,
    pub nonce: Vec<u8>,
    pub ct: Vec<u8>,
    pub sig: Vec<u8>,
}

pub struct KeyFrame {
    pub ver: u8,
    pub from: Vec<u8>,
    pub se: Vec<u8>,
    pub chk: Vec<u8>,
    pub g: Vec<u8>,
    pub n: Vec<u8>,
    pub items: Vec<KeyItem>,
}

pub fn item_bytes(i: &KeyItem) -> Vec<u8> {
    [&i.to[..], &i.re, &i.kct, &i.nonce, &i.ct, &i.sig].concat()
}

pub fn parse_key(cn: &[u8]) -> R<KeyFrame> {
    if cn.len() < KEY_HEADER {
        return fail("refuse:canonical");
    }
    let cnt = cn[78] as usize;
    let body = &cn[KEY_HEADER..];
    need(cn[0] == T_KEY && (1..=3).contains(&cnt) && body.len() == cnt * ITEM, "refuse:canonical")?;
    let items = body
        .chunks(ITEM)
        .map(|i| KeyItem { to: i[..32].to_vec(), re: i[32..36].to_vec(), kct: i[36..1124].to_vec(), nonce: i[1124..1136].to_vec(), ct: i[1136..1216].to_vec(), sig: i[1216..].to_vec() })
        .collect();
    Ok(KeyFrame { ver: cn[1], from: cn[2..34].to_vec(), se: cn[34..38].to_vec(), chk: cn[38..70].to_vec(), g: cn[70..74].to_vec(), n: cn[74..78].to_vec(), items })
}

pub fn encode_key(f: &KeyFrame) -> Vec<u8> {
    let mut v = [&[T_KEY, f.ver][..], &f.from, &f.se, &f.chk, &f.g, &f.n, &[f.items.len() as u8]].concat();
    f.items.iter().for_each(|i| v.extend(item_bytes(i)));
    v
}

pub struct RecFrame {
    pub ver: u8,
    pub from: Vec<u8>,
    pub g: Vec<u8>,
    pub n: Vec<u8>,
    pub chk: Vec<u8>,
    pub nonce: Vec<u8>,
    pub ct: Vec<u8>,
    pub sig: Vec<u8>,
}

pub fn parse_record(cn: &[u8]) -> R<RecFrame> {
    need(cn.len() == REC_FIXED + BODY + 16 && cn[0] == T_REC, "refuse:canonical")?;
    let l = cn.len();
    Ok(RecFrame { ver: cn[1], from: cn[2..34].to_vec(), g: cn[34..38].to_vec(), n: cn[38..42].to_vec(), chk: cn[42..74].to_vec(), nonce: cn[74..86].to_vec(), ct: cn[86..l - 64].to_vec(), sig: cn[l - 64..].to_vec() })
}

pub fn encode_record(f: &RecFrame) -> Vec<u8> {
    [&[T_REC, f.ver][..], &f.from, &f.g, &f.n, &f.chk, &f.nonce, &f.ct, &f.sig].concat()
}

pub struct ViewFrame {
    pub ver: u8,
    pub room: Vec<u8>,
    pub inc: Vec<u8>,
    pub rules: Vec<u8>,
    pub auth: Vec<u8>,
    pub seq: u64,
    pub pred: Vec<u8>,
    pub members: Vec<Vec<u8>>,
    pub sig: Vec<u8>,
}

pub fn parse_view(raw: &[u8]) -> R<ViewFrame> {
    need(raw.len() >= 1 + 1 + 96 + 32 + 8 + 32 + 1 + 64 && raw[0] == T_VIEW, "refuse:canonical")?;
    let (body, sig) = raw.split_at(raw.len() - 64);
    let cnt = body[146] as usize;
    let ms = &body[147..];
    let members: Vec<Vec<u8>> = ms.chunks(32).map(|m| m.to_vec()).collect();
    need(ms.len() == cnt * 32 && (1..=MAX_MEMBERS).contains(&cnt) && members.windows(2).all(|w| w[0] < w[1]), "refuse:canonical")?;
    Ok(ViewFrame { ver: body[1], room: body[2..34].to_vec(), inc: body[34..42].to_vec(), rules: body[42..74].to_vec(), auth: body[74..106].to_vec(), seq: be(&body[106..114]), pred: body[114..146].to_vec(), members, sig: sig.to_vec() })
}

fn view_body(f: &ViewFrame) -> Vec<u8> {
    [&[T_VIEW, f.ver][..], &f.room, &f.inc, &f.rules, &f.auth, &f.seq.to_be_bytes(), &f.pred, &[f.members.len() as u8], &f.members.concat()].concat()
}

pub fn encode_view(f: &ViewFrame) -> Vec<u8> {
    [view_body(f), f.sig.clone()].concat()
}

pub struct ApprovalFrame {
    pub ver: u8,
    pub room: Vec<u8>,
    pub inc: Vec<u8>,
    pub challenge: Vec<u8>,
    pub binding: Vec<u8>,
    pub seq: u64,
    pub digest: Vec<u8>,
    /// `u16 length || nickname`, kept as written.
    pub nick: Vec<u8>,
    pub sig: Vec<u8>,
}

pub fn parse_approval(raw: &[u8]) -> R<ApprovalFrame> {
    need(raw.len() >= 2 + 32 + 8 + 32 + 32 + 8 + 32 + 2 + 64 && raw[0] == T_APPR, "refuse:canonical")?;
    let (body, sig) = raw.split_at(raw.len() - 64);
    Ok(ApprovalFrame { ver: body[1], room: body[2..34].to_vec(), inc: body[34..42].to_vec(), challenge: body[42..74].to_vec(), binding: body[74..106].to_vec(), seq: be(&body[106..114]), digest: body[114..146].to_vec(), nick: body[146..].to_vec(), sig: sig.to_vec() })
}

fn approval_body(f: &ApprovalFrame) -> Vec<u8> {
    [&[T_APPR, f.ver][..], &f.room, &f.inc, &f.challenge, &f.binding, &f.seq.to_be_bytes(), &f.digest, &f.nick].concat()
}

pub fn encode_approval(f: &ApprovalFrame) -> Vec<u8> {
    [approval_body(f), f.sig.clone()].concat()
}

pub struct CloseFrame {
    pub ver: u8,
    pub room: Vec<u8>,
    pub inc: Vec<u8>,
    pub auth: Vec<u8>,
    pub sig: Vec<u8>,
}

pub fn parse_close(raw: &[u8]) -> R<CloseFrame> {
    need(raw.len() == 2 + 32 + 8 + 32 + 64 && raw[0] == T_CLOSE, "refuse:canonical")?;
    Ok(CloseFrame { ver: raw[1], room: raw[2..34].to_vec(), inc: raw[34..42].to_vec(), auth: raw[42..74].to_vec(), sig: raw[74..].to_vec() })
}

pub fn encode_close(f: &CloseFrame) -> Vec<u8> {
    [&[T_CLOSE, f.ver][..], &f.room, &f.inc, &f.auth, &f.sig].concat()
}

pub struct LeaseFrame {
    pub ver: u8,
    pub room: Vec<u8>,
    pub inc: Vec<u8>,
    pub request: Vec<u8>,
    pub seq: u64,
    pub chk: Vec<u8>,
    pub sig: Vec<u8>,
}

pub fn parse_lease(raw: &[u8]) -> R<LeaseFrame> {
    need(raw.len() == 2 + 32 + 8 + 32 + 8 + 32 + 64 && raw[0] == T_LEASE, "refuse:canonical")?;
    Ok(LeaseFrame { ver: raw[1], room: raw[2..34].to_vec(), inc: raw[34..42].to_vec(), request: raw[42..74].to_vec(), seq: be(&raw[74..82]), chk: raw[82..114].to_vec(), sig: raw[114..].to_vec() })
}

fn lease_body(f: &LeaseFrame) -> Vec<u8> {
    [&[T_LEASE, f.ver][..], &f.room, &f.inc, &f.request, &f.seq.to_be_bytes(), &f.chk].concat()
}

pub fn encode_lease(f: &LeaseFrame) -> Vec<u8> {
    [lease_body(f), f.sig.clone()].concat()
}

/// The fields of a join request the creator binds in its approval: identity, receive keys, challenge. The frame is checked by `judge` first.
pub fn parse_join(raw: &[u8]) -> R<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    need(raw.len() == JOIN_LEN && raw[0] == T_JOIN, "refuse:canonical")?;
    Ok((raw[42..74].to_vec(), raw[78..78 + JOIN_KEYS].to_vec(), raw[78 + JOIN_KEYS..110 + JOIN_KEYS].to_vec()))
}

/// Parse a canonical frame of the given kind and write it again.
pub fn reencode(kind: &str, cn: &[u8]) -> R<Vec<u8>> {
    Ok(match kind {
        "key" => encode_key(&parse_key(cn)?),
        "record" => encode_record(&parse_record(cn)?),
        "view" => encode_view(&parse_view(cn)?),
        "approval" => encode_approval(&parse_approval(cn)?),
        "close" => encode_close(&parse_close(cn)?),
        "lease" => encode_lease(&parse_lease(cn)?),
        _ => return malformed(),
    })
}

// ---------------------------------------------------------------- builders
fn seal(key: &[u8], nonce: &[u8], pt: &[u8], aad: &[u8]) -> R<Vec<u8>> {
    let c = Aes256Gcm::new_from_slice(key).or_else(|_| malformed())?;
    need(nonce.len() == 12, "refuse:malformed")?;
    c.encrypt(Nonce::from_slice(nonce), Payload { msg: pt, aad }).or_else(|_| malformed())
}

fn signer_of(inp: &Value, k: &str) -> R<(SigningKey, Vec<u8>)> {
    let seed = <[u8; 32]>::try_from(jhex(inp, k)?).or_else(|_| malformed())?;
    let sk = SigningKey::from_bytes(&seed);
    let pk = sk.verifying_key().to_bytes().to_vec();
    Ok((sk, pk))
}

fn fixed(v: &Value, k: &str, n: usize) -> R<Vec<u8>> {
    let b = jhex(v, k)?;
    need(b.len() == n, "refuse:malformed")?;
    Ok(b)
}

fn jarray<'a>(v: &'a Value, k: &str) -> R<&'a Vec<Value>> {
    js(v, k)?.as_array().map_or_else(malformed, Ok)
}

/// The frame a sender with these inputs emits: the inner frame, or the sealed frame for `outer`. Inputs are hex strings with the widths of the wire
/// (`seq` is a u64); the Ed25519 seed and every AEAD nonce are inputs, so the output depends on nothing else.
pub fn build(kind: &str, inp: &Value) -> R<Vec<u8>> {
    let room = fixed(inp, "room_id", 32)?;
    let inc = || fixed(inp, "incarnation", 8);
    let signed = |sk: &SigningKey, tag: &str, body: &[u8]| sk.sign(&[&label(tag)[..], &body[1..]].concat()).to_bytes().to_vec();
    match kind {
        "key" => {
            let (sk, from) = signer_of(inp, "from_seed")?;
            let (rules, chk, se, g, n) = (fixed(inp, "rules_hash", 32)?, fixed(inp, "chk", 32)?, fixed(inp, "se", 4)?, fixed(inp, "g", 4)?, fixed(inp, "n", 4)?);
            let ikm = [jhex(inp, "x_ss")?, jhex(inp, "m_ss")?].concat();
            let mut items = Vec::new();
            for it in jarray(inp, "items")? {
                let (to, re, kct, nonce, pt) = (fixed(it, "to", 32)?, fixed(it, "re", 4)?, fixed(it, "kct", 1088)?, fixed(it, "nonce", 12)?, jhex(it, "pt")?);
                let ctx = ctx_key(&room, &inc()?, &rules, &chk, &from, &to, &se, &re, &g, &n);
                let mut k = [0u8; 32];
                Hkdf::<Sha256>::new(Some(&sha256(&ctx)), &[&ikm[..], &kct].concat()).expand(b"erwinsbox/v5/key-item", &mut k).or_else(|_| malformed())?;
                let ct = seal(&k, &nonce, &pt, &ctx)?;
                let sig = sk.sign(&[&ctx[..], &kct, &nonce, &ct].concat()).to_bytes().to_vec();
                items.push(KeyItem { to, re, kct, nonce, ct, sig });
            }
            need((1..=3).contains(&items.len()), "refuse:malformed")?;
            wrap(&encode_key(&KeyFrame { ver: VER, from, se, chk, g, n, items }))
        }
        "record" => {
            let (sk, from) = signer_of(inp, "from_seed")?;
            let (rules, chk, g, n, nonce, text) = (fixed(inp, "rules_hash", 32)?, fixed(inp, "chk", 32)?, fixed(inp, "g", 4)?, fixed(inp, "n", 4)?, fixed(inp, "nonce", 12)?, jhex(inp, "payload")?);
            need(text.len() <= MAX_PAYLOAD, "refuse:malformed")?;
            let members = jarray(inp, "members")?.iter().map(|m| m.as_str().map_or_else(malformed, unhex)).collect::<R<Vec<_>>>()?;
            let ctx = ctx_rec(&room, &inc()?, &rules, &chk, &scope_of(&members), &from, &g, &n);
            let mut pt = (text.len() as u16).to_be_bytes().to_vec();
            pt.extend(&text);
            pt.resize(BODY, 0);
            let ct = seal(&hmac256(&fixed(inp, "ck", 32)?, 1)?, &nonce, &pt, &ctx)?;
            let sig = sk.sign(&[&ctx[..], &nonce, &ct].concat()).to_bytes().to_vec();
            wrap(&encode_record(&RecFrame { ver: VER, from, g, n, chk, nonce, ct, sig }))
        }
        "view" | "approval" | "close" | "lease" => {
            let (sk, auth) = signer_of(inp, "authority_seed")?;
            let seq = || fixed(inp, "seq", 8).map(|b| be(&b));
            let raw = match kind {
                "view" => {
                    let members = jarray(inp, "members")?.iter().map(|m| m.as_str().map_or_else(malformed, unhex)).collect::<R<Vec<_>>>()?;
                    let mut f = ViewFrame { ver: VER, room, inc: inc()?, rules: fixed(inp, "rules_hash", 32)?, auth, seq: seq()?, pred: fixed(inp, "pred", 32)?, members, sig: vec![] };
                    f.sig = signed(&sk, "cw5view", &view_body(&f));
                    encode_view(&f)
                }
                "approval" => {
                    let nick = jhex(inp, "nick")?;
                    let mut f = ApprovalFrame { ver: VER, room, inc: inc()?, challenge: fixed(inp, "challenge", 32)?, binding: fixed(inp, "binding", 32)?, seq: seq()?, digest: fixed(inp, "digest", 32)?, nick: [&(nick.len() as u16).to_be_bytes()[..], &nick].concat(), sig: vec![] };
                    f.sig = signed(&sk, "cw5appr", &approval_body(&f));
                    encode_approval(&f)
                }
                "close" => {
                    let mut f = CloseFrame { ver: VER, room, inc: inc()?, auth, sig: vec![] };
                    f.sig = signed(&sk, "cw5close", &encode_close(&f));
                    encode_close(&f)
                }
                _ => {
                    let mut f = LeaseFrame { ver: VER, room, inc: inc()?, request: fixed(inp, "req_hash", 32)?, seq: seq()?, chk: fixed(inp, "chk_creator", 32)?, sig: vec![] };
                    f.sig = signed(&sk, "cw5lease", &lease_body(&f));
                    encode_lease(&f)
                }
            };
            wrap(&raw)
        }
        "join" | "lreq" | "vreq" | "announce" => {
            let (sk, from) = signer_of(inp, "from_seed")?;
            let (body, name) = match kind {
                "join" => ([&[T_JOIN, VER][..], &room, &inc()?, &from, &fixed(inp, "e", 4)?, &fixed(inp, "keys", JOIN_KEYS)?, &fixed(inp, "challenge", 32)?].concat(), "cw5join"),
                "lreq" => ([&[T_LREQ, VER][..], &room, &inc()?, &from, &fixed(inp, "chk", 32)?, &fixed(inp, "c", 8)?, &fixed(inp, "nonce", 16)?].concat(), "cw5lreq"),
                "announce" => ([&[T_ANNOUNCE, VER][..], &room, &inc()?, &from, &fixed(inp, "e", 4)?, &fixed(inp, "keys", JOIN_KEYS)?].concat(), "cw5announce"),
                _ => ([&[T_VREQ, VER][..], &room, &inc()?, &from, &fixed(inp, "seq", 8)?].concat(), "cw5vreq"),
            };
            let sig = signed(&sk, name, &body);
            wrap(&[body, sig].concat())
        }
        "outer" => {
            let cls = fixed(inp, "cls", 1)?;
            let inner = jhex(inp, "inner")?;
            need(inner.len() == INNER, "refuse:length")?;
            let nonce = fixed(inp, "nonce", 12)?;
            let aad = [&label("cw5outer")[..], &[VER], &room, &cls].concat();
            Ok([nonce.clone(), seal(&fixed(inp, "key", 32)?, &nonce, &inner, &aad)?].concat())
        }
        _ => malformed(),
    }
}

// ---------------------------------------------------------------- case fields
fn js<'a>(v: &'a Value, k: &str) -> R<&'a Value> {
    v.get(k).map_or_else(malformed, Ok)
}

fn jhex(v: &Value, k: &str) -> R<Vec<u8>> {
    unhex(js(v, k)?.as_str().map_or_else(malformed, Ok)?)
}

fn jint(v: &Value, k: &str) -> R<i64> {
    js(v, k)?.as_i64().map_or_else(malformed, Ok)
}

fn in_history(rx: &Value, chk: &[u8]) -> R<bool> {
    for h in js(rx, "history")?.as_array().map_or_else(malformed, Ok)? {
        if unhex(h.as_str().map_or_else(malformed, Ok)?)? == chk {
            return Ok(true);
        }
    }
    Ok(false)
}

// ---------------------------------------------------------------- the verifier
/// Verdict of one corpus case.
pub fn judge(c: &Value) -> String {
    let r = match c.get("kind").and_then(Value::as_str) {
        Some("key") => judge_key(c),
        Some("record") => judge_record(c),
        Some("view") => judge_view(c),
        Some("approval") => judge_approval(c),
        Some("admission") => judge_admission(c),
        Some("close") => judge_close(c),
        Some("lease") => judge_lease(c),
        Some("lease-clock") => judge_lease_clock(c),
        Some("outer") => judge_outer(c),
        Some("join") => judge_join(c),
        Some("lreq") => judge_lreq(c),
        Some("vreq") => judge_vreq(c),
        Some("announce") => judge_announce(c),
        _ => malformed(),
    };
    r.unwrap_or_else(|v| v)
}

fn judge_key(c: &Value) -> R<String> {
    let rx = js(c, "rx")?;
    let f = parse_key(&unwrap(&jhex(c, "inner")?)?)?;
    need(f.ver == VER, "refuse:version")?;
    need(f.from == jhex(rx, "sender")?, "refuse:sender")?;
    let to = jhex(rx, "to")?;
    let Some(it) = f.items.iter().find(|i| i.to == to) else { return fail("refuse:recipient") };
    need(be(&it.re) as i64 == jint(rx, "re")? && be(&f.se) as i64 == jint(rx, "sender_se")?, "refuse:epoch")?;
    let unknown = f.chk != jhex(rx, "chk")?;
    if unknown && in_history(rx, &f.chk)? {
        return fail("classify:earlier");
    }
    need(unknown || be(&f.g) as i64 > jint(rx, "installed_g")?, "refuse:stale")?;
    let ctx = ctx_key(&jhex(rx, "room_id")?, &jhex(rx, "incarnation")?, &jhex(rx, "rules_hash")?, &f.chk, &f.from, &it.to, &f.se, &it.re, &f.g, &f.n);
    need(verify_sig(&f.from, &it.sig, &[&ctx[..], &it.kct, &it.nonce, &it.ct].concat()), "refuse:signature")?;
    if unknown {
        return Ok("hold:unknown-signed".into());
    }
    let ikm = [jhex(rx, "x_ss")?, jhex(rx, "m_ss")?, it.kct.clone()].concat();
    let mut k = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&sha256(&ctx)), &ikm).expand(b"erwinsbox/v5/key-item", &mut k).or_else(|_| malformed())?;
    need(open(&k, &it.nonce, &it.ct, &ctx).is_some(), "refuse:aead")?;
    Ok("accept".into())
}

fn judge_record(c: &Value) -> R<String> {
    let rx = js(c, "rx")?;
    let f = parse_record(&unwrap(&jhex(c, "inner")?)?)?;
    need(f.ver == VER, "refuse:version")?;
    need(f.from == jhex(rx, "sender")?, "refuse:sender")?;
    if f.chk != jhex(rx, "chk")? {
        return fail(if in_history(rx, &f.chk)? { "classify:earlier" } else { "hold:unknown-no-signal" });
    }
    let members = js(rx, "members")?.as_array().map_or_else(malformed, Ok)?.iter().map(|m| unhex(m.as_str().map_or_else(malformed, Ok)?)).collect::<R<Vec<_>>>()?;
    let ctx = ctx_rec(&jhex(rx, "room_id")?, &jhex(rx, "incarnation")?, &jhex(rx, "rules_hash")?, &f.chk, &scope_of(&members), &f.from, &f.g, &f.n);
    need(verify_sig(&f.from, &f.sig, &[&ctx[..], &f.nonce, &f.ct].concat()), "refuse:signature")?;
    let mk = hmac256(&jhex(rx, "ck")?, 1)?;
    let pt = open(&mk, &f.nonce, &f.ct, &ctx).ok_or("refuse:aead")?;
    parse_payload(record_payload(&pt)?)?;
    Ok("accept".into())
}

pub fn hmac256(key: &[u8], d: u8) -> R<Vec<u8>> {
    use hmac::{Hmac, Mac};
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).or_else(|_| malformed())?;
    m.update(&[d]);
    Ok(m.finalize().into_bytes().to_vec())
}

fn judge_view(c: &Value) -> R<String> {
    let rx = js(c, "rx")?;
    let f = parse_view(&unwrap(&jhex(c, "inner")?)?)?;
    need(f.ver == VER, "refuse:version")?;
    need(f.room == jhex(rx, "room_id")? && f.inc == jhex(rx, "incarnation")? && f.rules == jhex(rx, "rules_hash")?, "refuse:context")?;
    need(f.auth == jhex(rx, "authority")?, "refuse:authority")?;
    need(verify_sig(&f.auth, &f.sig, &[&label("cw5view")[..], &view_body(&f)[1..]].concat()), "refuse:signature")?;
    need(f.pred == jhex(rx, "chk")?, "refuse:predecessor")?;
    need(f.seq as i64 == jint(rx, "seq")? + 1, "refuse:sequence")?;
    need(f.members.contains(&jhex(rx, "self")?), "removed")?;
    Ok("accept".into())
}

/// The approval stages, shared by the approval case and by admission. Returns the parsed approval.
fn approval_check(inner: &[u8], room: &[u8], inc: &[u8], authority: &[u8], challenge: &[u8], binding: &[u8]) -> R<ApprovalFrame> {
    let f = parse_approval(&unwrap(inner)?)?;
    need(f.ver == VER, "refuse:version")?;
    need(f.room == room && f.inc == inc, "refuse:context")?;
    need(verify_sig(authority, &f.sig, &[&label("cw5appr")[..], &approval_body(&f)[1..]].concat()), "refuse:authority")?;
    need(f.challenge == challenge, "refuse:challenge")?;
    need(f.binding == binding, "refuse:binding")?;
    Ok(f)
}

fn judge_approval(c: &Value) -> R<String> {
    let rx = js(c, "rx")?;
    approval_check(&jhex(c, "inner")?, &jhex(rx, "room_id")?, &jhex(rx, "incarnation")?, &jhex(rx, "authority")?, &jhex(rx, "challenge")?, &jhex(rx, "binding")?)?;
    Ok("approval-verified".into())
}

fn judge_admission(c: &Value) -> R<String> {
    let rx = js(c, "rx")?;
    let (identity, authority) = (jhex(rx, "identity")?, jhex(rx, "authority")?);
    let binding = sha256(&[&identity[..], &jhex(rx, "keys")?].concat());
    let (room, inc) = (jhex(rx, "room_id")?, jhex(rx, "incarnation")?);
    let ap = approval_check(&jhex(c, "inner")?, &room, &inc, &authority, &jhex(rx, "challenge")?, &binding)?;
    if c.get("view").is_none() {
        return fail("pending:view");
    }
    let raw = jhex(c, "view")?;
    let v = parse_view(&raw)?;
    need(v.ver == VER, "refuse:version")?;
    need(v.room == room && v.inc == inc, "refuse:context")?;
    need(v.auth == authority, "refuse:authority")?;
    need(verify_sig(&v.auth, &v.sig, &[&label("cw5view")[..], &view_body(&v)[1..]].concat()), "refuse:signature")?;
    need(sha256(&raw) == ap.digest, "refuse:view-digest")?;
    need(v.seq == ap.seq, "refuse:view-sequence")?;
    need(v.members.contains(&identity), "refuse:membership")?;
    Ok("admitted".into())
}

fn judge_close(c: &Value) -> R<String> {
    let rx = js(c, "rx")?;
    let f = parse_close(&unwrap(&jhex(c, "inner")?)?)?;
    need(f.ver == VER, "refuse:version")?;
    need(f.room == jhex(rx, "room_id")? && f.inc == jhex(rx, "incarnation")?, "refuse:context")?;
    need(f.auth == jhex(rx, "authority")?, "refuse:authority")?;
    need(verify_sig(&f.auth, &f.sig, &[&label("cw5close")[..], &encode_close(&f)[1..74]].concat()), "refuse:signature")?;
    Ok("accept".into())
}

fn judge_lease(c: &Value) -> R<String> {
    let rx = js(c, "rx")?;
    let f = parse_lease(&unwrap(&jhex(c, "inner")?)?)?;
    need(f.ver == VER, "refuse:version")?;
    need(f.room == jhex(rx, "room_id")? && f.inc == jhex(rx, "incarnation")?, "refuse:context")?;
    need(verify_sig(&jhex(rx, "authority")?, &f.sig, &[&label("cw5lease")[..], &lease_body(&f)[1..]].concat()), "refuse:signature")?;
    need(f.request == jhex(rx, "pending")?, "refuse:not-pending")?;
    need(jint(rx, "elapsed")? < jint(rx, "deadline")?, "refuse:late")?;
    let held = jint(rx, "seq")?;
    if f.chk == jhex(rx, "chk")? {
        need(f.seq as i64 == held, "refuse:sequence")?;
        return Ok("accept".into());
    }
    if in_history(rx, &f.chk)? {
        need((f.seq as i64) < held, "refuse:sequence")?;
        return Ok("extend:superseded".into());
    }
    need(f.seq as i64 > held, "refuse:sequence")?;
    Ok("behind".into())
}

fn hex_list(rx: &Value, k: &str) -> R<Vec<String>> {
    js(rx, k)?.as_array().map_or_else(malformed, Ok)?.iter().map(|x| x.as_str().map(str::to_string).map_or_else(malformed, Ok)).collect()
}

/// The creator's checks of a join request before it approves: frame, context, the signature of the identity it names, the first epoch,
/// an identity never seen in this incarnation and a challenge never answered.
fn judge_join(c: &Value) -> R<String> {
    let rx = js(c, "rx")?;
    let raw = unwrap(&jhex(c, "inner")?)?;
    let (identity, _, challenge) = parse_join(&raw)?;
    need(raw[1] == VER, "refuse:version")?;
    need(raw[2..34] == jhex(rx, "room_id")?[..] && raw[34..42] == jhex(rx, "incarnation")?[..], "refuse:context")?;
    need(verify_sig(&identity, &raw[JOIN_LEN - 64..], &[&label("cw5join")[..], &raw[1..JOIN_LEN - 64]].concat()), "refuse:signature")?;
    need(be(&raw[74..78]) == 1, "refuse:epoch")?;
    need(!hex_list(rx, "seen")?.contains(&hex(&identity)), "refuse:member")?;
    need(!hex_list(rx, "answered")?.contains(&hex(&challenge)), "refuse:challenge")?;
    Ok("accept".into())
}

/// A member's checks of another member's announcement before it replaces that member's receive keys: a member of the held view other than itself
/// signed it; against the keys the receiver holds for it (`peers`: epoch `e` and `keys` per identity), if any, the epoch does not go back and the
/// held epoch again is a duplicate with the same keys and an equivocation with others. With no keys held, the announcement gives the first.
fn judge_announce(c: &Value) -> R<String> {
    let rx = js(c, "rx")?;
    let raw = unwrap(&jhex(c, "inner")?)?;
    need(raw.len() == ANNOUNCE_LEN && raw[0] == T_ANNOUNCE, "refuse:canonical")?;
    need(raw[1] == VER, "refuse:version")?;
    need(raw[2..34] == jhex(rx, "room_id")?[..] && raw[34..42] == jhex(rx, "incarnation")?[..], "refuse:context")?;
    let q = hex(&raw[42..74]);
    need(hex_list(rx, "members")?.contains(&q) && q != js(rx, "self")?.as_str().map_or_else(malformed, Ok)?, "refuse:sender")?;
    need(verify_sig(&raw[42..74], &raw[ANNOUNCE_LEN - 64..], &[&label("cw5announce")[..], &raw[1..ANNOUNCE_LEN - 64]].concat()), "refuse:signature")?;
    let (he, hk) = match js(rx, "peers")?.get(&q) {
        Some(held) => (js(held, "e")?.as_u64().map_or_else(malformed, Ok)?, js(held, "keys")?.as_str().map_or_else(malformed, Ok)?),
        None => (0, ""),
    };
    let (e, keys) = (be(&raw[74..78]), hex(&raw[78..78 + JOIN_KEYS]));
    need(e >= he, "refuse:stale")?;
    need(!(e == he && keys == hk), "duplicate")?;
    need(!(e == he && keys != hk), "refuse:equivocation")?;
    Ok("accept".into())
}

/// A responder's checks of a view request: `q` is a member of one of the views it keeps (`kept`: seq and members of each) other than itself, so a
/// removed member may still ask and learn its removal; `q` signed it; the asked view is one it keeps. The rate of answers is the session's.
fn judge_vreq(c: &Value) -> R<String> {
    let rx = js(c, "rx")?;
    let raw = unwrap(&jhex(c, "inner")?)?;
    need(raw.len() == VREQ_LEN && raw[0] == T_VREQ, "refuse:canonical")?;
    need(raw[1] == VER, "refuse:version")?;
    need(raw[2..34] == jhex(rx, "room_id")?[..] && raw[34..42] == jhex(rx, "incarnation")?[..], "refuse:context")?;
    let q = hex(&raw[42..74]);
    let kept = js(rx, "kept")?.as_array().map_or_else(malformed, Ok)?;
    let mut held = vec![];
    let mut member = false;
    for k in kept {
        held.push(js(k, "seq")?.as_u64().map_or_else(malformed, Ok)?);
        member |= hex_list(k, "members")?.contains(&q);
    }
    need(member && q != js(rx, "self")?.as_str().map_or_else(malformed, Ok)?, "refuse:sender")?;
    need(verify_sig(&raw[42..74], &raw[VREQ_LEN - 64..], &[&label("cw5vreq")[..], &raw[1..VREQ_LEN - 64]].concat()), "refuse:signature")?;
    need(held.contains(&be(&raw[74..82])), "refuse:not-held")?;
    Ok("accept".into())
}

/// The creator's checks of a lease request: a member of its current view other than itself signed it, and its counter is above the highest the
/// creator answered for that identity (`answered`: u64 hex per identity, absent is 0).
fn judge_lreq(c: &Value) -> R<String> {
    let rx = js(c, "rx")?;
    let raw = unwrap(&jhex(c, "inner")?)?;
    need(raw.len() == LREQ_LEN && raw[0] == T_LREQ, "refuse:canonical")?;
    need(raw[1] == VER, "refuse:version")?;
    need(raw[2..34] == jhex(rx, "room_id")?[..] && raw[34..42] == jhex(rx, "incarnation")?[..], "refuse:context")?;
    let q = hex(&raw[42..74]);
    need(hex_list(rx, "members")?.contains(&q) && q != js(rx, "self")?.as_str().map_or_else(malformed, Ok)?, "refuse:sender")?;
    need(verify_sig(&raw[42..74], &raw[LREQ_LEN - 64..], &[&label("cw5lreq")[..], &raw[1..LREQ_LEN - 64]].concat()), "refuse:signature")?;
    let last = match js(rx, "answered")?.get(&q) {
        Some(v) => be(&unhex(v.as_str().map_or_else(malformed, Ok)?)?),
        None => 0,
    };
    need(be(&raw[106..114]) > last, "refuse:replay")?;
    Ok("accept".into())
}

fn judge_outer(c: &Value) -> R<String> {
    let f = jhex(c, "frame")?;
    need(f.len() == FRAME, "refuse:length")?;
    let class = jint(c, "expect_class")?;
    let key = unhex(js(js(c, "keys")?, &class.to_string())?.as_str().map_or_else(malformed, Ok)?)?;
    let aad = [&label("cw5outer")[..], &[VER], &jhex(c, "room_id")?, &[class as u8]].concat();
    let Some(inner) = open(&key, &f[..12], &f[12..], &aad) else { return fail("refuse:aead") };
    let cn = unwrap(&inner)?;
    let typ = cn.first().copied().unwrap_or(0);
    let allowed: &[u8] = if class == 0 { &ROOM_CLASS } else { &SENDER_CLASS };
    need(allowed.contains(&typ), "refuse:class")?;
    Ok("accept".into())
}

// ---------------------------------------------------------------- the invitation and the outer frame
/// The invitation fragment: `S(32) ‖ incarnation(8) ‖ authority(32) ‖ flags(1)`, base64url without padding. Flag bit 0 says the room needs a keyword;
/// any other bit refuses the link.
pub struct Invite {
    pub secret: Vec<u8>,
    pub incarnation: Vec<u8>,
    pub authority: Vec<u8>,
    pub keyword: bool,
}

pub fn invite_fragment(i: &Invite) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    URL_SAFE_NO_PAD.encode([&i.secret[..], &i.incarnation, &i.authority, &[i.keyword as u8]].concat())
}

pub fn parse_invite(f: &str) -> Option<Invite> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let b = URL_SAFE_NO_PAD.decode(f).ok()?;
    (b.len() == 73 && b[72] & !1 == 0).then(|| Invite { secret: b[..32].to_vec(), incarnation: b[32..40].to_vec(), authority: b[40..72].to_vec(), keyword: b[72] == 1 })
}

/// `room_id` and `room_key` of an incarnation: HKDF-SHA-256 with the incarnation as salt over `ikm = S ‖ PBKDF2(NFC(K), "erwinsbox/v5/keyword" ‖ S,
/// 600k)`, or `ikm = S` without a keyword. The keyword is trimmed of the same spaces as in v4 first.
pub fn derive_room(secret: &[u8], incarnation: &[u8], keyword: &str) -> (Vec<u8>, zeroize::Zeroizing<Vec<u8>>) {
    use unicode_normalization::UnicodeNormalization;
    let kw = keyword.trim_matches(crate::keyword_space).nfc().collect::<String>();
    let ikm = zeroize::Zeroizing::new(if kw.is_empty() {
        secret.to_vec()
    } else {
        let mut k = zeroize::Zeroizing::new([0u8; 32]);
        pbkdf2::pbkdf2_hmac::<Sha256>(kw.as_bytes(), &[b"erwinsbox/v5/keyword", secret].concat(), crate::KEYWORD_ROUNDS, k.as_mut());
        [secret, &k[..]].concat()
    });
    let out = |info: &str| {
        let mut o = vec![0u8; 32];
        Hkdf::<Sha256>::new(Some(incarnation), &ikm).expand(info.as_bytes(), &mut o).expect("32 bytes is a valid HKDF length");
        o
    };
    (out("erwinsbox/v5/room-id"), zeroize::Zeroizing::new(out("erwinsbox/v5/room-key")))
}

/// The rules every member of the incarnation applies, as carried by the link: only whether a keyword is needed.
pub fn rules_hash(keyword: bool) -> Vec<u8> {
    sha256(&[&b"erwinsbox/v5/rules"[..], &[keyword as u8]].concat())
}

/// The outer class of an inner frame by its type: 1 for a record (the sender's frame key), 0 for everything else (`room_key`).
pub fn class_of(inner: &[u8]) -> u8 {
    unwrap(inner).ok().and_then(|c| c.first().copied()).map_or(0, |t| SENDER_CLASS.contains(&t) as u8)
}

/// One frame on the wire for the padded inner frame `inner`, under `key` for the class of its type.
pub fn seal_outer(key: &[u8], room_id: &[u8], inner: &[u8], nonce: &[u8]) -> R<Vec<u8>> {
    need(inner.len() == INNER, "refuse:length")?;
    let aad = [&label("cw5outer")[..], &[VER], room_id, &[class_of(inner)]].concat();
    Ok([nonce, &seal(key, nonce, inner, &aad)?].concat())
}

/// The padded inner frame, if `frame` opens under `key` as class `cls` and carries a type of that class.
pub fn open_outer(key: &[u8], room_id: &[u8], cls: u8, frame: &[u8]) -> Option<Vec<u8>> {
    if frame.len() != FRAME {
        return None;
    }
    let aad = [&label("cw5outer")[..], &[VER], room_id, &[cls]].concat();
    open(key, &frame[..12], &frame[12..], &aad).filter(|i| class_of(i) == cls)
}

/// The safety hash a member reads aloud: room id and the sorted identities of the members it holds.
pub fn sas(room_id: &[u8], ids: &[Vec<u8>]) -> Vec<u8> {
    let mut ids = ids.to_vec();
    ids.sort();
    sha256(&[&b"cw5sas"[..], room_id, &ids.concat()].concat())
}

// ---------------------------------------------------------------- the lease clock and machine
#[derive(Clone, Copy)]
struct Reading {
    mono: i64,
    wall: i64,
}

fn reading(v: &Value) -> R<Reading> {
    Ok(Reading { mono: jint(v, "mono")?, wall: jint(v, "wall")? })
}

/// Time since the send of the last accepted request is the larger of the monotonic and the wall reading; a gap that the wall clock sees and the
/// monotonic clock does not (a suspension, or a jump of the wall clock) leaves the lease unverified.
fn clock_state(accepted: Reading, prev: Reading, now: Reading, window: i64, slack: i64) -> &'static str {
    if (now.mono - accepted.mono).max(now.wall - accepted.wall) >= window {
        return "expired";
    }
    let (gap_mono, gap_wall) = (now.mono - prev.mono, now.wall - prev.wall);
    if gap_wall < 0 || gap_wall - gap_mono > slack {
        return "unverified";
    }
    "alive"
}

fn judge_lease_clock(c: &Value) -> R<String> {
    let r = js(c, "rx")?;
    Ok(clock_state(reading(js(r, "accepted")?)?, reading(js(r, "prev")?)?, reading(js(r, "now")?)?, jint(r, "window")?, jint(r, "slack")?).into())
}

#[derive(Clone, Copy, PartialEq)]
enum Status {
    Active,
    Unverified,
    Behind,
    Terminal,
}

impl Status {
    fn name(self) -> &'static str {
        match self {
            Status::Active => "active",
            Status::Unverified => "unverified",
            Status::Behind => "behind",
            Status::Terminal => "terminal",
        }
    }

    fn may_emit(self, kind: &str) -> bool {
        match (self, kind) {
            (Status::Active, _) => true,
            (Status::Unverified, "vreq") | (Status::Behind, "lreq" | "vreq") => true,
            _ => false,
        }
    }
}

pub struct Lease {
    status: Status,
    accepted: Reading,
    prev: Reading,
    pending: Option<u64>,
    sends: Vec<Reading>,
    last_send: i64,
    fresh: Reading,
}

impl Lease {
    /// A lease that starts at the reading `{mono, wall}`.
    pub fn start(start: &Value) -> R<Lease> {
        let start = reading(start)?;
        Ok(Lease { status: Status::Active, accepted: start, prev: start, pending: None, sends: vec![], last_send: start.mono, fresh: start })
    }

    pub fn status(&self) -> &'static str {
        self.status.name()
    }

    pub fn pending(&self) -> Option<u64> {
        self.pending
    }

    pub fn deadline(&self, window: i64) -> i64 {
        self.accepted.mono + window
    }

    /// The reading `(mono, wall)` at the send of the last accepted request (the start, before any).
    pub fn accepted(&self) -> (i64, i64) {
        (self.accepted.mono, self.accepted.wall)
    }

    /// The reading `(mono, wall)` at which request `n` was sent.
    pub fn sent_at(&self, n: u64) -> Option<(i64, i64)> {
        self.sends.get((n as usize).checked_sub(1)?).map(|r| (r.mono, r.wall))
    }

    fn send(&mut self, now: Reading) -> u64 {
        self.sends.push(now);
        let n = self.sends.len() as u64;
        self.pending = Some(n);
        self.last_send = now.mono;
        n
    }

    /// One event. The clock is read first (expiry, suspension, the window of a fresh request, the periodic request), then the event.
    /// Peer traffic changes nothing.
    pub fn step(&mut self, ev: &Value, p: &Value) -> R<Value> {
        let now = reading(ev)?;
        let (window, slack, period, fresh_window) = (jint(p, "window")?, jint(p, "slack")?, jint(p, "period")?, jint(p, "fresh_window")?);
        let mut sent = vec![];
        if self.status != Status::Terminal {
            let verdict = clock_state(self.accepted, self.prev, now, window, slack);
            if verdict == "expired" {
                (self.status, self.pending) = (Status::Terminal, None);
            } else if verdict == "unverified" {
                self.status = Status::Unverified;
                sent.push(self.send(now));
                self.fresh = now;
            } else if self.status == Status::Unverified {
                if (now.mono - self.fresh.mono).max(now.wall - self.fresh.wall) >= fresh_window {
                    (self.status, self.pending) = (Status::Terminal, None);
                }
            } else if now.mono - self.last_send >= period {
                sent.push(self.send(now));
            }
        }
        let mut allowed = None;
        if self.status != Status::Terminal {
            let answers = js(ev, "ev")?.as_str() == Some("answer");
            if answers && Some(jint(ev, "for")? as u64) == self.pending {
                let req = self.sends[jint(ev, "for")? as usize - 1];
                if self.status == Status::Unverified || req.mono > self.accepted.mono {
                    self.accepted = req;
                }
                self.pending = None;
                if self.status == Status::Unverified {
                    self.status = Status::Active;
                }
                if js(ev, "chk")?.as_str() == Some("other") {
                    self.status = Status::Behind;
                }
            }
            self.prev = now;
        }
        if js(ev, "ev")?.as_str() == Some("emit") {
            allowed = Some(self.status.may_emit(js(ev, "kind")?.as_str().map_or_else(malformed, Ok)?));
        }
        let mut out = json!({"status": self.status.name(), "deadline": self.accepted.mono + window, "pending": self.pending, "sent": sent});
        if let Some(a) = allowed {
            out["allowed"] = json!(a);
        }
        Ok(out)
    }
}

/// The state expected after every step of a sequence.
pub fn run_sequence(q: &Value) -> Vec<Value> {
    let run = || -> R<Vec<Value>> {
        let mut l = Lease::start(js(q, "start")?)?;
        js(q, "steps")?.as_array().map_or_else(malformed, Ok)?.iter().map(|s| l.step(js(s, "event")?, js(q, "params")?)).collect()
    };
    run().unwrap_or_default()
}
