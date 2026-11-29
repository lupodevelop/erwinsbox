// v5 wire codec: canonical inner frames, the context bytes, and the verdict of every frame kind, as the shared vectors define them.
// Each judge checks its stages in a fixed order and returns the verdict string of the first stage that fails. Every function that
// opens or verifies something is async (WebCrypto); the parsing and the lease machine are synchronous.
const S = crypto.subtle;
const enc = new TextEncoder();

export const VER = 5;
export const INNER = 4096;
export const FRAME = 12 + INNER + 16;
export const BODY = 2832;
export const ITEM = 1280;
export const KEY_HEADER = 79;
export const T = { view: 1, announce: 2, key: 3, rec: 4, req: 5, ans: 6, appr: 7, lreq: 8, lease: 9, close: 10, vreq: 11, join: 12 };
export const JOIN_KEYS = 32 + 1184;
const JOIN_LEN = 2 + 32 + 8 + 32 + 4 + JOIN_KEYS + 32 + 64;
const LREQ_LEN = 2 + 32 + 8 + 32 + 32 + 8 + 16 + 64;
const VREQ_LEN = 2 + 32 + 8 + 32 + 8 + 64;
const ANNOUNCE_LEN = 2 + 32 + 8 + 32 + 4 + JOIN_KEYS + 64;
const SENDER_CLASS = new Set([T.rec]);
const ROOM_CLASS = new Set(Object.values(T).filter((t) => t !== T.rec));

class Refuse extends Error {}

// hex and unhex run on every frame: bytes and clean lowercase hex go through tables, anything else through the plain definitions, so the
// result is the same for every input.
const HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'));
const NIB = new Int8Array(128).fill(-1);
for (let i = 0; i < 16; i++) NIB[i.toString(16).charCodeAt(0)] = i;
export const hex = (b) => {
  if (!(b instanceof Uint8Array)) return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
  let s = '';
  for (let i = 0; i < b.length; i++) s += HEX[b[i]];
  return s;
};
const unhexPlain = (s) => Uint8Array.from(s.match(/../g) || [], (x) => parseInt(x, 16));
export const unhex = (s) => {
  const out = new Uint8Array(s.length >> 1);
  for (let i = 0; i < out.length; i++) {
    const a = s.charCodeAt(2 * i), b = s.charCodeAt(2 * i + 1);
    const hi = a < 128 ? NIB[a] : -1, lo = b < 128 ? NIB[b] : -1;
    if (hi < 0 || lo < 0) return unhexPlain(s);
    out[i] = hi * 16 + lo;
  }
  return out;
};
export const cat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const u8 = (n) => Uint8Array.of(n);
const uN = (n, size) => { const out = new Uint8Array(size); let v = BigInt(n); for (let i = size - 1; i >= 0; i--) { out[i] = Number(v & 0xffn); v >>= 8n; } return out; };
export const u16 = (n) => uN(n, 2);
export const u32 = (n) => uN(n, 4);
export const u64 = (n) => uN(n, 8);
const rd = (b) => b.reduce((v, x) => v * 256 + x, 0);
export const label = (name) => cat(u8(name.length), enc.encode(name));
export const sha256 = async (b) => new Uint8Array(await S.digest('SHA-256', b));

export const hmac256 = async (key, byte) => {
  const k = await S.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await S.sign('HMAC', k, u8(byte)));
};
const hkdf32 = async (ikm, salt, info) => {
  const k = await S.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await S.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, k, 256));
};
export const verifySig = async (pk, sig, data) => {
  try {
    const k = await S.importKey('raw', pk, { name: 'Ed25519' }, false, ['verify']);
    return await S.verify({ name: 'Ed25519' }, k, sig, data);
  } catch { return false; }
};
// An AES-GCM key for opening: imported once by a caller that opens many frames under it, then passed in place of the raw bytes.
export const openKey = (raw) => S.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
const aesOpen = async (key, nonce, ct, ad) => {
  try {
    const k = key instanceof Uint8Array ? await openKey(key) : key;
    return new Uint8Array(await S.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: ad }, k, ct));
  } catch { return null; }
};

const need = (ok, verdict) => { if (!ok) throw new Refuse(verdict); };
// A read past the end of a frame is a malformed frame, never a silent zero.
const at = (b, i) => { if (i >= b.length) throw new RangeError('short'); return b[i]; };

// ---------------------------------------------------------------- contexts
export const ctxKey = (f) => cat(label('cw5key'), u8(VER), f.room_id, f.incarnation, f.rules_hash, f.chk, f.frm, f.to, f.se, f.re, f.g, f.n, u8(T.key));
export const ctxRec = (f) => cat(label('cw5rec'), u8(VER), f.room_id, f.incarnation, f.rules_hash, f.chk, f.scope, f.frm, f.g, f.n, u8(T.rec));
export const scopeOf = async (members) => sha256(cat(...[...members].sort((a, b) => hex(a) < hex(b) ? -1 : hex(a) > hex(b) ? 1 : 0)));

// ---------------------------------------------------------------- inner frames
export const wrap = (canonical) => {
  need(4 + canonical.length <= INNER, 'refuse:length');
  return cat(u32(canonical.length), canonical, new Uint8Array(INNER - 4 - canonical.length));
};
export const unwrap = (inner) => {
  need(inner.length === INNER, 'refuse:length');
  const n = rd(inner.slice(0, 4));
  need(4 + n <= INNER && inner.slice(4 + n).every((x) => x === 0), 'refuse:canonical');
  return inner.slice(4, 4 + n);
};

// Keys frame: header, then one to three items of ITEM bytes; every field is a fixed-size slice, so parsing and encoding are inverse.
export function parseKey(cn) {
  need(cn.length >= KEY_HEADER, 'refuse:canonical');
  const cnt = cn[78];
  const body = cn.slice(KEY_HEADER);
  need(cn[0] === T.key && cnt >= 1 && cnt <= 3 && body.length === cnt * ITEM, 'refuse:canonical');
  const items = [];
  for (let i = 0; i < cnt; i++) {
    const it = body.slice(i * ITEM, (i + 1) * ITEM);
    items.push({ to: it.slice(0, 32), re: it.slice(32, 36), kct: it.slice(36, 1124), nonce: it.slice(1124, 1136), ct: it.slice(1136, 1216), sig: it.slice(1216, 1280) });
  }
  return { ver: cn[1], frm: cn.slice(2, 34), se: cn.slice(34, 38), chk: cn.slice(38, 70), g: cn.slice(70, 74), n: cn.slice(74, 78), items };
}
export const encodeKey = (k) => cat(u8(T.key), u8(k.ver), k.frm, k.se, k.chk, k.g, k.n, u8(k.items.length),
  ...k.items.map((i) => cat(i.to, i.re, i.kct, i.nonce, i.ct, i.sig)));

const REC_FIXED = 1 + 1 + 32 + 4 + 4 + 32 + 12 + 64;
export function parseRecord(cn) {
  need(cn.length === REC_FIXED + BODY + 16 && cn[0] === T.rec, 'refuse:canonical');
  return { ver: cn[1], frm: cn.slice(2, 34), g: cn.slice(34, 38), n: cn.slice(38, 42), chk: cn.slice(42, 74), nonce: cn.slice(74, 86), ct: cn.slice(86, cn.length - 64), sig: cn.slice(cn.length - 64) };
}
export const encodeRecord = (r) => cat(u8(T.rec), u8(r.ver), r.frm, r.g, r.n, r.chk, r.nonce, r.ct, r.sig);

// Members of a view, the creator included (W7).
export const MAX_MEMBERS = 64;
const splitMembers = (ms, cnt) => {
  const members = [];
  for (let i = 0; i < ms.length; i += 32) members.push(ms.slice(i, i + 32));
  const sorted = [...members].map(hex).sort();
  const ok = ms.length === cnt * 32 && cnt >= 1 && cnt <= MAX_MEMBERS && sorted.every((h, i) => h === hex(members[i]) && (i === 0 || h !== sorted[i - 1]));
  return { members, ok };
};
export function parseView(raw) {
  need(raw.length >= 235 && raw[0] === T.view, 'refuse:canonical');
  const body = raw.slice(0, raw.length - 64);
  const cnt = body[146];
  const { members, ok } = splitMembers(body.slice(147), cnt);
  return { body, sig: raw.slice(raw.length - 64), ver: body[1], room: body.slice(2, 34), inc: body.slice(34, 42), rules: body.slice(42, 74), auth: body.slice(74, 106),
    seq: rd(body.slice(106, 114)), pred: body.slice(114, 146), cnt, members, membersOk: ok };
}
export const encodeView = (v) => cat(v.body, v.sig);

export function parseApproval(raw) {
  const body = raw.slice(0, raw.length - 64);
  need(body.length >= 148 && at(body, 0) === T.appr, 'refuse:canonical');
  return { body, sig: raw.slice(raw.length - 64), ver: body[1], room: body.slice(2, 34), inc: body.slice(34, 42), challenge: body.slice(42, 74), binding: body.slice(74, 106),
    seq: rd(body.slice(106, 114)), digest: body.slice(114, 146) };
}

// ---------------------------------------------------------------- X25519
// The shared secret of a 32-byte seed and a peer public key. An all-zero output means the peer key has small order: it is refused whatever the key is.
const PKCS8_X = unhex('302e020100300506032b656e04220420');
const xKey = (seed) => S.importKey('pkcs8', cat(PKCS8_X, seed), { name: 'X25519' }, true, ['deriveBits']);
export const x25519Public = async (seed) => {
  const jwk = await S.exportKey('jwk', await xKey(seed));
  return Uint8Array.from(atob(jwk.x.replace(/-/g, '+').replace(/_/g, '/')), (ch) => ch.charCodeAt(0));
};
export const contributory = (out) => out.some((b) => b !== 0);
export async function x25519Shared(seed, peer) {
  let out;
  try {
    const pub = await S.importKey('raw', peer, { name: 'X25519' }, false, []);
    out = new Uint8Array(await S.deriveBits({ name: 'X25519', public: pub }, await xKey(seed), 256));
  } catch { throw new Refuse('refuse:x25519'); }
  need(contributory(out), 'refuse:x25519');
  return out;
}

// ---------------------------------------------------------------- builders
// The frame a sender with these inputs emits. Inputs are hex strings (numbers fixed-width big endian); the Ed25519 seed and the AEAD nonces are
// inputs so the output is reproducible. Ed25519 comes from WebCrypto (PKCS#8 around the 32-byte seed), which needs a runtime that implements it.
const PKCS8 = unhex('302e020100300506032b657004220420');
export const signer = async (seedHex) => {
  const key = await S.importKey('pkcs8', cat(PKCS8, unhex(seedHex)), { name: 'Ed25519' }, true, ['sign']);
  const jwk = await S.exportKey('jwk', key);
  const pub = Uint8Array.from(atob(jwk.x.replace(/-/g, '+').replace(/_/g, '/')), (ch) => ch.charCodeAt(0));
  return { pub, sign: async (data) => new Uint8Array(await S.sign({ name: 'Ed25519' }, key, data)) };
};
const aesSeal = async (key, nonce, pt, ad) => {
  const k = await S.importKey('raw', key, 'AES-GCM', false, ['encrypt']);
  return new Uint8Array(await S.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: ad }, k, pt));
};

export async function build(kind, inp) {
  const x = Object.fromEntries(Object.entries(inp).filter(([, v]) => typeof v === 'string').map(([k, v]) => [k, unhex(v)]));
  if (kind === 'key') {
    const sg = await signer(inp.from_seed);
    const items = [];
    for (const it of inp.items) {
      const [to, re, kct, nonce, pt] = ['to', 're', 'kct', 'nonce', 'pt'].map((f) => unhex(it[f]));
      const ctx = ctxKey({ room_id: x.room_id, incarnation: x.incarnation, rules_hash: x.rules_hash, chk: x.chk, frm: sg.pub, to, se: x.se, re, g: x.g, n: x.n });
      const ct = await aesSeal(await hkdf32(cat(x.x_ss, x.m_ss, kct), await sha256(ctx), enc.encode('erwinsbox/v5/key-item')), nonce, pt, ctx);
      items.push({ to, re, kct, nonce, ct, sig: await sg.sign(cat(ctx, kct, nonce, ct)) });
    }
    return wrap(encodeKey({ ver: VER, frm: sg.pub, se: x.se, chk: x.chk, g: x.g, n: x.n, items }));
  }
  if (kind === 'record') {
    const sg = await signer(inp.from_seed);
    const ctx = ctxRec({ room_id: x.room_id, incarnation: x.incarnation, rules_hash: x.rules_hash, chk: x.chk, scope: await scopeOf(inp.members.map(unhex)), frm: sg.pub, g: x.g, n: x.n });
    need(x.payload.length <= MAX_PAYLOAD, 'refuse:length');
    const ct = await aesSeal(await hmac256(x.ck, 1), x.nonce, cat(u16(x.payload.length), x.payload, new Uint8Array(BODY - 2 - x.payload.length)), ctx);
    return wrap(encodeRecord({ ver: VER, frm: sg.pub, g: x.g, n: x.n, chk: x.chk, nonce: x.nonce, ct, sig: await sg.sign(cat(ctx, x.nonce, ct)) }));
  }
  if (kind === 'outer') {
    return cat(x.nonce, await aesSeal(x.key, x.nonce, x.inner, cat(label('cw5outer'), u8(VER), x.room_id, u8(x.cls[0]))));
  }
  const sg = await signer(['join', 'lreq', 'vreq', 'announce'].includes(kind) ? inp.from_seed : inp.authority_seed);
  const signed = async (name, body) => wrap(cat(body, await sg.sign(cat(label(name), body.slice(1)))));
  const head = (t) => cat(u8(t), u8(VER), x.room_id, x.incarnation);
  if (kind === 'join') {
    need(x.keys.length === JOIN_KEYS && x.challenge.length === 32 && x.e.length === 4, 'refuse:malformed');
    return signed('cw5join', cat(head(T.join), sg.pub, x.e, x.keys, x.challenge));
  }
  if (kind === 'lreq') {
    need(x.chk.length === 32 && x.c.length === 8 && x.nonce.length === 16, 'refuse:malformed');
    return signed('cw5lreq', cat(head(T.lreq), sg.pub, x.chk, x.c, x.nonce));
  }
  if (kind === 'announce') {
    need(x.keys.length === JOIN_KEYS && x.e.length === 4, 'refuse:malformed');
    return signed('cw5announce', cat(head(T.announce), sg.pub, x.e, x.keys));
  }
  if (kind === 'vreq') {
    need(x.seq.length === 8, 'refuse:malformed');
    return signed('cw5vreq', cat(head(T.vreq), sg.pub, x.seq));
  }
  if (kind === 'view') {
    const ms = inp.members.map(unhex);
    return signed('cw5view', cat(head(T.view), x.rules_hash, sg.pub, x.seq, x.pred, u8(ms.length), ...ms));
  }
  if (kind === 'approval') return signed('cw5appr', cat(head(T.appr), x.challenge, x.binding, x.seq, x.digest, u16(x.nick.length), x.nick));
  if (kind === 'close') return signed('cw5close', cat(head(T.close), sg.pub));
  if (kind === 'lease') return signed('cw5lease', cat(head(T.lease), x.req_hash, x.seq, x.chk_creator));
  throw new RangeError(`unknown kind ${kind}`);
}

// ---------------------------------------------------------------- opening
// The plaintext of a Keys item (`ck ‖ fk`) or null; `ctx` is the context of that item.
export async function openKeyItem(ctx, it, xSs, mSs) {
  return aesOpen(await hkdf32(cat(xSs, mSs, it.kct), await sha256(ctx), enc.encode('erwinsbox/v5/key-item')), it.nonce, it.ct, ctx);
}
// The body of a record under chain key `ck`, or null; `ctx` is the context of that record.
export async function openRecord(ck, r, ctx) {
  return aesOpen(await hmac256(ck, 1), r.nonce, r.ct, ctx);
}

// The payload inside a record body `len(2) ‖ payload ‖ zeros`.
export function recordPayload(pt) {
  const n = pt[0] * 256 + pt[1];
  need(pt.length >= 2 && 2 + n <= pt.length && pt.slice(2 + n).every((x) => x === 0), 'refuse:payload');
  return pt.slice(2, 2 + n);
}

export const MAX_PAYLOAD = BODY - 2;
export const MAX_TTL_S = 604800;
// Data bytes in every chunk of a file or voice message but the last.
export const CHUNK = 2816;
export const MAX_FILE = 5 * 2 ** 20;
export const MAX_VOICE = 512 * 2 ** 10;
export const MAX_CHUNKS = Math.ceil(MAX_FILE / CHUNK);
const ANN_FIXED = 1 + 4 + 1 + 4 + 4 + 32 + 1;
const CHUNK_FIXED = 1 + 4 + 4 + 4;
export const AUDIO_TYPES = ['audio/webm', 'audio/ogg', 'audio/mp4'];
export const FILE_TYPES = ['image/png', 'image/jpeg', 'image/gif', 'image/webp', ...AUDIO_TYPES, 'application/octet-stream'];
const PAYLOAD_KINDS = ['text', 'file', 'voice', 'chunk', 'pad'];
const utf8 = (b) => { try { return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(b); } catch { throw new Refuse('refuse:payload'); } };

// The fields of a record payload, or a 'refuse:payload' refusal. Only what the payload alone decides: whether a chunk belongs to an
// announcement of the same sender, checkpoint and generation, its index against the count and its length are the receiver's checks.
export function parsePayload(p) {
  const ok = (c) => need(c, 'refuse:payload');
  ok(p.length >= 1 && p.length <= MAX_PAYLOAD && p[0] >= 1 && p[0] <= 5);
  const kind = PAYLOAD_KINDS[p[0] - 1];
  if (kind === 'pad') { ok(p.length === 1); return { kind }; }
  if (kind === 'chunk') {
    ok(p.length > CHUNK_FIXED && p.length <= CHUNK_FIXED + CHUNK);
    const index = rd(p.subarray(9, 13));
    ok(index < MAX_CHUNKS);
    return { kind, ann_g: rd(p.subarray(1, 5)), ann_n: rd(p.subarray(5, 9)), index, data: hex(p.subarray(13)) };
  }
  ok(p.length >= 6);
  const ttl = rd(p.subarray(1, 5)), flags = p[5];
  ok(ttl <= MAX_TTL_S && flags <= 1);
  if (kind === 'text') {
    ok(p.length > 6);
    utf8(p.subarray(6));
    return { kind, ttl, flags, text: hex(p.subarray(6)) };
  }
  ok(p.length >= ANN_FIXED);
  const size = rd(p.subarray(6, 10)), count = rd(p.subarray(10, 14)), ml = p[46];
  ok(p.length > ANN_FIXED + ml);
  const mimeB = p.subarray(ANN_FIXED, ANN_FIXED + ml), nl = p[ANN_FIXED + ml], name = p.subarray(ANN_FIXED + ml + 1);
  ok(name.length === nl);
  ok(size >= 1 && size <= (kind === 'file' ? MAX_FILE : MAX_VOICE) && count === Math.ceil(size / CHUNK));
  ok(mimeB.every((c) => c < 0x80));
  const mime = utf8(mimeB);
  ok((kind === 'file' ? FILE_TYPES : AUDIO_TYPES).includes(mime));
  if (kind === 'voice') ok(nl === 0);
  else ok(nl >= 1 && ![...utf8(name)].some((ch) => /\p{Cc}/u.test(ch) || '/\\:'.includes(ch)));
  return { kind, ttl, flags, size, count, sha256: hex(p.subarray(14, 46)), mime, name: hex(name) };
}

// The bytes of a payload from its fields, in the form parsePayload gives them.
export function encodePayload(f) {
  const code = u8(PAYLOAD_KINDS.indexOf(f.kind) + 1);
  if (f.kind === 'pad') return code;
  if (f.kind === 'chunk') return cat(code, u32(f.ann_g), u32(f.ann_n), u32(f.index), unhex(f.data));
  if (f.kind === 'text') return cat(code, u32(f.ttl), u8(f.flags), unhex(f.text));
  const mime = enc.encode(f.mime), name = unhex(f.name);
  return cat(code, u32(f.ttl), u8(f.flags), u32(f.size), u32(f.count), unhex(f.sha256), u8(mime.length), mime, u8(name.length), name);
}

// A text payload, flag bit 0 for read-once.
export const textPayload = (text, ttl = 0, once = false) => cat(u8(1), u32(ttl), u8(once ? 1 : 0), text);

// ---------------------------------------------------------------- verdicts
async function judgeKey(c) {
  const rx = c.rx;
  const k = parseKey(unwrap(unhex(c.inner)));
  need(k.ver === VER, 'refuse:version');
  need(hex(k.frm) === rx.sender, 'refuse:sender');
  const mine = k.items.filter((i) => hex(i.to) === rx.to);
  need(mine.length > 0, 'refuse:recipient');
  const it = mine[0];
  need(rd(it.re) === rx.re && rd(k.se) === rx.sender_se, 'refuse:epoch');
  const chk = hex(k.chk);
  const unknown = chk !== rx.chk;
  if (unknown && rx.history.includes(chk)) throw new Refuse('classify:earlier');
  need(unknown || rd(k.g) > rx.installed_g, 'refuse:stale');
  const ctx = ctxKey({ room_id: unhex(rx.room_id), incarnation: unhex(rx.incarnation), rules_hash: unhex(rx.rules_hash), chk: k.chk, frm: k.frm, to: it.to, se: k.se, re: it.re, g: k.g, n: k.n });
  need(await verifySig(k.frm, it.sig, cat(ctx, it.kct, it.nonce, it.ct)), 'refuse:signature');
  if (unknown) return 'hold:unknown-signed';
  const key = await hkdf32(cat(unhex(rx.x_ss), unhex(rx.m_ss), it.kct), await sha256(ctx), enc.encode('erwinsbox/v5/key-item'));
  need(await aesOpen(key, it.nonce, it.ct, ctx) !== null, 'refuse:aead');
  return 'accept';
}

async function judgeRecord(c) {
  const rx = c.rx;
  const r = parseRecord(unwrap(unhex(c.inner)));
  need(r.ver === VER, 'refuse:version');
  need(hex(r.frm) === rx.sender, 'refuse:sender');
  const chk = hex(r.chk);
  if (chk !== rx.chk) throw new Refuse(rx.history.includes(chk) ? 'classify:earlier' : 'hold:unknown-no-signal');
  const ctx = ctxRec({ room_id: unhex(rx.room_id), incarnation: unhex(rx.incarnation), rules_hash: unhex(rx.rules_hash), chk: r.chk, scope: await scopeOf(rx.members.map(unhex)), frm: r.frm, g: r.g, n: r.n });
  need(await verifySig(r.frm, r.sig, cat(ctx, r.nonce, r.ct)), 'refuse:signature');
  const pt = await aesOpen(await hmac256(unhex(rx.ck), 1), r.nonce, r.ct, ctx);
  need(pt !== null, 'refuse:aead');
  parsePayload(recordPayload(pt));
  return 'accept';
}

async function judgeView(c) {
  const rx = c.rx;
  const raw = unwrap(unhex(c.inner));
  const v = parseView(raw);
  need(v.membersOk, 'refuse:canonical');
  need(v.ver === VER, 'refuse:version');
  need(hex(v.room) === rx.room_id && hex(v.inc) === rx.incarnation && hex(v.rules) === rx.rules_hash, 'refuse:context');
  need(hex(v.auth) === rx.authority, 'refuse:authority');
  need(await verifySig(v.auth, v.sig, cat(label('cw5view'), v.body.slice(1))), 'refuse:signature');
  need(hex(v.pred) === rx.chk, 'refuse:predecessor');
  need(v.seq === rx.seq + 1, 'refuse:sequence');
  need(v.members.some((m) => hex(m) === rx.self), 'removed');
  return 'accept';
}

async function approvalChecks(inner, rx) {
  const a = parseApproval(unwrap(inner));
  need(a.ver === VER, 'refuse:version');
  need(hex(a.room) === rx.room_id && hex(a.inc) === rx.incarnation, 'refuse:context');
  need(await verifySig(unhex(rx.authority), a.sig, cat(label('cw5appr'), a.body.slice(1))), 'refuse:authority');
  need(hex(a.challenge) === rx.challenge, 'refuse:challenge');
  need(hex(a.binding) === rx.binding, 'refuse:binding');
  return a;
}

async function judgeApproval(c) {
  await approvalChecks(unhex(c.inner), c.rx);
  return 'approval-verified';
}

async function judgeAdmission(c) {
  const rx = c.rx;
  const binding = hex(await sha256(cat(unhex(rx.identity), unhex(rx.keys))));
  const a = await approvalChecks(unhex(c.inner), { room_id: rx.room_id, incarnation: rx.incarnation, authority: rx.authority, challenge: rx.challenge, binding });
  if (!('view' in c)) throw new Refuse('pending:view');
  const v = parseView(unhex(c.view));
  need(v.membersOk, 'refuse:canonical');
  need(v.ver === VER, 'refuse:version');
  need(hex(v.room) === rx.room_id && hex(v.inc) === rx.incarnation, 'refuse:context');
  need(hex(v.auth) === rx.authority, 'refuse:authority');
  need(await verifySig(v.auth, v.sig, cat(label('cw5view'), v.body.slice(1))), 'refuse:signature');
  need(hex(await sha256(unhex(c.view))) === hex(a.digest), 'refuse:view-digest');
  need(v.seq === a.seq, 'refuse:view-sequence');
  need(v.members.some((m) => hex(m) === rx.identity), 'refuse:membership');
  return 'admitted';
}

async function judgeClose(c) {
  const rx = c.rx;
  const raw = unwrap(unhex(c.inner));
  need(raw.length === 2 + 32 + 8 + 32 + 64 && raw[0] === T.close, 'refuse:canonical');
  need(raw[1] === VER, 'refuse:version');
  need(hex(raw.slice(2, 34)) === rx.room_id && hex(raw.slice(34, 42)) === rx.incarnation, 'refuse:context');
  need(hex(raw.slice(42, 74)) === rx.authority, 'refuse:authority');
  need(await verifySig(raw.slice(42, 74), raw.slice(74), cat(label('cw5close'), raw.slice(1, 74))), 'refuse:signature');
  return 'accept';
}

async function judgeLease(c) {
  const rx = c.rx;
  const raw = unwrap(unhex(c.inner));
  need(raw.length === 2 + 32 + 8 + 32 + 8 + 32 + 64 && raw[0] === T.lease, 'refuse:canonical');
  need(raw[1] === VER, 'refuse:version');
  need(hex(raw.slice(2, 34)) === rx.room_id && hex(raw.slice(34, 42)) === rx.incarnation, 'refuse:context');
  need(await verifySig(unhex(rx.authority), raw.slice(raw.length - 64), cat(label('cw5lease'), raw.slice(1, raw.length - 64))), 'refuse:signature');
  need(hex(raw.slice(42, 74)) === rx.pending, 'refuse:not-pending');
  need(rx.elapsed < rx.deadline, 'refuse:late');
  const seq = rd(raw.slice(74, 82));
  const chk = hex(raw.slice(82, 114));
  if (chk === rx.chk) { need(seq === rx.seq, 'refuse:sequence'); return 'accept'; }
  if (rx.history.includes(chk)) { need(seq < rx.seq, 'refuse:sequence'); return 'extend:superseded'; }
  need(seq > rx.seq, 'refuse:sequence');
  return 'behind';
}

// The fields of a join request the creator binds in its approval. The frame is checked by judge first.
export const parseJoin = (raw) => ({ identity: raw.slice(42, 74), keys: raw.slice(78, 78 + JOIN_KEYS), challenge: raw.slice(78 + JOIN_KEYS, 110 + JOIN_KEYS) });

// The creator's checks of a join request before it approves: frame, context, the signature of the identity it names, the first epoch,
// an identity never seen in this incarnation and a challenge never answered.
async function judgeJoin(c) {
  const rx = c.rx;
  const raw = unwrap(unhex(c.inner));
  need(raw.length === JOIN_LEN && raw[0] === T.join, 'refuse:canonical');
  need(raw[1] === VER, 'refuse:version');
  need(hex(raw.slice(2, 34)) === rx.room_id && hex(raw.slice(34, 42)) === rx.incarnation, 'refuse:context');
  const j = parseJoin(raw);
  need(await verifySig(j.identity, raw.slice(-64), cat(label('cw5join'), raw.slice(1, -64))), 'refuse:signature');
  need(rd(raw.slice(74, 78)) === 1, 'refuse:epoch');
  need(!rx.seen.includes(hex(j.identity)), 'refuse:member');
  need(!rx.answered.includes(hex(j.challenge)), 'refuse:challenge');
  return 'accept';
}

// The creator's checks of a lease request: a member of its current view other than itself signed it, and its counter is above the highest the
// creator answered for that identity (`answered`: u64 hex per identity, absent is 0). Fixed-width hex compares as the numbers do.
async function judgeLreq(c) {
  const rx = c.rx;
  const raw = unwrap(unhex(c.inner));
  need(raw.length === LREQ_LEN && raw[0] === T.lreq, 'refuse:canonical');
  need(raw[1] === VER, 'refuse:version');
  need(hex(raw.slice(2, 34)) === rx.room_id && hex(raw.slice(34, 42)) === rx.incarnation, 'refuse:context');
  const q = hex(raw.slice(42, 74));
  need(rx.members.includes(q) && q !== rx.self, 'refuse:sender');
  need(await verifySig(raw.slice(42, 74), raw.slice(-64), cat(label('cw5lreq'), raw.slice(1, -64))), 'refuse:signature');
  need(hex(raw.slice(106, 114)) > (rx.answered[q] ?? '0000000000000000'), 'refuse:replay');
  return 'accept';
}

// A member's checks of another member's announcement before it replaces that member's receive keys: a member of the held view other than itself
// signed it; against the keys the receiver holds for it (`peers`: epoch `e` and `keys` per identity), if any, the epoch does not go back and the
// held epoch again is a duplicate with the same keys and an equivocation with others. With no keys held, the announcement gives the first.
async function judgeAnnounce(c) {
  const rx = c.rx;
  const raw = unwrap(unhex(c.inner));
  need(raw.length === ANNOUNCE_LEN && raw[0] === T.announce, 'refuse:canonical');
  need(raw[1] === VER, 'refuse:version');
  need(hex(raw.slice(2, 34)) === rx.room_id && hex(raw.slice(34, 42)) === rx.incarnation, 'refuse:context');
  const q = hex(raw.slice(42, 74));
  need(rx.members.includes(q) && q !== rx.self, 'refuse:sender');
  need(await verifySig(raw.slice(42, 74), raw.slice(-64), cat(label('cw5announce'), raw.slice(1, -64))), 'refuse:signature');
  const held = rx.peers[q] ?? { e: 0, keys: '' };
  const e = raw.slice(74, 78).reduce((v, b) => v * 256 + b, 0);
  const keys = hex(raw.slice(78, 78 + JOIN_KEYS));
  need(e >= held.e, 'refuse:stale');
  need(!(e === held.e && keys === held.keys), 'duplicate');
  need(!(e === held.e && keys !== held.keys), 'refuse:equivocation');
  return 'accept';
}

// A responder's checks of a view request: `q` is a member of one of the views it keeps (`kept`: seq and members of each) other than itself, so a
// removed member may still ask and learn its removal; `q` signed it; the asked view is one it keeps. The rate of answers is the session's.
async function judgeVreq(c) {
  const rx = c.rx;
  const raw = unwrap(unhex(c.inner));
  need(raw.length === VREQ_LEN && raw[0] === T.vreq, 'refuse:canonical');
  need(raw[1] === VER, 'refuse:version');
  need(hex(raw.slice(2, 34)) === rx.room_id && hex(raw.slice(34, 42)) === rx.incarnation, 'refuse:context');
  const q = hex(raw.slice(42, 74));
  need(q !== rx.self && rx.kept.some((k) => k.members.includes(q)), 'refuse:sender');
  need(await verifySig(raw.slice(42, 74), raw.slice(-64), cat(label('cw5vreq'), raw.slice(1, -64))), 'refuse:signature');
  const seq = raw.slice(74, 82).reduce((v, b) => v * 256 + b, 0);
  need(rx.kept.some((k) => k.seq === seq), 'refuse:not-held');
  return 'accept';
}

// Elapsed time since the send of the last ACCEPTED request is the larger of the monotonic and the wall reading; a gap that the wall
// clock sees and the monotonic clock does not (a suspension, or a jump of the wall clock) leaves the lease unverified.
export function clockState(accepted, prev, now, window, slack) {
  const elapsed = Math.max(now.mono - accepted.mono, now.wall - accepted.wall);
  if (elapsed >= window) return 'expired';
  const gapMono = now.mono - prev.mono;
  const gapWall = now.wall - prev.wall;
  if (gapWall < 0 || gapWall - gapMono > slack) return 'unverified';
  return 'alive';
}
const judgeLeaseClock = (c) => clockState(c.rx.accepted, c.rx.prev, c.rx.now, c.rx.window, c.rx.slack);

async function judgeOuter(c) {
  const f = unhex(c.frame);
  need(f.length === FRAME, 'refuse:length');
  const cls = c.expect_class;
  const ad = cat(label('cw5outer'), u8(VER), unhex(c.room_id), u8(cls));
  const inner = await aesOpen(unhex(c.keys[String(cls)]), f.slice(0, 12), f.slice(12), ad);
  need(inner !== null, 'refuse:aead');
  const cn = unwrap(inner);
  const typ = cn.length ? cn[0] : 0;
  need((cls === 0 ? ROOM_CLASS : SENDER_CLASS).has(typ), 'refuse:class');
  return 'accept';
}

const JUDGES = { key: judgeKey, record: judgeRecord, view: judgeView, approval: judgeApproval, admission: judgeAdmission, close: judgeClose,
  outer: judgeOuter, lease: judgeLease, 'lease-clock': judgeLeaseClock, join: judgeJoin, lreq: judgeLreq, vreq: judgeVreq, announce: judgeAnnounce };

export async function judge(c) {
  try {
    return await JUDGES[c.kind](c);
  } catch (e) {
    if (e instanceof Refuse) return e.message;
    if (e instanceof RangeError || e instanceof TypeError) return 'refuse:malformed';
    throw e;
  }
}

// ---------------------------------------------------------------- the lease machine
const EMIT = { active: { record: 1, item: 1, lreq: 1, vreq: 1 }, unverified: { record: 0, item: 0, lreq: 0, vreq: 1 },
  behind: { record: 0, item: 0, lreq: 1, vreq: 1 }, terminal: { record: 0, item: 0, lreq: 0, vreq: 0 } };

export const leaseStart = (start) => ({ status: 'active', accepted: { ...start }, prev: { ...start }, pending: null, sends: {}, n: 0, lastSend: start.mono, fresh: null });

function leaseSend(S, now) {
  S.n += 1;
  S.sends[S.n] = { ...now };
  S.pending = S.n;
  S.lastSend = now.mono;
  return S.n;
}

// One event: the clock is read first (expiry, suspension, the window of a fresh request, the periodic request), then the event.
// Peer traffic changes nothing.
export function leaseStep(S, ev, params) {
  const now = { mono: ev.mono, wall: ev.wall };
  const sent = [];
  if (S.status !== 'terminal') {
    const verdict = clockState(S.accepted, S.prev, now, params.window, params.slack);
    if (verdict === 'expired') { S.status = 'terminal'; S.pending = null; }
    else if (verdict === 'unverified') { S.status = 'unverified'; sent.push(leaseSend(S, now)); S.fresh = { ...now }; }
    else if (S.status === 'unverified') {
      if (Math.max(now.mono - S.fresh.mono, now.wall - S.fresh.wall) >= params.fresh_window) { S.status = 'terminal'; S.pending = null; }
    } else if (now.mono - S.lastSend >= params.period) sent.push(leaseSend(S, now));
  }
  if (S.status !== 'terminal') {
    if (ev.ev === 'answer' && ev.for === S.pending) {
      const req = S.sends[ev.for];
      if (S.status === 'unverified' || req.mono > S.accepted.mono) S.accepted = { ...req };
      S.pending = null;
      if (S.status === 'unverified') S.status = 'active';
      if (ev.chk === 'other') S.status = 'behind';
    }
    S.prev = now;
  }
  const out = { status: S.status, deadline: S.accepted.mono + params.window, pending: S.pending, sent };
  if (ev.ev === 'emit') out.allowed = Boolean(EMIT[S.status][ev.kind]);
  return out;
}

export function runSequence(q) {
  const S = leaseStart(q.start);
  return q.steps.map((st) => leaseStep(S, st.event, q.params));
}

// ---------------------------------------------------------------- the invitation and the outer frame
const b64u = (b) => btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) return null;
  let p = s.replace(/-/g, '+').replace(/_/g, '/');
  while (p.length % 4) p += '=';
  const b = Uint8Array.from(atob(p), (c) => c.charCodeAt(0));
  return b64u(b) === s ? b : null;
};

// The invitation fragment: `S(32) ‖ incarnation(8) ‖ authority(32) ‖ flags(1)`, base64url without padding. Flag bit 0 says the room needs a
// keyword; any other bit refuses the link.
export const inviteFragment = (i) => b64u(cat(i.secret, i.incarnation, i.authority, u8(i.keyword ? 1 : 0)));
export function parseInvite(f) {
  try {
    const b = unb64u(f);
    if (!b || b.length !== 73 || (b[72] & ~1) !== 0) return null;
    return { secret: b.slice(0, 32), incarnation: b.slice(32, 40), authority: b.slice(40, 72), keyword: b[72] === 1 };
  } catch { return null; }
}

// Spaces trimmed from both ends of a keyword: the same explicit set as in v4 and in Rust.
const KW_SP = '\\t-\\r \\u0085\\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000\\ufeff';
const KEYWORD_SPACE = new RegExp(`^[${KW_SP}]+|[${KW_SP}]+$`, 'gu');

// `room_id` and `room_key` of an incarnation: HKDF-SHA-256 with the incarnation as salt over `ikm = S ‖ PBKDF2(NFC(K), "erwinsbox/v5/keyword" ‖ S,
// 600k)`, or `ikm = S` without a keyword.
export const keywordOf = (k) => String(k ?? '').replace(KEYWORD_SPACE, '').normalize('NFC');
export async function deriveRoom(secret, incarnation, keyword) {
  const kw = keywordOf(keyword);
  let ikm = secret;
  if (kw) {
    const base = await S.importKey('raw', enc.encode(kw), 'PBKDF2', false, ['deriveBits']);
    const k = new Uint8Array(await S.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: cat(enc.encode('erwinsbox/v5/keyword'), secret), iterations: 600000 }, base, 256));
    ikm = cat(secret, k);
    k.fill(0);
  }
  const out = [await hkdf32(ikm, incarnation, enc.encode('erwinsbox/v5/room-id')), await hkdf32(ikm, incarnation, enc.encode('erwinsbox/v5/room-key'))];
  if (ikm !== secret) ikm.fill(0);
  return { roomId: out[0], roomKey: out[1] };
}

// The rules every member of the incarnation applies, as carried by the link: only whether a keyword is needed.
export const rulesHash = (keyword) => sha256(cat(enc.encode('erwinsbox/v5/rules'), u8(keyword ? 1 : 0)));

// The outer class of a padded inner frame by its type: 1 for a record (the sender's frame key), 0 for everything else (`room_key`).
export const classOf = (inner) => { try { return SENDER_CLASS.has(unwrap(inner)[0]) ? 1 : 0; } catch { return 0; } };

export const sealOuter = async (key, roomId, inner, nonce) => cat(nonce, await aesSeal(key, nonce, inner, cat(label('cw5outer'), u8(VER), roomId, u8(classOf(inner)))));

// The padded inner frame, if `frame` opens under `key` (raw bytes or an openKey) as class `cls` and carries a type of that class; null otherwise.
export async function openOuter(key, roomId, cls, frame) {
  if (frame.length !== FRAME) return null;
  const inner = await aesOpen(key, frame.slice(0, 12), frame.slice(12), cat(label('cw5outer'), u8(VER), roomId, u8(cls)));
  return inner && classOf(inner) === cls ? inner : null;
}

// The safety hash a member reads aloud: room id and the sorted identities of the members it holds.
export const sas = (roomId, ids) => sha256(cat(enc.encode('cw5sas'), roomId, ...ids.map(hex).sort().map(unhex)));
