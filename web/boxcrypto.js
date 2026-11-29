// erwinsbox wire protocol v4, WebCrypto only. Mirror of crates/proto/src/lib.rs: keep in sync.
import { ml_kem768 } from './mlkem.js';

const S = crypto.subtle;
const te = new TextEncoder();
const td = new TextDecoder();
export const INNER = 4096;
export const FRAME = 12 + INNER + 16;
export const HEARTBEAT_MS = 20000;
export const MAX_FILE = 5 * 1024 * 1024;
export const MAX_TTL = 7 * 24 * 3600;
const KEYWORD_ROUNDS = 600000;
const EXPIRE_MS = 65000;
// Rotate after a random time (ms) in REKEY_MS, never on a message count: the rotation schedule
// is visible to whoever holds the link and must not reveal activity. Same as crates/proto.
const REKEY_MS = [60000, 240000];
const PEER_FKS = 3; // frame keys kept per peer, for frames in flight across its rotations
const between = ([lo, hi]) => lo + (crypto.getRandomValues(new Uint32Array(1))[0] % (hi - lo + 1));
const MAX_SKIP = 2000;
const KEYS_PER_FRAME = 2; // each item carries a 1088-byte ML-KEM ciphertext
const OLD_KEYS = 4; // old epoch keys kept for key frames still in flight
const CHUNK = 2048;
// Every message body (text, file announcement, file piece, chaff) is padded to this size before
// encryption, so all msg frames look the same. Same as crates/proto.
const BODY = 2832;
const MAX_INCOMING = 8;
const MAX_INCOMING_PER_PEER = 2; // unfinished transfers one member may hold open
const STALL_MS = 60000; // a transfer with no new piece for this long is dropped
const U32_MAX = 2 ** 32 - 1;
const EXHAUSTED = 'session exhausted: leave and rejoin the room';
const MAX_PEERS = 63; // the relay's 64 members minus ourselves
// Tombstones per session. Admission reserves one for every active peer, so this is never
// exceeded and no tombstone is ever evicted (evicting one would let its hello be replayed).
const MAX_RETIRED = 4096;
const HELLO_BURST = 64; // hellos that reach signature and KEM work: a burst, then one per refill
const HELLO_REFILL_MS = 1000;
export const MAX_QUEUE = 4096; // frames a client may hold waiting to be sent (about 17 MB)

// A client's send queue, bounded at MAX_QUEUE frames including held reservations. Clients end
// the session when push refuses: the pacer alone does not bound memory. Each call is atomic (one
// JS thread); a reservation keeps room for a file across the await of sendFile.
export class Outbox {
  #q = [];
  #held = 0;
  #front = 0; // urgent frames at the head of the queue
  get length() { return this.#q.length; }
  // Drops every queued frame. Reservations stay: a pending sendFile still frees its own.
  clear() { this.#q.length = 0; this.#front = 0; }
  shift() { if (this.#front) this.#front--; return this.#q.shift(); }
  // Removes every frame drop(f) is true for; the others keep their order, the urgent ones still at the head. -> how many were removed.
  drop(drop) {
    const before = this.#q.length;
    let front = 0;
    this.#q = this.#q.filter((f, i) => { const keep = !drop(f); if (keep && i < this.#front) front++; return keep; });
    this.#front = front;
    return before - this.#q.length;
  }
  // Appends frames, or throws and appends nothing past MAX_QUEUE. A frame urgent(f) says is urgent goes after the urgent ones already at the
  // head instead, ahead of the rest: urgent frames leave in the order they came, and so do the others.
  push(frames, urgent = null) {
    if (this.#q.length + this.#held + frames.length > MAX_QUEUE) throw new Error('send queue full: leaving the box');
    for (const f of frames) {
      if (urgent?.(f)) this.#q.splice(this.#front++, 0, f);
      else this.#q.push(f);
    }
  }
  // Holds room for n frames, or returns null. fill(frames) appends at most n frames in that room;
  // cancel() frees it. Either ends the reservation: a later fill throws, a later cancel does nothing.
  reserve(n) {
    if (this.#q.length + this.#held + n > MAX_QUEUE) return null;
    this.#held += n;
    let open = true;
    const free = () => { if (open) { open = false; this.#held -= n; return true; } return false; };
    return {
      fill: (frames) => {
        if (!free()) throw new Error('reservation already used');
        if (frames.length > n) throw new Error('send queue full: leaving the box');
        this.#q.push(...frames);
      },
      cancel: () => { free(); },
    };
  }
}
// Most frames sendFile makes for len bytes: announcement and pieces, plus one rotation (rekey and
// key frames for up to MAX_PEERS) in case the chain runs out midway. Reserve this much first.
export const fileFrames = (len) => Math.ceil(len / CHUNK) + 1 + 1 + Math.ceil(MAX_PEERS / KEYS_PER_FRAME);
const B32 = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
// 256 single-codepoint emoji for the visual safety code (one per byte). Same list in crates/proto.
export const SAS_EMOJI = [...'🐶🐱🐭🐹🐰🦊🐻🐼🐨🐯🦁🐮🐷🐸🐵🐔🐧🐦🐤🦆🦅🦉🦇🐺🐗🐴🦄🐝🐛🦋🐌🐞🐜🦗🦂🐢🐍🦎🦖🦕🐙🦑🦐🦞🦀🐡🐠🐟🐬🐳🐋🦈🐊🐅🐆🦓🦍🐘🦛🦏🐪🐫🦒🦘🐃🐂🐄🐎🐖🐏🐑🦙🐐🦌🐕🐩🐈🐓🦃🦚🦜🦢🐇🦝🦡🐁🐀🦔🍏🍎🍐🍊🍋🍌🍉🍇🍓🍈🍒🍑🥭🍍🥥🥝🍅🍆🥑🥦🥬🥒🌽🥕🥔🍠🥐🥯🍞🥖🥨🧀🥚🍳🥞🥓🥩🍗🍖🌭🍔🍟🍕🥪🥙🌮🌯🥗🥘🥫🍝🍜🍲🍛🍣🍱🥟🍤🍙🍚🍘🍥🥠🥮🍢🍡🍧🍨🍦🥧🧁🍰🎂🍮🍭🍬🍫🍿🍩🍪🌰🥜🍯🥛🍼☕🍵🥤🍶🍺🍻🥂🍷🥃🍸🍹🍾⚽🏀🏈⚾🥎🎾🏐🏉🎱🏓🏸🥅🏒🏑🥍🏏⛳🏹🎣🥊🥋🎽🛹🛷🥌🎿🌵🎄🌲🌳🌴🌱🌿🍀🎍🎋🍃🍂🍁🍄🐚🌾💐🌷🌹🥀🌺🌸🌼🌻🌞🌝🌛🌜🌚🌕🌙🌎💫⭐🌟✨⚡🔥🌈⛅⛄🌊💧🎈🎁'];

export const b64 = (u8) => {
  let s = '';
  for (const b of u8) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
export const unb64 = (s) => {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s)) throw new Error('bad base64');
  let p = s.replace(/-/g, '+').replace(/_/g, '/');
  while (p.length % 4) p += '=';
  const u = Uint8Array.from(atob(p), (c) => c.charCodeAt(0));
  // Canonical only, as Rust's engine: one accepted spelling per byte string (unused bits zero).
  if (b64(u) !== s) throw new Error('bad base64');
  return u;
};

// Received frames and bodies, accepted exactly when the Rust client accepts them. Two passes, as
// in Rust. parseJson checks the whole text, ignored members included: valid UTF-8 without a
// byte order mark, standard JSON, no lone surrogate escape, numbers that fit a double, at most
// 127 levels of nesting. It also keeps what JSON.parse loses: which member names repeat, and
// how each number was written ("0.0" is not the integer 0). typed() then reads only the
// declared members: each struct an object (not an array), each declared member present once and
// of its type; unknown members are ignored.
const DUPS = Symbol('dups');
class Num { constructor(t) { this.t = t; } }
const strictUtf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const NUMBER = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;
function parseJson(bytes) {
  const s = strictUtf8.decode(bytes);
  let i = 0, depth = 0;
  const bad = () => { throw new Error('bad json'); };
  const ws = () => { while (s[i] === ' ' || s[i] === '\t' || s[i] === '\n' || s[i] === '\r') i++; };
  const hex4 = () => { const h = s.slice(i, i + 4); if (!/^[0-9a-fA-F]{4}$/.test(h)) bad(); i += 4; return parseInt(h, 16); };
  function str() {
    let o = '';
    for (i++; ; ) {
      const c = s[i++];
      if (c === undefined || c < ' ') bad();
      if (c === '"') return o;
      if (c !== '\\') { o += c; continue; }
      const e = s[i++];
      if (e === 'u') {
        const u = hex4();
        if (u >= 0xdc00 && u <= 0xdfff) bad();
        if (u >= 0xd800 && u <= 0xdbff) {
          if (s[i] !== '\\' || s[i + 1] !== 'u') bad();
          i += 2;
          const l = hex4();
          if (l < 0xdc00 || l > 0xdfff) bad();
          o += String.fromCharCode(u, l);
        } else o += String.fromCharCode(u);
      } else if (e in ESC) o += ESC[e];
      else bad();
    }
  }
  function value() {
    ws();
    const c = s[i];
    if (c === '"') return str();
    if (c === '{' || c === '[') {
      if (++depth > 127) bad();
      i++;
      ws();
      let v;
      if (c === '[') {
        v = [];
        if (s[i] === ']') i++;
        else for (;;) { v.push(value()); ws(); if (s[i] === ',') i++; else if (s[i] === ']') { i++; break; } else bad(); }
      } else {
        v = Object.create(null);
        v[DUPS] = new Set();
        if (s[i] === '}') i++;
        else for (;;) {
          ws();
          if (s[i] !== '"') bad();
          const k = str();
          ws();
          if (s[i++] !== ':') bad();
          const x = value();
          if (Object.hasOwn(v, k)) v[DUPS].add(k); else v[k] = x;
          ws();
          if (s[i] === ',') i++; else if (s[i] === '}') { i++; break; } else bad();
        }
      }
      depth--;
      return v;
    }
    for (const [w, x] of [['true', true], ['false', false], ['null', null]]) if (s.startsWith(w, i)) { i += w.length; return x; }
    NUMBER.lastIndex = i;
    const m = NUMBER.exec(s);
    if (!m || !Number.isFinite(Number(m[0]))) bad();
    i += m[0].length;
    return new Num(m[0]);
  }
  const v = value();
  ws();
  if (i !== s.length) bad();
  return v;
}
const ESC = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };
const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v) && !(v instanceof Num);
const OPT = Symbol('opt'), DEF = Symbol('def');
const opt = (t) => ({ [OPT]: t }), def = (t, d) => ({ [DEF]: t, d });
// A struct: an object (never an array), every declared member once and of its type; others ignored.
function typed(v, schema) {
  if (!isObj(v)) throw new Error('bad json');
  const o = {};
  for (const [k, t] of Object.entries(schema)) {
    if (v[DUPS].has(k)) throw new Error('bad json');
    o[k] = member(v[k], t);
  }
  return o;
}
function member(x, t) {
  const bad = () => { throw new Error('bad json'); };
  if (t[OPT]) return x === undefined || x === null ? null : member(x, t[OPT]);
  if (t[DEF]) return x === undefined ? t.d : member(x, t[DEF]);
  if (t === 's') return typeof x === 'string' ? x : bad();
  if (t === 'b') return typeof x === 'boolean' ? x : bad();
  if (t === 'u') return x instanceof Num && /^(?:0|[1-9]\d*)$/.test(x.t) && Number(x.t) < 2 ** 32 ? Number(x.t) : bad();
  if (Array.isArray(t)) return Array.isArray(x) ? x.map((y) => typed(y, t[0])) : bad();
  return x === undefined ? bad() : typed(x, t);
}
const ITEM = { to: 's', re: 'u', kct: 's', nonce: 's', ct: 's' };
const FRAMES = {
  hello: { id: 's', dh: 's', kem: 's', e: 'u', nick: 's', reply: 'b', sig: 's' },
  rekey: { from: 's', dh: 's', kem: 's', e: 'u', sig: 's' },
  keys: { from: 's', se: 'u', g: 'u', n: 'u', items: [ITEM] },
  msg: { from: 's', g: 'u', n: 'u', nonce: 's', ct: 's', sig: 's' },
  hb: { from: 's', s: 'u', g: 'u', n: 'u', sig: 's' },
  bye: { from: 's', sig: 's' },
};
const BODY_SCHEMA = {
  text: opt('s'),
  file: opt({ id: 's', name: 's', mime: 's', size: 'u', sha: 's' }),
  ttl: def('u', 0),
  once: def('b', false),
  chunk: opt({ fid: 's', i: 'u', data: 's' }),
  chaff: def('b', false),
};
function parseFrame(bytes) {
  const v = parseJson(bytes);
  if (!isObj(v) || v[DUPS].has('t') || typeof v.t !== 'string' || !Object.hasOwn(FRAMES, v.t)) throw new Error('bad json');
  return { t: v.t, ...typed(v, FRAMES[v.t]) };
}
const parseBody = (bytes) => typed(parseJson(bytes), BODY_SCHEMA);
const cat = (...parts) => {
  const p = parts.map((x) => (typeof x === 'string' ? te.encode(x) : x));
  const o = new Uint8Array(p.reduce((n, x) => n + x.length, 0));
  let i = 0;
  for (const x of p) { o.set(x, i); i += x.length; }
  return o;
};
const be = (n) => { const o = new Uint8Array(4); new DataView(o.buffer).setUint32(0, n); return o; };
const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const hex = (u8) => [...u8].map((b) => b.toString(16).padStart(2, '0')).join('');
const isU32 = (n) => Number.isInteger(n) && n >= 0 && n < 2 ** 32;
const wipe = (u8) => { if (u8) u8.fill(0); }; // best effort: JS cannot promise erasure
const cmp = (a, b) => { for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i] - b[i]; return 0; };
const sha256 = async (d) => new Uint8Array(await S.digest('SHA-256', d));

async function hkdf(ikm, salt, info) {
  const k = await S.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await S.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: te.encode(info) }, k, 256));
}
async function hmac(k, d) {
  const key = await S.importKey('raw', k, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await S.sign('HMAC', key, new Uint8Array([d])));
}
const aes = (k, use) => S.importKey('raw', k, 'AES-GCM', false, [use]);
async function seal(k, ad, pt) {
  const iv = rand(12);
  return [iv, new Uint8Array(await S.encrypt({ name: 'AES-GCM', iv, additionalData: ad }, await aes(k, 'encrypt'), pt))];
}
async function open(k, iv, ad, ct) {
  if (iv.length !== 12) return null;
  try {
    return new Uint8Array(await S.decrypt({ name: 'AES-GCM', iv, additionalData: ad }, await aes(k, 'decrypt'), ct));
  } catch { return null; }
}
async function verify(id, sig, data) {
  try {
    const k = await S.importKey('raw', id, { name: 'Ed25519' }, false, ['verify']);
    return await S.verify({ name: 'Ed25519' }, k, sig, data);
  } catch { return false; }
}
// Key-exchange keys for one epoch: X25519 (non-extractable CryptoKey) + ML-KEM-768.
async function newEpochKeys() {
  const dh = await S.generateKey({ name: 'X25519' }, false, ['deriveBits']);
  const { publicKey: kemPub, secretKey: dk } = ml_kem768.keygen();
  return { dh, dhPub: new Uint8Array(await S.exportKey('raw', dh.publicKey)), kemPub, dk };
}
const KEM_PUB_LEN = 1184;
// FIPS 203 section 7.2 encapsulation key check, as Rust's parse_ek: every 12-bit coefficient of the
// first 1152 bytes (ByteDecode12, little-endian pairs in 3 bytes) is below q = 3329.
const kemOk = (k) => {
  if (k.length !== KEM_PUB_LEN) return false;
  for (let i = 0; i < 1152; i += 3) if ((k[i] | ((k[i + 1] & 15) << 8)) >= 3329 || ((k[i + 1] >> 4) | (k[i + 2] << 4)) >= 3329) return false;
  return true;
};

export const newSecret = () => rand(32);
// Spaces trimmed from both ends of a keyword: the same explicit set as keyword_space() in Rust
// (String.prototype.trim and str::trim differ on U+0085 and U+FEFF).
const KW_SP = '\\t-\\r \\u0085\\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000\\ufeff';
const KEYWORD_SPACE = new RegExp(`^[${KW_SP}]+|[${KW_SP}]+$`, 'gu');
export const MAX_NODES = 8;
const validNode = (n) => n.length <= 200 && /^https?:\/\/[\x21-\x7e]+$/.test(n);
// Invite link fragment: `<b64 secret>` then `.k` keyword, `.c` crowd, `.t` cover traffic, `.b` blur, `.n<b64 nodes>`.
export function fragment(secret, { keyword, crowd, cover, blur, nodes = [] }) {
  return b64(secret) + (keyword ? '.k' : '') + (crowd ? '.c' : '') + (cover ? '.t' : '') + (blur ? '.b' : '') + (nodes.length ? '.n' + b64(te.encode(nodes.join('\n'))) : '');
}
export function parseFragment(f) {
  try {
    const [sec, ...flags] = f.split('.');
    const secret = unb64(sec);
    if (secret.length !== 32) return null;
    const r = { secret, keyword: false, crowd: false, cover: false, blur: false, nodes: [] };
    for (const x of flags) {
      if (x === 'k') r.keyword = true;
      else if (x === 'c') r.crowd = true;
      else if (x === 't') r.cover = true;
      else if (x === 'b') r.blur = true;
      else if (x.startsWith('n')) {
        // Strict, as Rust's String::from_utf8: invalid UTF-8 refuses the link, a BOM is kept (and refused).
        r.nodes = strictUtf8.decode(unb64(x.slice(1))).split('\n');
        if (r.nodes.length > MAX_NODES || !r.nodes.every(validNode)) return null;
      } else return null;
    }
    return r;
  } catch { return null; }
}
export async function fingerprint(id) {
  return hex((await sha256(id)).slice(0, 16)).toUpperCase().match(/.{4}/g).join(' ');
}
export function cleanNick(n) {
  const c = [...String(n)].filter((ch) => !/\p{Cc}/u.test(ch)).slice(0, 32).join('');
  return c || 'anon';
}
// A received file name can never be a path.
export function cleanFileName(n) {
  const c = [...String(n)].filter((ch) => !/\p{Cc}/u.test(ch) && !'/\\:'.includes(ch)).slice(0, 100).join('');
  return c.trim().replace(/^\.+/, '') || 'file';
}
const cleanMime = (m) => (typeof m === 'string' && /^[a-z0-9/.+-]{1,64}$/.test(m) ? m : 'application/octet-stream');

export class Session {
  // keyword may be empty. With a keyword this takes ~0.5 s on purpose (PBKDF2, 600k rounds).
  static async create(secret, keyword, nick, now = performance.now()) {
    const s = new Session();
    const kw = String(keyword ?? '').replace(KEYWORD_SPACE, '').normalize('NFC');
    let ikm = secret;
    if (kw) {
      const base = await S.importKey('raw', te.encode(kw), 'PBKDF2', false, ['deriveBits']);
      const k = new Uint8Array(await S.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: cat('erwinsbox/v4/keyword', secret), iterations: KEYWORD_ROUNDS }, base, 256));
      ikm = cat(secret, k);
      wipe(k);
    }
    s.roomId = await hkdf(ikm, new Uint8Array(), 'erwinsbox/v4/room-id');
    s.roomKey = await hkdf(ikm, new Uint8Array(), 'erwinsbox/v4/room-key');
    if (ikm !== secret) wipe(ikm);
    s.nick = cleanNick(nick);
    s.ed = await S.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']);
    s.id = new Uint8Array(await S.exportKey('raw', s.ed.publicKey));
    s.keys = await newEpochKeys();
    s.old = [];
    s.e = 0;
    s.ck = rand(32);
    s.fk = rand(32); // outer key for our own traffic in this generation (members only)
    s.g = 0;
    s.n = 0;
    s.rekeyAt = 0; // 0 = schedule at the next tick
    s.hbS = 0;
    s.lastHb = now;
    s.peers = new Map(); // b64(id) -> {nick, id, fp, dh, kem, e, ck, fks (newest first), g, n, reported, seen, hb}
    s.incoming = new Map(); // b64(fid) -> {nick, fp, name, mime, size, sha, ttl, once, last, chunks, missing}
    // Identities that left or timed out never come back: a relay replaying their old hello,
    // keys and messages would otherwise make old messages reappear as new.
    s.retired = new Set();
    // A counter (e, g or hbS) reached U32_MAX: no fresh chain is possible, so the session sends
    // nothing more under its keys (bye excepted).
    s.exhausted = false;
    s.helloTokens = HELLO_BURST; // hello budget and when it was last refilled
    s.helloAt = now;
    s.fp = await fingerprint(s.id);
    s.q = Promise.resolve();
    s.byeFrame = await s._bye(); // precomputed so it can be sent synchronously on pagehide
    return s;
  }

  get roomHex() { return hex(this.roomId); }
  // Server route: the full room id, or in crowd mode only its first byte (bucket shared by
  // ~1/256 of all boxes). Frames of other boxes fail AES-GCM and are dropped by handle().
  route(crowd) { return crowd ? this.roomHex.slice(0, 2) : this.roomHex; }

  // All state changes run one at a time, in call order.
  _lock(fn) {
    const r = this.q.then(() => { if (this.disposed) throw new Error('the session is over'); return fn(); });
    this.q = r.catch(() => {});
    return r;
  }
  // The session's end: refuse every later operation and wipe what it holds. An operation that is
  // already running may still write into the peers and transfers it captured, which the first wipe
  // has already detached from the maps: those objects are kept and wiped again, with whatever the
  // operation added to the maps, once the queue drains. Logical cleanup only: JS cannot promise to
  // erase memory.
  dispose() {
    if (this.disposed) return;
    this.disposed = true;
    const detached = [[...(this.peers?.values() ?? [])], [...(this.incoming?.values() ?? [])]];
    this._wipe();
    this.q = this.q.then(() => this._wipe(...detached));
  }
  _wipe(peers = [], transfers = []) {
    for (const b of [this.roomId, this.roomKey, this.ck, this.fk, this.byeFrame, this.keys?.dk]) if (b instanceof Uint8Array) wipe(b);
    for (const k of this.old ?? []) if (k.dk instanceof Uint8Array) wipe(k.dk);
    for (const p of [...(this.peers?.values() ?? []), ...peers]) { wipe(p.ck); p.fks?.forEach(wipe); }
    for (const inc of [...(this.incoming?.values() ?? []), ...transfers]) inc.chunks?.forEach((c) => c && wipe(c));
    this.peers?.clear();
    this.incoming?.clear();
    this.retired?.clear();
    if (this.old) this.old.length = 0;
    this.keys = null;
    this.ed = null;
  }
  hello(reply) { return this._lock(() => this._hello(reply)); }
  send(text, ttl = 0, once = false) { return this._lock(() => this._sendBody({ text, ttl: Math.min(ttl, MAX_TTL), ...(once ? { once: true } : {}) })); }
  sendFile(name, mime, data, ttl = 0, once = false) { return this._lock(() => this._sendFile(name, mime, data, ttl, once)); }
  handle(frame, now = performance.now()) { return this._lock(() => this._handle(frame, now)); }
  tick(now = performance.now()) { return this._lock(() => this._tick(now)); }
  // Chaff for cover traffic: a real signed message on our chain that receivers discard.
  // With no index left on the chain, random bytes of the same size take its place.
  pad() { return this._lock(async () => (this.exhausted || this.n >= U32_MAX ? rand(FRAME) : (await this._sendBody({ chaff: true }))[0])); }
  safetyCode() { return this._lock(() => this._safetyCode()); }
  safetyEmoji() { return this._lock(async () => [...(await this._sas()).slice(0, 8)].map((b) => SAS_EMOJI[b]).join('')); }

  // 16 Crockford base32 characters (80 bits) over every identity this member sees.
  _sas() {
    const ids = [this.id, ...[...this.peers.values()].map((p) => p.id)].sort(cmp);
    return sha256(cat('cw4sas', this.roomId, ...ids));
  }

  async _safetyCode() {
    const v = (await this._sas()).slice(0, 10).reduce((a, b) => (a << 8n) | BigInt(b), 0n);
    let c = '';
    for (let i = 0; i < 16; i++) c += B32[Number((v >> BigInt(75 - 5 * i)) & 31n)];
    return c.match(/.{4}/g).join('-');
  }

  async _sign(data) { return b64(new Uint8Array(await S.sign({ name: 'Ed25519' }, this.ed.privateKey, data))); }

  // Room key (default): hello, rekey, keys. Our frame key: everything else, members only.
  async _frame(obj, key = this.roomKey) {
    const j = te.encode(JSON.stringify(obj));
    if (j.length > INNER - 4) throw new Error('message too long');
    const p = new Uint8Array(INNER);
    p.set(be(j.length));
    p.set(j, 4);
    const [iv, ct] = await seal(key, this.roomId, p);
    wipe(p);
    return cat(iv, ct);
  }

  async _unframe(f) {
    f = new Uint8Array(f);
    if (f.length !== FRAME) return null;
    // shortcut: trial decryption, one AES-GCM per known frame key (<= 3 per peer).
    const iv = f.slice(0, 12), body = f.slice(12);
    let p = null;
    for (const k of [...[...this.peers.values()].flatMap((x) => x.fks), this.roomKey]) {
      p = await open(k, iv, this.roomId, body);
      if (p) break;
    }
    if (!p) return null;
    const len = new DataView(p.buffer).getUint32(0);
    if (len > INNER - 4) return null;
    try { return parseFrame(p.slice(4, 4 + len)); } catch { return null; } finally { wipe(p); }
  }

  _keysAt(myE) { return myE === this.e ? this.keys : myE < this.e ? this.old[this.e - myE - 1] : null; }

  // X25519 between our key at epoch myE and a peer's public key; null if non-contributory.
  async _x25519(myE, their) {
    const k = this._keysAt(myE);
    if (!k) return null;
    try {
      const pub = await S.importKey('raw', their, { name: 'X25519' }, false, []);
      const sh = new Uint8Array(await S.deriveBits({ name: 'X25519', public: pub }, k.dh.privateKey, 256));
      if (sh.every((b) => b === 0)) return null;
      return sh;
    } catch { return null; }
  }

  // Hybrid: secret if either X25519 or ML-KEM-768 holds.
  async _hybrid(x, ss, kct) {
    const ikm = cat(x, ss, kct);
    const k = await hkdf(ikm, this.roomId, 'erwinsbox/v4/pair');
    wipe(ikm); wipe(x); wipe(ss);
    return k;
  }

  async _pairSend(p) {
    const x = await this._x25519(this.e, p.dh);
    if (!x) return null;
    const { cipherText, sharedSecret } = ml_kem768.encapsulate(p.kem);
    return [cipherText, await this._hybrid(x, sharedSecret, cipherText)];
  }

  async _pairRecv(myE, their, kct) {
    const k = this._keysAt(myE);
    if (!k || kct.length !== 1088) return null;
    const x = await this._x25519(myE, their);
    if (!x) return null;
    return this._hybrid(x, ml_kem768.decapsulate(kct, k.dk), kct);
  }

  async _hello(reply) {
    if (this.exhausted) throw new Error(EXHAUSTED);
    const { dhPub, kemPub } = this.keys;
    const sig = await this._sign(cat('cw4hello', this.roomId, be(this.e), dhPub, kemPub, this.nick));
    return this._frame({ t: 'hello', id: b64(this.id), dh: b64(dhPub), kem: b64(kemPub), e: this.e, nick: this.nick, reply, sig });
  }

  _keyAd(from, to, se, re, g, n) { return cat('cw4key', this.roomId, from, to, be(se), be(re), be(g), be(n)); }

  // Our current chain key for each given peer, batched into as few frames as possible.
  async _keysFrames(peers) {
    const items = [];
    for (const p of peers) {
      const r = await this._pairSend(p);
      if (!r) continue;
      const [kct, k] = r;
      const secret = cat(this.ck, this.fk);
      const [iv, ct] = await seal(k, this._keyAd(this.id, p.id, this.e, p.e, this.g, this.n), secret);
      wipe(secret);
      wipe(k);
      items.push({ to: b64(p.id), re: p.e, kct: b64(kct), nonce: b64(iv), ct: b64(ct) });
    }
    const out = [];
    for (let i = 0; i < items.length; i += KEYS_PER_FRAME) {
      out.push(await this._frame({ t: 'keys', from: b64(this.id), se: this.e, g: this.g, n: this.n, items: items.slice(i, i + KEYS_PER_FRAME) }));
    }
    return out;
  }

  // New X25519 key and new chain: whoever stole our old state loses access from here on.
  async _rotate() {
    if (this.e >= U32_MAX || this.g >= U32_MAX) {
      this.exhausted = true;
      return [];
    }
    this.old.unshift(this.keys);
    for (const k of this.old.splice(OLD_KEYS)) wipe(k.dk);
    this.keys = await newEpochKeys();
    this.e++;
    wipe(this.ck);
    this.ck = rand(32);
    wipe(this.fk);
    this.fk = rand(32);
    this.g++;
    this.n = 0;
    this.rekeyAt = 0;
    const { dhPub, kemPub } = this.keys;
    const sig = await this._sign(cat('cw4rekey', this.roomId, this.id, be(this.e), dhPub, kemPub));
    this.byeFrame = await this._bye(); // sealed under the new frame key
    const out = [await this._frame({ t: 'rekey', from: b64(this.id), dh: b64(dhPub), kem: b64(kemPub), e: this.e, sig })];
    out.push(...(await this._keysFrames(this.peers.values())));
    return out;
  }

  async _sendBody(body) {
    if (this.exhausted) throw new Error(EXHAUSTED);
    const j = te.encode(JSON.stringify(body));
    if (j.length > BODY - 4) throw new Error('message too long');
    // Index U32_MAX is never used: move to a fresh chain first.
    const out = [];
    if (this.n >= U32_MAX) {
      out.push(...(await this._rotate()));
      if (this.exhausted) throw new Error(EXHAUSTED);
    }
    const pt = new Uint8Array(BODY);
    pt.set(be(j.length));
    pt.set(j, 4);
    wipe(j);
    const mk = await hmac(this.ck, 1);
    const [iv, ct] = await seal(mk, cat('cw4msg', this.id, be(this.g), be(this.n)), pt);
    wipe(mk);
    wipe(pt);
    const sig = await this._sign(cat('cw4msg', this.roomId, this.id, be(this.g), be(this.n), iv, ct));
    const f = await this._frame({ t: 'msg', from: b64(this.id), g: this.g, n: this.n, nonce: b64(iv), ct: b64(ct), sig }, this.fk);
    const next = await hmac(this.ck, 2);
    wipe(this.ck);
    this.ck = next;
    this.n++;
    out.push(f);
    return out;
  }

  // One signed announcement, then one message per piece, all on our chain (server limit: 30 frames/s).
  async _sendFile(name, mime, data, ttl, once) {
    data = new Uint8Array(data);
    if (data.length === 0 || data.length > MAX_FILE) throw new Error('file must be 1 byte to 5 MB');
    // On the last chain, refuse up front rather than send an announcement without its pieces.
    const frames = Math.ceil(data.length / CHUNK) + 1;
    if (this.exhausted || ((this.e >= U32_MAX || this.g >= U32_MAX) && this.n + frames > U32_MAX)) throw new Error(EXHAUSTED);
    const fid = b64(rand(16));
    const file = { id: fid, name: cleanFileName(name), mime: cleanMime(mime), size: data.length, sha: b64(await sha256(data)) };
    const out = await this._sendBody({ file, ttl: Math.min(ttl, MAX_TTL), ...(once ? { once: true } : {}) });
    for (let i = 0, off = 0; off < data.length; i++, off += CHUNK) {
      out.push(...(await this._sendBody({ chunk: { fid, i, data: b64(data.subarray(off, off + CHUNK)) } })));
    }
    return out;
  }

  async _bye() {
    const sig = await this._sign(cat('cw4bye', this.roomId, this.id));
    return this._frame({ t: 'bye', from: b64(this.id), sig }, this.fk);
  }

  // Call about once a second: sends heartbeats, drops peers silent for too long.
  async _tick(now) {
    const out = [], ev = [];
    if (now - this.lastHb >= HEARTBEAT_MS) {
      this.lastHb = now;
      if (this.hbS >= U32_MAX) this.exhausted = true;
      this.hbS = Math.min(this.hbS + 1, U32_MAX);
      const sig = await this._sign(cat('cw4hb', this.roomId, this.id, be(this.hbS), be(this.g), be(this.n)));
      out.push(await this._frame({ t: 'hb', from: b64(this.id), s: this.hbS, g: this.g, n: this.n, sig }, this.fk));
    }
    let dead = 0;
    for (const [k, p] of this.peers) {
      if (now - p.seen > EXPIRE_MS) {
        ev.push({ ...this._retire(k), timeout: true });
        dead++;
      }
    }
    for (const [k, inc] of this.incoming) if (now - inc.last > STALL_MS) this.incoming.delete(k);
    if (dead || (this.rekeyAt !== 0 && now >= this.rekeyAt)) out.push(...(await this._rotate()));
    if (this.rekeyAt === 0) this.rekeyAt = now + between(REKEY_MS);
    if (this.exhausted) out.length = 0;
    return { out, ev };
  }

  // Spend one unit of hello budget, refilled one per HELLO_REFILL_MS up to HELLO_BURST.
  _helloToken(now) {
    const refill = Math.floor(Math.max(0, now - this.helloAt) / HELLO_REFILL_MS);
    this.helloTokens = Math.min(this.helloTokens + refill, HELLO_BURST);
    this.helloAt += refill * HELLO_REFILL_MS;
    if (this.helloTokens === 0) return false;
    this.helloTokens--;
    return true;
  }

  // Remove a member for good: its unfinished transfers go too, and it can never rejoin.
  _retire(k) {
    const p = this.peers.get(k);
    this.peers.delete(k);
    wipe(p.ck); p.fks.forEach(wipe);
    for (const [f, inc] of this.incoming) if (inc.fp === p.fp) this.incoming.delete(f);
    this.retired.add(k);
    return { type: 'leave', nick: p.nick, fp: p.fp };
  }

  async _onBody(nick, fp, pt, now, ev) {
    let b;
    const len = pt.length >= 4 ? new DataView(pt.buffer, pt.byteOffset).getUint32(0) : -1;
    if (len < 0 || len > pt.length - 4) return;
    try { b = parseBody(pt.subarray(4, 4 + len)); } catch { return; }
    if (!b || typeof b !== 'object' || b.chaff === true) return;
    const ttl = isU32(b.ttl) ? Math.min(b.ttl, MAX_TTL) : 0;
    if (b.chunk && typeof b.chunk === 'object') {
      const c = b.chunk;
      // Pieces count only from the member who announced the file.
      const inc = typeof c.fid === 'string' ? this.incoming.get(b64(unb64(c.fid))) : null;
      if (!inc || inc.fp !== fp || !isU32(c.i) || c.i >= inc.chunks.length || inc.chunks[c.i] || typeof c.data !== 'string') return;
      const data = unb64(c.data);
      if (data.length > CHUNK) return;
      inc.chunks[c.i] = data;
      inc.last = now;
      if (--inc.missing === 0) {
        this.incoming.delete(b64(unb64(c.fid)));
        const all = cat(...inc.chunks);
        // The hash came inside the signed announcement.
        if (all.length === inc.size && eq(await sha256(all), inc.sha)) {
          ev.push({ type: 'file', nick: inc.nick, fp: inc.fp, name: inc.name, mime: inc.mime, data: all, ttl: inc.ttl, once: inc.once });
        }
      }
    } else if (typeof b.text === 'string') {
      ev.push({ type: 'msg', nick, fp, text: b.text, ttl, once: b.once === true });
    } else if (b.file && typeof b.file === 'object') {
      const f = b.file;
      const fid = unb64(f.id), sha = unb64(f.sha);
      if (fid.length !== 16 || sha.length !== 32 || !isU32(f.size)) return;
      const mine = [...this.incoming.values()].filter((i) => i.fp === fp).length;
      if (f.size === 0 || f.size > MAX_FILE || this.incoming.size >= MAX_INCOMING || mine >= MAX_INCOMING_PER_PEER || this.incoming.has(b64(fid))) return;
      const n = Math.ceil(f.size / CHUNK);
      const name = cleanFileName(f.name);
      ev.push({ type: 'filestart', nick, fp, name, size: f.size });
      this.incoming.set(b64(fid), { nick, fp, name, mime: cleanMime(f.mime), size: f.size, sha, ttl, once: b.once === true, last: now, chunks: new Array(n).fill(null), missing: n });
    }
  }

  // -> {out: frames to send, ev: [{type:'join'|'leave'|'msg'|'filestart'|'file'|'gap', ...}]}
  async _handle(frame, now) {
    const out = [], ev = [];
    const m = await this._unframe(frame);
    if (!m || typeof m !== 'object') return { out, ev };
    try {
      if (m.t === 'hello') {
        const id = unb64(m.id), dh = unb64(m.dh), kem = unb64(m.kem);
        if (id.length !== 32 || dh.length !== 32 || !kemOk(kem) || typeof m.nick !== 'string' || !isU32(m.e)) return { out, ev };
        if (eq(id, this.id) || this.peers.has(b64(id)) || this.retired.has(b64(id))) return { out, ev };
        // Before any signature or KEM work. Refused identities get nothing back.
        if (this.peers.size >= MAX_PEERS || this.retired.size + this.peers.size >= MAX_RETIRED || !this._helloToken(now)) return { out, ev };
        if (!(await verify(id, unb64(m.sig), cat('cw4hello', this.roomId, be(m.e), dh, kem, m.nick)))) return { out, ev };
        const probe = await this._x25519(this.e, dh);
        if (!probe) return { out, ev };
        wipe(probe);
        const peer = { nick: cleanNick(m.nick), id, fp: await fingerprint(id), dh, kem, e: m.e, ck: null, fks: [], g: 0, n: 0, reported: 0, seen: now, hb: 0 };
        // Hello first: the newcomer must know us before our key frame arrives.
        if (m.reply !== true) out.push(await this._hello(true));
        out.push(...(await this._keysFrames([peer])));
        this.peers.set(b64(id), peer);
        ev.push({ type: 'join', nick: peer.nick, fp: peer.fp });
      } else if (m.t === 'rekey') {
        const from = unb64(m.from), dh = unb64(m.dh), kem = unb64(m.kem);
        if (dh.length !== 32 || !kemOk(kem) || !isU32(m.e)) return { out, ev };
        if (!(await verify(from, unb64(m.sig), cat('cw4rekey', this.roomId, from, be(m.e), dh, kem)))) return { out, ev };
        const probe = await this._x25519(this.e, dh);
        if (!probe) return { out, ev };
        wipe(probe);
        const p = this.peers.get(b64(from));
        if (p && m.e > p.e) Object.assign(p, { dh, kem, e: m.e, seen: now });
      } else if (m.t === 'keys') {
        const from = unb64(m.from);
        const p = this.peers.get(b64(from));
        if (!p || !isU32(m.se) || !isU32(m.g) || !isU32(m.n) || !Array.isArray(m.items)) return { out, ev };
        // Older generations are replays: accepting one would rewind the chain.
        if (m.se !== p.e || (p.ck && m.g <= p.g)) return { out, ev };
        const me = b64(this.id);
        const it = m.items.find((i) => i && i.to === me);
        if (!it || !isU32(it.re)) return { out, ev };
        const k = await this._pairRecv(it.re, p.dh, unb64(it.kct));
        if (!k) return { out, ev };
        const secret = await open(k, unb64(it.nonce), this._keyAd(from, this.id, m.se, it.re, m.g, m.n), unb64(it.ct));
        wipe(k);
        if (secret && secret.length === 64) {
          wipe(p.ck);
          Object.assign(p, { ck: secret.slice(0, 32), g: m.g, n: m.n, reported: m.n, seen: now });
          p.fks.unshift(secret.slice(32));
          for (const old of p.fks.splice(PEER_FKS)) wipe(old);
        }
        wipe(secret);
      } else if (m.t === 'msg') {
        const from = unb64(m.from), iv = unb64(m.nonce), ct = unb64(m.ct);
        if (!isU32(m.g) || !isU32(m.n)) return { out, ev };
        if (!(await verify(from, unb64(m.sig), cat('cw4msg', this.roomId, from, be(m.g), be(m.n), iv, ct)))) return { out, ev };
        const p = this.peers.get(b64(from));
        // The sender never uses index U32_MAX (it rotates first).
        if (!p || !p.ck || m.g !== p.g || m.n === U32_MAX || m.n < p.n || m.n - p.n > MAX_SKIP) return { out, ev };
        let ck = p.ck;
        for (let i = p.n; i < m.n; i++) ck = await hmac(ck, 2);
        const mk = await hmac(ck, 1);
        const pt = await open(mk, iv, cat('cw4msg', from, be(m.g), be(m.n)), ct);
        wipe(mk);
        if (!pt) return { out, ev };
        const seenUpTo = Math.max(p.n, p.reported);
        if (m.n > seenUpTo) ev.push({ type: 'gap', nick: p.nick, fp: p.fp, missed: m.n - seenUpTo });
        const next = await hmac(ck, 2);
        wipe(p.ck);
        if (ck !== p.ck) wipe(ck);
        Object.assign(p, { ck: next, n: m.n + 1, reported: Math.max(p.reported, m.n + 1), seen: now });
        await this._onBody(p.nick, p.fp, pt, now, ev);
        wipe(pt);
      } else if (m.t === 'hb') {
        const from = unb64(m.from);
        if (!isU32(m.s) || !isU32(m.g) || !isU32(m.n)) return { out, ev };
        if (!(await verify(from, unb64(m.sig), cat('cw4hb', this.roomId, from, be(m.s), be(m.g), be(m.n))))) return { out, ev };
        const p = this.peers.get(b64(from));
        if (p && m.s > p.hb) {
          p.hb = m.s;
          p.seen = now;
          // The peer says it sent n messages on this chain: report any we never got.
          const seenUpTo = Math.max(p.n, p.reported);
          if (p.ck && m.g === p.g && m.n > seenUpTo) {
            ev.push({ type: 'gap', nick: p.nick, fp: p.fp, missed: m.n - seenUpTo });
            p.reported = m.n;
          }
        }
      } else if (m.t === 'bye') {
        const from = unb64(m.from);
        if (!(await verify(from, unb64(m.sig), cat('cw4bye', this.roomId, from)))) return { out, ev };
        const p = this.peers.get(b64(from));
        if (!p) return { out, ev };
        ev.push(this._retire(b64(from)));
        // The leaver knew our chain key and our pairwise keys: start fresh.
        out.push(...(await this._rotate()));
      }
    } catch { /* malformed field: drop the frame */ }
    if (this.exhausted) out.length = 0;
    return { out, ev };
  }
}
