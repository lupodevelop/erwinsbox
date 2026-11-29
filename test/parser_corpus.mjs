// Shared parser corpus, JS runner (Rust runner:
// crates/proto/src/parsers.rs). Same cases, same scenario, same outcome shape.
// usage: node test/parser_corpus.mjs [target/parser-corpus-rust.json]
// Exit 1 if the members a case's `expect` names differ from it, or (with the Rust file) if R's
// whole observable state differs from Rust's.
import { readFileSync } from 'node:fs';
// BOXCRYPTO_MODULE: another build of web/boxcrypto.js to test (test/portable.mjs: the bundled one).
const { Session, newSecret, b64, parseFragment, FRAME, HEARTBEAT_MS } = await import(process.env.BOXCRYPTO_MODULE ?? '../web/boxcrypto.js');

const corpus = JSON.parse(readFileSync(new URL('./vectors/parser-corpus.json', import.meta.url), 'utf8'));
const rust = process.argv[2] ? JSON.parse(readFileSync(process.argv[2], 'utf8')) : null;
const URL64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const te = new TextEncoder(), td = new TextDecoder();

// End (exclusive) of the JSON value starting at i.
function valueEnd(t, i) {
  let depth = 0, s = false;
  for (let j = i; j < t.length; j++) {
    const c = t[j];
    if (s) {
      if (c === '\\') j++;
      else if (c === '"') { s = false; if (depth === 0) return j + 1; }
    } else if (c === '"') s = true;
    else if (c === '[' || c === '{') depth++;
    else if ((c === ']' || c === '}') && depth > 0) { if (--depth === 0) return j + 1; }
    else if (c === ',' || c === ']' || c === '}') return j;
  }
  throw new Error('unterminated value');
}
function member(t, field) {
  const key = `"${field}":`;
  const k = t.indexOf(key);
  if (k < 0) throw new Error(`no member ${field} in ${t}`);
  const v = k + key.length;
  return [k, v, valueEnd(t, v)];
}
// The object starting at i rewritten as the array of its member values, in order.
function toArray(t, i) {
  if (t[i] !== '{') throw new Error(`toarray: no object at ${i}`);
  let j = i + 1;
  const vals = [];
  while (t[j] !== '}') {
    const v = valueEnd(t, j) + 1, e = valueEnd(t, v);
    vals.push(t.slice(v, e));
    j = t[e] === ',' ? e + 1 : e;
  }
  return `${t.slice(0, i)}[${vals.join(',')}]${t.slice(j + 1)}`;
}
function mutate(t, ops) {
  for (const op of ops) {
    if (op.op === 'replace') {
      if (t.split(op.from).length !== 2) throw new Error(`replace target ${op.from}`);
      t = t.replace(op.from, () => op.to);
    } else if (op.op === 'set') {
      const [, v, e] = member(t, op.field);
      t = t.slice(0, v) + op.raw + t.slice(e);
    } else if (op.op === 'drop') {
      const [k, , e] = member(t, op.field);
      t = t[k - 1] === ',' ? t.slice(0, k - 1) + t.slice(e) : t.slice(0, k) + t.slice(e + 1);
    } else if (op.op === 'dup') {
      const [k, , e] = member(t, op.field);
      t = t.slice(0, e) + ',' + t.slice(k, e) + t.slice(e);
    } else if (op.op === 'b64tail') {
      const [, v, e] = member(t, op.field);
      if ((e - v - 2) % 4 === 0) throw new Error(`${op.field}: no unused bits`);
      const last = e - 2, x = URL64.indexOf(t[last]);
      if (x < 0 || x & 1) throw new Error(`${op.field}: not canonical to start with`);
      t = t.slice(0, last) + URL64[x | 1] + t.slice(last + 1);
    } else if (op.op === 'toarray') {
      if (op.after !== undefined && t.split(op.after).length !== 2) throw new Error(`toarray target ${op.after}`);
      t = toArray(t, op.after === undefined ? 0 : t.indexOf(op.after) + op.after.length);
    } else throw new Error(`unknown op ${op.op}`);
  }
  return t;
}

const BODY = 2832; // web/boxcrypto.js BODY, not exported; the receiver reads only the length prefix
const aes = (k, use) => crypto.subtle.importKey('raw', k, 'AES-GCM', false, [use]);
const cat = (...p) => { const o = new Uint8Array(p.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of p) { o.set(x, i); i += x.length; } return o; };
const be = (n) => { const o = new Uint8Array(4); new DataView(o.buffer).setUint32(0, n); return o; };
async function hmac(k, d) {
  const key = await crypto.subtle.importKey('raw', k, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, new Uint8Array([d])));
}
async function inner(key, roomId, f) {
  f = new Uint8Array(f);
  const p = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: f.slice(0, 12), additionalData: roomId }, await aes(key, 'decrypt'), f.slice(12)));
  return td.decode(p.slice(4, 4 + new DataView(p.buffer).getUint32(0)));
}
async function frame(key, roomId, j) {
  const p = new Uint8Array(FRAME - 28);
  new DataView(p.buffer).setUint32(0, j.length);
  p.set(j, 4);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: roomId }, await aes(key, 'encrypt'), p));
  const f = new Uint8Array(FRAME);
  f.set(iv);
  f.set(ct, 12);
  return f;
}
// The case's `bytes` substitution on one text, as raw bytes: [bytes, substitutions made].
function raw(c, t) {
  const b = te.encode(t);
  if (!c.bytes) return [b, 0];
  const from = te.encode(c.bytes.from), to = Uint8Array.from(c.bytes.hex.match(/../g), (h) => parseInt(h, 16));
  const hits = [...b.keys()].filter((i) => from.every((x, k) => b[i + k] === x));
  return [hits.length === 1 ? cat(b.subarray(0, hits[0]), to, b.subarray(hits[0] + from.length)) : b, hits.length];
}
// A raw body on T's chain: what _sendBody does, with the bytes given (as parsers.rs raw_body).
function rawBody(t, j) {
  return t._lock(async () => {
    const pt = new Uint8Array(BODY);
    new DataView(pt.buffer).setUint32(0, j.length);
    pt.set(j, 4);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ad = cat(te.encode('cw4msg'), t.id, be(t.g), be(t.n));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: ad }, await aes(await hmac(t.ck, 1), 'encrypt'), pt));
    const sig = await t._sign(cat(te.encode('cw4msg'), t.roomId, t.id, be(t.g), be(t.n), iv, ct));
    const f = await t._frame({ t: 'msg', from: b64(t.id), g: t.g, n: t.n, nonce: b64(iv), ct: b64(ct), sig }, t.fk);
    t.ck = await hmac(t.ck, 2);
    t.n++;
    return f;
  });
}
const event = (e) => (e.type === 'msg' ? { type: 'msg', text: e.text, ttl: e.ttl, once: e.once }
  : e.type === 'filestart' ? { type: 'filestart', name: e.name, size: e.size }
  : e.type === 'gap' ? { type: 'gap', missed: e.missed }
  : e.type === 'file' ? { type: 'file', name: e.name } : { type: e.type });
// R's whole observable state after the case (as parsers.rs state).
function state(r, tid, ev, replies) {
  const p = r.peers.get(tid);
  return { events: ev.map(event), replies, peers: r.peers.size, incoming: r.incoming.size,
    peer: p ? { e: p.e, g: p.g, n: p.n, reported: p.reported, hb: p.hb, ck: !!p.ck, fks: p.fks.length } : null };
}
// The members of a state that a case's `expect` names (T's fields directly, as e, g, ...).
function project(s, expect) {
  if (s.error) return s;
  const pick = (k) => (k === 'joined' ? s.events.some((e) => e.type === 'join')
    : k === 'texts' ? s.events.filter((e) => e.type === 'msg').map((e) => e.text)
    : ['events', 'replies', 'peers', 'incoming'].includes(k) ? s[k] : s.peer ? s.peer[k] : null);
  return Object.fromEntries(Object.keys(expect).map((k) => [k, pick(k)]));
}

async function run(c) {
  const secret = newSecret();
  const r = await Session.create(secret, '', 'r', 0), t = await Session.create(secret, '', 't', 0);
  const tid = b64(t.id), ops = c.ops ?? [];
  let hits = 0;
  const text = (s) => { const [b, h] = raw(c, s); hits += h; return b; };
  const done = (st) => { if (hits !== (c.bytes ? 1 : 0)) throw new Error(`${c.id}: ${hits} bytes substitutions`); return st; };
  if (c.frame === 'hello') {
    const b = text(mutate(await inner(t.roomKey, t.roomId, await t.hello(false)), ops));
    const { out, ev } = await r.handle(await frame(t.roomKey, t.roomId, b), 0);
    return done(state(r, tid, ev, out.length));
  }
  const q = [[t, await t.hello(false)]];
  while (q.length) {
    const [from, f] = q.pop();
    const to = from === t ? r : t;
    for (const o of (await to.handle(f, 0)).out) q.push([to, o]);
  }
  const deliver = async (key, f) => r.handle(await frame(key, r.roomId, text(mutate(await inner(key, r.roomId, f), ops))), 0);
  const fk = t.fk;
  let res;
  if (c.frame === 'rekey') {
    res = await deliver(r.roomKey, (await t._lock(() => t._rotate()))[0]);
  } else if (c.frame === 'keys') {
    const fr = await t._lock(() => t._rotate());
    await r.handle(fr[0], 0);
    res = await deliver(r.roomKey, fr[1]);
  } else if (c.frame === 'msg') {
    res = await deliver(fk, (await t.send('hi'))[0]);
  } else if (c.frame === 'hb') {
    res = await deliver(fk, (await t.tick(HEARTBEAT_MS)).out[0]);
  } else if (c.frame === 'bye') {
    res = await deliver(fk, await t._bye());
  } else {
    // One body, or several in order on T's chain.
    res = { out: [], ev: [] };
    for (const body of [].concat(c.body)) {
      const { out, ev } = await r.handle(await rawBody(t, text(body)), 0);
      res.out.push(...out);
      res.ev.push(...ev);
    }
  }
  return done(state(r, tid, res.ev, res.out.length));
}

// Structural equality with member order ignored, as serde_json::Value's.
const canon = (v) => (Array.isArray(v) ? v.map(canon) : v && typeof v === 'object'
  ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, canon(v[k])])) : v);
const same = (a, b) => JSON.stringify(canon(a)) === JSON.stringify(canon(b));
let bad = 0;
for (const c of corpus.cases) {
  let st;
  try { st = await run(c); } catch (e) { st = { error: String(e) }; }
  const got = project(st, c.expect);
  const vsSpec = same(got, c.expect);
  const vsRust = !rust || same(st, rust[c.id]);
  if (!vsSpec || !vsRust) bad++;
  console.log(`${vsSpec ? 'ok  ' : 'SPEC'} ${vsRust ? '    ' : 'RUST'} ${c.id}${vsSpec && vsRust ? '' : `: got ${JSON.stringify(got)}, expected ${JSON.stringify(c.expect)}${rust && !vsRust ? `, state ${JSON.stringify(st)}, rust ${JSON.stringify(rust[c.id])}` : ''}`}`);
}
let badF = 0;
for (const c of corpus.fragments) {
  const r = parseFragment(c.fragment);
  const secretOk = !r || (r.secret.length === 32 && r.secret.every((x, i) => x === i));
  const got = r && { keyword: r.keyword, crowd: r.crowd, cover: r.cover, blur: r.blur, nodes: r.nodes };
  const good = secretOk && same(got, c.expect);
  if (!good) badF++;
  console.log(`${good ? 'ok  ' : 'SPEC'}      ${c.id}${good ? '' : `: got ${JSON.stringify(got)}, expected ${JSON.stringify(c.expect)}`}`);
}
bad += badF;
console.log(`${corpus.fragments.length - badF}/${corpus.fragments.length} fragments match the corpus`);
console.log(`${corpus.cases.length - bad + badF}/${corpus.cases.length} cases match${rust ? ' the corpus and Rust' : ' the corpus'}`);
process.exit(bad ? 1 : 0);
