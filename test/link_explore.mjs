// Bounded exploration of web/link.js. The module runs unchanged against a world in which every
// step is an explicit choice: each pending Session operation and UI promise resolves or rejects,
// each socket opens, fails or is closed by the far end, a frame arrives, any pending timer fires
// (late timers are allowed: time jumps to its due time), the user sends or leaves. All paths up to
// DEPTH steps are run (stateless search: each path replays from the start), then WALKS random
// paths of WALK_LEN steps. After every step the invariants below are checked; each path ends with
// a completion phase that must leave the session ended or up.
//
// This is a bounded check of one implementation against an abstract environment, not a proof:
// paths longer than the bounds, real browsers and real WebCrypto are outside it.
//
// usage: node test/link_explore.mjs [depth] [walks] [module path, default web/link.js]
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import { FRAME, MAX_QUEUE } from '../web/boxcrypto.js';

const DEPTH = Number(process.argv[2] ?? 6);
const WALKS = Number(process.argv[3] ?? 3000);
const WALK_LEN = 40;
const target = process.argv[4] ? pathToFileURL(resolve(process.argv[4])).href : new URL('../web/link.js', import.meta.url).href;
const L = await import(target);
// A slow network: nothing drains. Even sockets start two frames short of MAX_BUFFERED, odd ones full.
const preload = (i) => (i % 2 ? L.MAX_BUFFERED : L.MAX_BUFFERED - 2 * FRAME);

let current = null; // the run being checked, for rejections reported by the runtime
process.on('unhandledRejection', (e) => current?.bad(`unhandled rejection: ${e?.message ?? e}`));
const settle = async () => { for (let i = 0; i < 3; i++) await new Promise((r) => setImmediate(r)); };
const frame = () => new Uint8Array(FRAME);

function world() {
  const w = {
    t: 0, seq: 0, timers: new Map(), sockets: [], ops: [], uiPending: [], violations: [],
    ended: [], uiAfterEnd: 0, sendsAfterEnd: 0, socketsAtEnd: null, opsAfterEnd: 0,
    userSent: false, userLeft: false, delivered: 0, badDelivered: 0, filled: false, trace: [],
  };
  w.bad = (m) => { if (!w.violations.includes(m)) w.violations.push(m); };
  const over = () => w.ended.length > 0;
  const op = (kind, value) => () => {
    if (over()) w.opsAfterEnd++;
    return new Promise((res, rej) => w.ops.push({ kind, ok: () => res(value()), err: () => rej(new Error(`${kind} failed`)) }));
  };
  w.session = {
    byeFrame: frame(), route: () => 'room',
    handle: (data, t) => {
      if (!(data instanceof ArrayBuffer) || data.byteLength !== FRAME) w.bad('a frame of the wrong type or size reached the Session');
      return op('handle', () => ({ out: [frame()], ev: [{ type: 'join' }] }))();
    },
    hello: op('hello', frame),
    tick: op('tick', () => ({ out: [], ev: [] })),
    pad: op('pad', () => ({ out: [frame()], ev: [] })),
    send: op('send', () => [frame()]),
    sendFile: op('sendFile', () => [frame(), frame()]),
  };
  const uiAsync = (name) => () => {
    if (over()) w.uiAfterEnd++;
    return new Promise((res, rej) => w.uiPending.push({ name, ok: res, err: () => rej(new Error(`${name} failed`)) }));
  };
  w.ui = {
    show: () => { if (over()) w.uiAfterEnd++; },
    refresh: uiAsync('refresh'),
    ready: uiAsync('ready'),
    ended: (r) => { w.ended.push(r); if (w.ended.length === 1) w.atEnd(r); },
  };
  w.atEnd = (r) => {
    w.socketsAtEnd = w.sockets.length;
    // Clause 4: everything released when ended runs.
    if (w.timers.size) w.bad(`${w.timers.size} timer(s) left at the end`);
    // end() closes every socket before ended runs, so the state that matters is the one before that
    // cleanup: a 'lost' that closed the socket in use while it was still open is wrong.
    if (r === 'lost' && w.closedInUseOpen) w.bad("ended 'lost' while the socket in use was open");
  };
  w.env = {
    now: () => w.t, rnd: () => 0, unit: () => 0.5,
    setTimeout: (fn, ms) => { w.timers.set(++w.seq, { at: w.t + ms, fn }); return w.seq; },
    setInterval: (fn, ms) => { w.timers.set(++w.seq, { at: w.t + ms, fn, every: ms }); return w.seq; },
    clearTimeout: (id) => { w.timers.delete(id); },
    socket: () => {
      if (over()) w.bad('socket opened after the end');
      const start = preload(w.sockets.length);
      const s = { readyState: 0, bufferedAmount: start, closeCalled: false, binaryType: '' };
      s.send = (f) => {
        if (over()) w.sendsAfterEnd++;
        if (s.readyState !== 1) w.bad(`send on a socket in state ${s.readyState}`);
        if (s.readyState === 0) throw new Error('InvalidStateError');
        s.bufferedAmount += f.byteLength;
        // Data never takes the last frame of MAX_BUFFERED: it is the bye's (clause 2).
        if (f !== w.session.byeFrame && s.bufferedAmount > L.MAX_BUFFERED - FRAME) w.bad('a data frame took the room kept for the bye');
      };
      const closed = () => { s.readyState = 3; queueMicrotask(() => dispatch(s, 'onclose')); };
      s.close = () => {
        if (s.readyState >= 2) return;
        if (s === w.inUse && s.readyState === 1) w.closedInUseOpen = true;
        if (!over() && s.readyState === 1 && s === w.link?.socket) w.bad('the socket in use closed by the client');
        s.closeCalled = true; s.readyState = 2; queueMicrotask(closed);
      };
      w.sockets.push(s);
      return s;
    },
  };
  // A handler that throws escapes into the browser: clause 3 says nothing may.
  const dispatch = (s, h, arg = {}) => { try { s[h]?.(arg); } catch (e) { w.bad(`${h} threw: ${e.message}`); } };
  w.dispatch = dispatch;
  return w;
}

// The choices open in this state, in a fixed order.
function enabled(w) {
  const ev = [];
  for (const id of [...w.timers.keys()].sort((a, b) => a - b)) ev.push(['timer', id]);
  w.sockets.forEach((s, i) => {
    if (s.readyState === 0) ev.push(['accept', i], ['fail', i]);
    if (s.readyState === 1) {
      ev.push(['fail', i], ['remote-close', i]);
      if (w.delivered < 1) ev.push(['deliver', i]);
      if (w.badDelivered < 1) ev.push(['deliver-bad', i]);
    }
  });
  w.ops.forEach((o, i) => ev.push(['op-ok', i], ['op-err', i]));
  w.uiPending.forEach((u, i) => ev.push(['ui-ok', i], ['ui-err', i]));
  if (!w.userSent) ev.push(['user-send']);
  if (!w.userLeft) ev.push(['user-leave']);
  if (!w.filled) ev.push(['fill-queue']);
  return ev;
}

function apply(w, [kind, x]) {
  // The socket in use as the step starts (link.socket is null once the session is over).
  w.inUse = w.link.socket;
  w.closedInUseOpen = false;
  const s = w.sockets[x];
  switch (kind) {
    case 'timer': {
      const tm = w.timers.get(x);
      w.t = Math.max(w.t, tm.at);
      if (tm.every) tm.at = w.t + tm.every; else w.timers.delete(x);
      try { tm.fn(); } catch (e) { w.bad(`timer threw: ${e.message}`); }
      break;
    }
    case 'accept': s.readyState = 1; w.dispatch(s, 'onopen'); break;
    case 'fail': queueMicrotask(() => w.dispatch(s, 'onerror')); s.readyState = 3; queueMicrotask(() => w.dispatch(s, 'onclose')); break;
    case 'remote-close': s.readyState = 3; w.dispatch(s, 'onclose'); break;
    case 'deliver': w.delivered++; w.dispatch(s, 'onmessage', { data: new ArrayBuffer(FRAME) }); break;
    case 'deliver-bad': w.badDelivered++; w.dispatch(s, 'onmessage', { data: new ArrayBuffer(FRAME + 1) }); break;
    // Something else holds all but one slot of the send queue (as a file being sealed would).
    case 'fill-queue': w.filled = true; w.link.queue.reserve(MAX_QUEUE - w.link.queue.length - 1); break;
    case 'op-ok': case 'op-err': { const [o] = w.ops.splice(x, 1); kind === 'op-ok' ? o.ok() : o.err(); break; }
    case 'ui-ok': case 'ui-err': { const [u] = w.uiPending.splice(x, 1); kind === 'ui-ok' ? u.ok() : u.err(); break; }
    case 'user-send': {
      w.userSent = true;
      const endedBefore = w.ended.length > 0;
      let p;
      try { p = w.link.send('x', 0, false); } catch (e) { w.bad(`send threw synchronously: ${e.message}`); break; }
      p.then((v) => { if (w.ended.length && v !== null) w.bad(`a send resolved to ${v} after the end`); },
        (e) => { if (w.ended.length && !endedBefore) w.bad(`a send rejected after the end: ${e.message}`); });
      break;
    }
    case 'user-leave': w.userLeft = true; try { w.link.leave(); } catch (e) { w.bad(`leave threw: ${e.message}`); } break;
  }
}

function check(w) {
  if (w.ended.length > 1) w.bad(`ended called ${w.ended.length} times`);
  if (w.ended.length) {
    if (w.uiAfterEnd) w.bad(`${w.uiAfterEnd} UI call(s) after the end`);
    if (w.sendsAfterEnd) w.bad(`${w.sendsAfterEnd} send call(s) after the end`);
    if (w.opsAfterEnd) w.bad(`${w.opsAfterEnd} Session operation(s) started after the end`);
    if (w.sockets.length !== w.socketsAtEnd) w.bad('socket created after the end');
    if (w.timers.size) w.bad(`${w.timers.size} timer(s) registered after the end`);
    if (w.link?.up) w.bad('up after the end');
    if (w.link?.push([frame()]) !== false) w.bad('push accepted frames after the end');
  }
  const count = (k) => w.ops.filter((o) => o.kind === k).length;
  const caps = { handle: L.MAX_INBOX, tick: 1, pad: 1, hello: 1 };
  for (const [k, c] of Object.entries(caps)) if (count(k) > c) w.bad(`${count(k)} ${k} operations pending (cap ${c})`);
  if (count('send') + count('sendFile') > L.MAX_SENDS) w.bad('too many sends pending');
  if (w.link && w.link.queue.length > MAX_QUEUE) w.bad('queue over MAX_QUEUE');
  for (const s of w.sockets) if (s.bufferedAmount > L.MAX_BUFFERED) w.bad(`socket buffer ${s.bufferedAmount} over MAX_BUFFERED`);
  const opening = w.sockets.filter((s) => s.readyState === 0 && !s.closeCalled).length;
  if (opening > 1) w.bad(`${opening} sockets opening at once (connection changes must have one owner)`);
}

// Liveness at the end of a path: let every operation succeed, every opening socket open and timers
// run; the session must then be ended or up.
async function complete(w) {
  for (let i = 0; i < 200 && !w.violations.length; i++) {
    if (w.ended.length) return;
    const ev = enabled(w);
    // Timers in due order here: completion models a fair clock.
    const due = [...w.timers.entries()].sort((a, b) => a[1].at - b[1].at || a[0] - b[0])[0];
    const pick = ev.find(([k]) => k === 'op-ok' || k === 'ui-ok' || k === 'accept') ?? (due && ['timer', due[0]]);
    if (!pick) break;
    apply(w, pick);
    await settle();
    check(w);
  }
  if (!w.ended.length && !w.link.up) w.bad('stuck: neither ended nor up after completion');
}

async function run(choices, extend) {
  const w = world();
  current = w;
  w.link = L.link(w.session, { nodes: ['http://a.test', 'http://b.test'], cover: true, crowd: false, gap: () => 100, ui: w.ui }, w.env);
  await settle();
  check(w);
  let n = 0;
  for (let i = 0; i < choices.length && !w.violations.length; i++) {
    const ev = enabled(w);
    if (!ev.length) break;
    const e = ev[choices[i] % ev.length];
    w.trace.push(e.join(':'));
    apply(w, e);
    await settle();
    check(w);
  }
  if (extend) n = enabled(w).length;
  if (!w.violations.length) await complete(w);
  await settle();
  current = null;
  return { violations: w.violations, trace: w.trace, next: n };
}

const found = new Map(); // violation -> shortest trace
const record = (r) => { for (const v of r.violations) if (!found.has(v) || found.get(v).length > r.trace.length) found.set(v, r.trace); };

let runs = 0;
const t0 = Date.now();
// Exhaustive to DEPTH.
const stack = [[]];
while (stack.length) {
  const prefix = stack.pop();
  const r = await run(prefix, prefix.length < DEPTH);
  runs++;
  record(r);
  if (r.violations.length) continue; // a violating path is not extended
  if (prefix.length < DEPTH) for (let i = r.next - 1; i >= 0; i--) stack.push([...prefix, i]);
}
const exhaustive = runs;
// Random walks beyond it.
let seed = 0x2545f491;
const rand = () => { seed ^= seed << 13; seed >>>= 0; seed ^= seed >>> 17; seed ^= seed << 5; seed >>>= 0; return seed; };
for (let k = 0; k < WALKS; k++) {
  const r = await run(Array.from({ length: WALK_LEN }, rand), false);
  runs++;
  record(r);
}

console.log(`${target.split('/').pop()}: ${exhaustive} paths exhaustive to depth ${DEPTH}, ${WALKS} random walks of ${WALK_LEN} steps, ${((Date.now() - t0) / 1000).toFixed(1)} s`);
for (const [v, trace] of found) console.log(`VIOLATION ${v}\n  shortest: ${trace.join(' ')}`);
if (!found.size) console.log('ok     no invariant violated within the bounds');
process.exit(found.size ? 1 : 0);
