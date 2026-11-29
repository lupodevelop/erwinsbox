// The contract of web/link.js (see its header), checked under a fake Session whose operations
// resolve, reject or wait as each test decides, fake sockets and a simulated clock. Two cases at
// the end use the real Session (integration: real WebCrypto, timing not controlled).
// usage: node test/link.mjs
import { Session, newSecret, FRAME, MAX_QUEUE } from '../web/boxcrypto.js';
// LINK_MODULE: another implementation to check (test/link_mutants.mjs uses it).
const L = await import(process.env.LINK_MODULE ?? '../web/link.js');

let failed = 0;
const ok = (c, m) => { console.log(c ? 'ok    ' : 'FAIL  ', m); if (!c) failed = 1; };
// An error escaping a callback of the module breaks clause 3 of its contract.
let unhandled = 0;
process.on('unhandledRejection', (e) => { if (!unhandled++) console.log('FAIL   unhandled rejection:', e.message); failed = 1; });
const flush = async () => { for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r)); };
const frame = () => new Uint8Array(FRAME);

// A Session stand-in. mode[kind] is 'auto' (resolve at once), 'hold' (wait: settle by hand from
// held[kind]) or 'reject'. calls[kind] counts calls.
function fakeSession() {
  const s = { byeFrame: frame(), route: () => 'room', mode: {}, held: {}, calls: {} };
  const op = (kind, value) => (...a) => {
    s.calls[kind] = (s.calls[kind] ?? 0) + 1;
    const m = s.mode[kind] ?? 'auto';
    if (m === 'reject') return Promise.reject(new Error(`${kind} failed`));
    if (m === 'hold') return new Promise((res, rej) => (s.held[kind] ??= []).push({ res: () => res(value(...a)), rej }));
    return Promise.resolve(value(...a));
  };
  s.handle = op('handle', () => ({ out: [], ev: [] }));
  s.hello = op('hello', frame);
  s.tick = op('tick', () => ({ out: [], ev: [] }));
  s.pad = op('pad', () => ({ out: [frame()], ev: [] }));
  s.send = op('send', () => [frame()]);
  s.dispose = () => { s.disposed = (s.disposed ?? 0) + 1; };
  s.sendFile = op('sendFile', (n, m, d) => Array.from({ length: Math.ceil(d.length / 2048) + 1 }, frame));
  return s;
}

// Sockets as the WebSocket standard has them: send while CONNECTING throws; close() moves to
// CLOSING and the close event comes later; send after close() throws nothing, discards the data
// and grows bufferedAmount; an error event is followed by a close event. `calls` counts send()
// calls: frames handed over before close() may still reach the network, so the contract is about
// calls, not bytes on the wire.
function fakeEnv() {
  let t = 0, seq = 0;
  const due = new Map(); // id -> { at, fn, every }
  const sockets = [];
  // Timers registered after the end (fakeUi sets `over`): counted when registered, since a late
  // timer may fire and vanish before anyone looks.
  const f = { over: false, lateTimers: 0 };
  const env = {
    now: () => t,
    rnd: () => 0,
    unit: () => 0.5,
    setTimeout: (fn, ms) => { if (f.over) f.lateTimers++; due.set(++seq, { at: t + ms, fn }); return seq; },
    setInterval: (fn, ms) => { if (f.over) f.lateTimers++; due.set(++seq, { at: t + ms, fn, every: ms }); return seq; },
    clearTimeout: (id) => { due.delete(id); },
    socket: (url) => {
      const w = { url, readyState: 0, bufferedAmount: 0, calls: 0, closeCalled: false, binaryType: '' };
      w.send = (f) => {
        if (w.readyState === 0) throw new Error('InvalidStateError');
        w.calls++;
        if (w.readyState !== 1) w.bufferedAmount += f.byteLength;
      };
      const closed = () => { w.readyState = 3; queueMicrotask(() => w.onclose?.({})); };
      w.close = () => { if (w.readyState >= 2) return; w.closeCalled = true; w.readyState = 2; queueMicrotask(closed); };
      w.accept = () => { if (w.readyState !== 0) return; w.readyState = 1; w.onopen?.({}); };
      w.fail = () => { if (w.readyState === 3) return; queueMicrotask(() => w.onerror?.({})); closed(); }; // network error
      w.deliver = (data) => w.onmessage?.({ data });
      sockets.push(w);
      return w;
    },
  };
  // Runs every timer due up to t + ms, in order, letting promises settle in between.
  const advance = async (ms) => {
    const end = t + ms;
    for (;;) {
      await flush();
      let next = null;
      for (const [id, x] of due) if (x.at <= end && (!next || x.at < next[1].at)) next = [id, x];
      if (!next) break;
      const [id, x] = next;
      t = x.at;
      if (x.every) x.at += x.every; else due.delete(id);
      x.fn();
    }
    t = end;
    await flush();
  };
  return Object.assign(f, { env, sockets, due, advance });
}

const calls = (sockets) => sockets.reduce((n, w) => n + w.calls, 0);

// Counts UI calls after the first `ended`, and records send() calls and sockets at that moment.
function fakeUi(f) {
  const ui = { ended: [], after: 0, callsAtEnd: null, socketsAtEnd: null };
  const note = () => { if (ui.ended.length) ui.after++; };
  Object.assign(ui, {
    show: note, refresh: note, ready: note,
    end: (r) => { note(); f.over = true; ui.ended.push(r); if (ui.callsAtEnd === null) { ui.callsAtEnd = calls(f.sockets); ui.socketsAtEnd = f.sockets.length; } },
  });
  return ui;
}

// A session on `nodes` nodes with cover traffic, over session `s` (fake by default). Unless
// `opened` is false, opens it, runs 5 s and, with two nodes, starts a hop whose socket is opening.
async function running({ s = fakeSession(), nodes = 2, opened = true } = {}) {
  const f = fakeEnv();
  const ui = fakeUi(f);
  const l = L.link(s, { nodes: ['http://a.test', 'http://b.test'].slice(0, nodes), cover: true, crowd: false, gap: () => 100,
    // Calls go through ui, so a test can replace a callback later.
    ui: { show: (e) => ui.show(e), refresh: () => ui.refresh(), ready: () => ui.ready(), ended: (x) => ui.end(x) } }, f.env);
  await f.advance(0);
  if (opened) {
    f.sockets[0].accept();
    await f.advance(5000);
    if (nodes > 1) await f.advance(15500); // the scheduled hop fires at 20 s (rnd = 0)
  }
  return { s, f, ui, l };
}
// Holds all but `left` slots of the send queue.
const fillQueue = (l, left) => l.queue.reserve(MAX_QUEUE - l.queue.length - left);

// Everything that could still act after the end: release every held Session operation, accept
// sockets still opening, run all timers for 10 minutes.
async function settle({ s, f }) {
  for (const k in s.held ?? {}) for (const h of s.held[k].splice(0)) h.res();
  for (const w of f.sockets) w.accept();
  await f.advance(10 * 60 * 1000);
}

function quiet({ f, ui }, label, reason = 'overflow') {
  const after = calls(f.sockets) - ui.callsAtEnd;
  const open = f.sockets.filter((w) => !w.closeCalled && w.readyState !== 3).length;
  ok(ui.ended.length === 1 && ui.ended[0] === reason && ui.after === 0 && after === 0 &&
    f.sockets.length === ui.socketsAtEnd && open === 0 && f.due.size === 0 && f.lateTimers === 0,
    `${label} (ended ${JSON.stringify(ui.ended)}, ui after end ${ui.after}, send calls after end ${after}, ` +
    `sockets ${ui.socketsAtEnd}->${f.sockets.length} not closed ${open}, timers left ${f.due.size}, registered after end ${f.lateTimers})`);
}

// Clause 1 and 4: inbox. Handles wait; one past MAX_INBOX ends the session at once, with one bye.
{
  const r = await running();
  r.s.mode.handle = 'hold';
  const hopping = r.f.sockets.length === 2 && r.f.sockets[1].readyState === 0;
  const before = calls(r.f.sockets);
  for (let i = 0; i < L.MAX_INBOX; i++) r.f.sockets[0].deliver(new ArrayBuffer(FRAME));
  const upAtCap = r.l.up;
  r.f.sockets[0].deliver(new ArrayBuffer(FRAME));
  ok(before > 100 && hopping && upAtCap && r.ui.ended.length === 1 && r.ui.callsAtEnd - before === 1,
    `inbox: MAX_INBOX waiting is allowed, one more ends the session with one bye (hop pending ${hopping})`);
  await settle(r); // the held handles now resolve
  quiet(r, 'inbox: after the end nothing sends, opens, schedules or reaches the UI');
}

// Clause 2 and 4: outbox.
{
  const r = await running();
  r.l.push(new Array(MAX_QUEUE + 1).fill(new Uint8Array(1)));
  await settle(r);
  quiet(r, 'outbox: overflow ends the session');
  const n = r.l.queue.length;
  ok(r.l.push([frame()]) === false && r.l.queue.length === n, 'outbox: push after the end queues nothing');
}

// The hand-over: a frame the Session refuses at the moment it would leave (a record of a generation it has since left) is dropped from the
// queue and never handed to a socket; the frame after it still goes.
{
  const s = fakeSession();
  const refused = frame(), kept = frame();
  s.sendable = (f) => f !== refused;
  const r = await running({ s, nodes: 1 });
  const w = r.f.sockets[0], handed = [];
  const send = w.send;
  w.send = (f) => { handed.push(f); send(f); };
  r.l.push([refused, kept]);
  await r.f.advance(1000);
  ok(!handed.includes(refused) && handed.includes(kept) && r.l.queue.length === 0,
    `hand-over: a frame the Session refuses is dropped, the next one goes (refused sent ${handed.includes(refused)}, next sent ${handed.includes(kept)})`);
  r.l.leave();
  await settle(r);
}

// Overflows from the answers to a frame, a tick's output and the first hello: the caller stops.
{
  const r = await running();
  fillQueue(r.l, 1); // pads still fit one at a time; two answers do not
  r.s.handle = async () => ({ out: [frame(), frame()], ev: [{ type: 'join' }] });
  r.f.sockets[0].deliver(new ArrayBuffer(FRAME));
  await settle(r);
  quiet(r, 'overflow from the answers to a frame: no UI after the end');
}
{
  const r = await running();
  fillQueue(r.l, 1);
  r.s.tick = async () => ({ out: [frame(), frame()], ev: [] });
  await settle(r);
  quiet(r, 'overflow from a tick: no UI after the end');
}
{
  const r = await running({ opened: false });
  fillQueue(r.l, 0);
  await settle(r);
  quiet(r, 'overflow from the first hello: startup stops, no timer left');
}

// Clause 2: input type and size.
{
  const r = await running();
  for (const x of [new ArrayBuffer(FRAME + 1), new ArrayBuffer(16 << 20), new ArrayBuffer(FRAME - 1), 'text', new Uint8Array(FRAME)]) r.f.sockets[0].deliver(x);
  const wrong = r.s.calls.handle ?? 0;
  r.f.sockets[0].deliver(new ArrayBuffer(FRAME));
  await r.f.advance(0);
  ok(wrong === 0 && r.s.calls.handle === 1 && r.ui.ended.length === 0, `inbox: wrong type or size never reaches the Session (${wrong} handled)`);
  r.l.overflow();
  await settle(r);
}

// Clause 1: admission with every Session operation waiting.
{
  const r = await running();
  for (const k of ['pad', 'tick', 'send']) r.s.mode[k] = 'hold';
  const pads = r.s.calls.pad, ticks = r.s.calls.tick;
  await r.f.advance(10000);
  const sends = [];
  for (let i = 0; i <= L.MAX_SENDS; i++) sends.push(r.l.send('x', 0, false).then(() => 'done', (e) => (e instanceof L.Busy ? 'busy' : 'error')));
  const last = await sends[L.MAX_SENDS];
  ok(r.s.calls.pad - pads === 1 && r.s.calls.tick - ticks === 1 && last === 'busy' && r.l.up && r.s.calls.send === L.MAX_SENDS,
    `admission: one pad and one tick wait at most, sends past MAX_SENDS are refused (pads ${r.s.calls.pad - pads}, ticks ${r.s.calls.tick - ticks}, last send ${last})`);
  r.l.overflow();
  await settle(r);
  quiet(r, 'admission: nothing after the end, held operations released');
}

// Clause 2: the socket buffer. Data never takes the last frame of MAX_BUFFERED: that one is the
// bye's. A full buffer (pushed there from outside) gets no bye.
{
  const r = await running();
  const w = r.f.sockets[0], send = w.send;
  w.send = (f) => { send(f); w.bufferedAmount += f.byteLength; }; // nothing drains
  await r.f.advance(10000);
  const held = w.bufferedAmount;
  w.bufferedAmount = 0; // the network drains
  const n = w.calls;
  await r.f.advance(1000);
  const resumed = w.calls > n;
  r.l.leave();
  ok(held === L.MAX_BUFFERED - FRAME && resumed && w.bufferedAmount <= L.MAX_BUFFERED,
    `memory: data fills the buffer to MAX_BUFFERED - FRAME (${held}), the bye fits, sending resumed after a drain`);
  await settle(r);
}
{
  const r = await running();
  const w = r.f.sockets[0];
  w.bufferedAmount = L.MAX_BUFFERED;
  const n = w.calls;
  r.l.leave();
  ok(w.calls === n && w.bufferedAmount === L.MAX_BUFFERED && r.ui.ended[0] === 'left', `memory: a full buffer gets no bye; the session still ends (${w.calls - n} send calls)`);
  await settle(r);
}

// The cover clock: every gap within 40 to 1000 ms whatever the random draw, so a member never passes 25 slots/s; over many slots the mean
// stays within the 60 to 160 ms the mean is drawn from.
{
  const edges = [0, 1e-12, 0.5, 1 - 1e-12];
  let lo = Infinity, hi = 0;
  for (const a of edges) for (const b of edges) {
    let i = 0;
    const g = L.coverClock(() => (i++ % 2 ? b : a));
    for (let k = 0; k < 400; k++) { const x = g(); lo = Math.min(lo, x); hi = Math.max(hi, x); }
  }
  const g = L.coverClock();
  let sum = 0;
  const n = 200000;
  for (let k = 0; k < n; k++) sum += g();
  ok(lo === L.COVER_GAP_MS[0] && hi === L.COVER_GAP_MS[1] && sum / n > 60 && sum / n < 160,
    `cover clock: gaps within [${lo}, ${hi}] ms at the extreme draws; mean ${(sum / n).toFixed(1)} ms over ${n} slots`);
}
// Cover under backpressure: a slot that finds the socket full seals no pad, so nothing piles up to be sent later; when the socket drains,
// one slot hands over one frame, as before.
{
  const r = await running({ nodes: 1 });
  const w = r.f.sockets[0];
  w.bufferedAmount = L.MAX_BUFFERED;
  const pads = r.s.calls.pad, n = w.calls;
  await r.f.advance(10000);
  const sealed = r.s.calls.pad - pads, queued = r.l.queue.length;
  w.bufferedAmount = 0;
  await r.f.advance(100);
  ok(sealed === 0 && queued === 0 && w.calls - n === 1, `cover: a full socket seals no pad and queues none; after the drain one slot sends one frame (pads ${sealed}, queued ${queued}, sent ${w.calls - n})`);
  r.l.leave();
  await settle(r);
}
// The socket is checked again after a transfer seals its next record: one that filled while the record was sealed takes nothing in that slot.
{
  const s = fakeSession();
  const r = await running({ nodes: 1, s });
  const w = r.f.sockets[0];
  s.pull = async () => { w.bufferedAmount = L.MAX_BUFFERED; return { out: [frame()], ev: [] }; };
  const n = w.calls;
  await r.f.advance(1000);
  ok(w.calls === n && r.l.queue.length === 1, `cover: a socket that fills while a record is sealed takes nothing in that slot (sent ${w.calls - n}, queued ${r.l.queue.length})`);
  r.l.leave();
  await settle(r);
}
// After the end, the pacer seals and sends nothing.
{
  const r = await running({ nodes: 1 });
  r.l.leave();
  const pads = r.s.calls.pad, n = r.f.sockets[0].calls;
  await r.f.advance(10000);
  ok(r.s.calls.pad === pads && r.f.sockets[0].calls === n, `cover: nothing is sealed or sent after the end (pads ${r.s.calls.pad - pads}, sends ${r.f.sockets[0].calls - n})`);
  await settle(r);
}

// Clause 3: rejections and a throwing UI end the session with 'error'.
for (const kind of ['handle', 'tick', 'pad']) {
  const r = await running();
  r.s.mode[kind] = 'reject';
  if (kind === 'handle') r.f.sockets[0].deliver(new ArrayBuffer(FRAME));
  await settle(r);
  quiet(r, `errors: a rejected ${kind} ends the session`, 'error');
}
{
  const s = fakeSession();
  s.mode.hello = 'reject';
  const r = await running({ s, opened: false });
  await settle(r);
  quiet(r, 'errors: a rejected first hello ends the session', 'error');
}
{
  const r = await running();
  r.s.handle = async () => ({ out: [], ev: [{ type: 'x' }] });
  r.ui.show = () => { throw new Error('x'); };
  r.f.sockets[0].deliver(new ArrayBuffer(FRAME));
  await settle(r);
  quiet(r, 'errors: a throwing UI callback ends the session', 'error');
}
// A send refused while the session is up reaches the caller; the session stays, the room is freed.
{
  const r = await running();
  r.s.mode.send = r.s.mode.sendFile = 'reject';
  const a = await r.l.send('x', 0, false).then(() => 'resolved', (e) => e.message);
  const b = await r.l.sendFile('f', 'x/y', new Uint8Array(10), 0, false).then(() => 'resolved', (e) => e.message);
  await r.f.advance(1000);
  ok(a === 'send failed' && b === 'sendFile failed' && r.l.up && r.ui.ended.length === 0 && fillQueue(r.l, 0) !== null,
    `errors: a send refused while up reaches the caller, the session stays, the file's room is freed (${a}, ${b})`);
  r.l.overflow();
  await settle(r);
}
// A text or file still being sealed at the end: whether it then resolves or rejects, the caller
// gets null and nothing is queued or shown.
for (const outcome of ['res', 'rej']) {
  const r = await running();
  r.s.mode.send = r.s.mode.sendFile = 'hold';
  const p = r.l.sendFile('f', 'x/y', new Uint8Array(5000), 0, false).then((v) => v, (e) => `threw ${e.message}`);
  const q = r.l.send('hi', 0, false).then((v) => v, (e) => `threw ${e.message}`);
  r.l.overflow();
  for (const k of ['send', 'sendFile']) for (const h of r.s.held[k].splice(0)) outcome === 'res' ? h.res() : h.rej(new Error('refused'));
  const [file, text] = await Promise.all([p, q]);
  await settle(r);
  const what = outcome === 'res' ? 'resolved' : 'rejected';
  ok(file === null && text === null, `pending send ${what} after the end: the caller gets null (file ${file}, text ${text})`);
  quiet(r, `pending send ${what} after the end: nothing after the end`);
}

// Clause 4: a failing bye does not stop the end.
{
  const r = await running();
  r.f.sockets[0].send = () => { throw new Error('send failed'); };
  let threw = false;
  try { r.l.overflow(); } catch { threw = true; }
  r.ui.callsAtEnd ??= calls(r.f.sockets);
  await settle(r);
  ok(!threw, 'termination: a failing bye does not throw out of the end');
  quiet(r, 'termination: a failing bye still ends the session');
}

// Sockets: a connection that fails after it opened is lost, as one that closes. With one node the
// session ends 'lost'; with two it fails over and goes on. A handshake that fails is not a loss.
for (const how of ['fail', 'close']) {
  const r = await running({ nodes: 1 });
  r.f.sockets[0][how]();
  await settle(r);
  quiet(r, `sockets: an open connection that ${how === 'fail' ? 'errors' : 'closes'} ends a one-node session`, 'lost');
}
{
  const r = await running({ nodes: 2, opened: false });
  r.f.sockets[0].accept();
  await r.f.advance(1000);
  r.f.sockets[0].fail();
  await r.f.advance(0);
  r.f.sockets[1]?.accept();
  await r.f.advance(1000);
  const went = r.l.up && r.l.cur === 1 && r.ui.ended.length === 0 && r.f.sockets[1].calls > 0;
  ok(went, `sockets: an open connection that errors fails over to the other node (${r.f.sockets.length} sockets, up ${r.l.up})`);
  r.l.leave();
  await settle(r);
}
{
  const r = await running({ nodes: 1, opened: false });
  r.f.sockets[0].fail(); // the handshake fails: no other node, the session never started
  await settle(r);
  quiet(r, 'sockets: a failed handshake on the only node ends the session', 'lost');
}

// Connection changes have one owner. The order from review: a periodic hop is opening when the
// socket in use errors; the hop then succeeds; nothing may undo it later (no 'lost', the new
// socket stays open and in use).
{
  const r = await running(); // the periodic hop to node b is opening (socket 1)
  r.f.sockets[0].fail();
  await r.f.advance(0);
  const extra = r.f.sockets.filter((w) => w.readyState === 0).length;
  r.f.sockets[1].accept();
  await r.f.advance(0);
  for (let i = 0; i < 6; i++) {
    const w = r.f.sockets.find((x) => x.readyState === 0);
    if (!w) break;
    w.fail();
    await r.f.advance(2000);
  }
  await r.f.advance(10000);
  ok(r.ui.ended.length === 0 && r.l.up && r.l.cur === 1 && !r.f.sockets[1].closeCalled && extra === 1,
    `sockets: a loss during a periodic hop is taken over by that hop (sockets opening at once ${extra}, ended ${JSON.stringify(r.ui.ended)}, up ${r.l.up}, healthy socket closed ${r.f.sockets[1].closeCalled})`);
  r.l.leave();
  await settle(r);
}
// A periodic hop that fails while the socket in use is healthy changes nothing: no end, same socket.
{
  const r = await running(); // the periodic hop to node b is opening (socket 1)
  r.f.sockets[1].fail();
  await r.f.advance(1000);
  ok(r.ui.ended.length === 0 && r.l.up && r.l.cur === 0 && !r.f.sockets[0].closeCalled,
    `sockets: a failed periodic hop keeps the healthy connection (ended ${JSON.stringify(r.ui.ended)}, up ${r.l.up})`);
  r.l.leave();
  await settle(r);
}
// A loss during a periodic hop whose every attempt then fails: the session ends 'lost' and the
// hop schedules nothing after it.
{
  const r = await running(); // the periodic hop to node b is opening (socket 1)
  r.f.sockets[0].fail();
  await r.f.advance(0);
  for (let i = 0; i < 10; i++) {
    const w = r.f.sockets.find((x) => x.readyState === 0);
    if (!w) break;
    w.fail();
    await r.f.advance(2000);
  }
  await settle(r);
  quiet(r, 'sockets: a periodic hop that fails after a loss ends the session and schedules nothing', 'lost');
}
// UI callbacks may be async (renderMembers is): a rejected promise from one ends the session.
for (const which of ['refresh', 'ready']) {
  const r = await running({ opened: which !== 'ready' });
  r.ui[which] = async () => { await null; throw new Error(`${which} failed`); };
  if (which === 'ready') r.f.sockets[0].accept(); else r.f.sockets[1].accept();
  await settle(r);
  quiet(r, `errors: a rejected async ui.${which} ends the session`, 'error');
}

// Integration with the real Session (real WebCrypto; timing not controlled by the test). The v4 Session returns a pad as one frame; link takes
// {out, ev} as the v5 client gives it.
const padded = (s) => { const pad = s.pad.bind(s); s.pad = async () => ({ out: [await pad()], ev: [] }); return s; };
{
  const r = await running({ s: padded(await Session.create(newSecret(), '', 'me', 0)) });
  for (let i = 0; i <= L.MAX_INBOX; i++) r.f.sockets[0].deliver(new ArrayBuffer(FRAME));
  await settle(r);
  quiet(r, 'integration: a burst of junk frames past MAX_INBOX ends a real session');
}
{
  const secret = newSecret();
  const r = await running({ s: padded(await Session.create(secret, '', 'me', 0)) });
  fillQueue(r.l, 1);
  const h = await (await Session.create(secret, '', 'peer', 0)).hello(false);
  r.f.sockets[0].deliver(h.buffer.slice(h.byteOffset, h.byteOffset + h.byteLength));
  await settle(r);
  quiet(r, 'integration: the two answers to a real hello overflow the queue, no UI after the end');
}

// Frames the session marks urgent (s.urgent: its lease requests) leave at the next slot, ahead of what was already waiting, in the order they
// came; every other frame keeps its order behind them, and the slots keep their pace.
{
  const s = fakeSession();
  const mk = (tag) => Object.assign(frame(), { tag });
  const [a, b, c, u1, u2, d, e, g, u3] = ['a', 'b', 'c', 'u1', 'u2', 'd', 'e', 'g', 'u3'].map(mk);
  const urgent = new Set([u1, u2, u3]);
  s.urgent = (f) => urgent.has(f);
  const ticks = [[a, b], [u1, c], [u2, d], [e, g], [u3]];
  s.tick = async () => ({ out: ticks.shift() ?? [], ev: [] });
  const r = await running({ s, nodes: 1, opened: false });
  const w = r.f.sockets[0];
  const sent = [];
  const send = w.send;
  w.send = (f) => { send(f); if (f.tag) sent.push(f.tag); };
  w.accept();
  await r.f.advance(100); // the hello leaves
  w.bufferedAmount = L.MAX_BUFFERED;
  await r.f.advance(2900);
  const waited = r.l.queue.length;
  w.bufferedAmount = 0;
  const slots = [];
  for (let i = 0; i < 6; i++) { await r.f.advance(100); slots.push(sent.length); }
  ok(waited === 6 && sent.join() === 'u1,u2,a,b,c,d', `urgent: the lease requests leave first, in their order, and the rest keep theirs (${waited} waited, sent ${sent})`);
  ok(slots.join() === '1,2,3,4,5,6', `urgent: one frame per slot, as before (${slots})`);
  // Once the urgent ones have left, a later one goes ahead of what waits then, not behind it.
  w.bufferedAmount = L.MAX_BUFFERED;
  await r.f.advance(2000);
  w.bufferedAmount = 0;
  await r.f.advance(300);
  ok(sent.slice(6).join() === 'u3,e,g', `urgent: a later request goes ahead of what waits then (sent ${sent.slice(6)})`);
  r.l.leave();
}

// The session may purge its queue (s.purge) whenever frames come back from it, before they are queued. Frames it refuses at the hand-over
// (s.sendable) do not use up a slot: the pacer goes on to the next one, and a slot that finds only refused frames sends a pad.
{
  const s = fakeSession();
  const mk = (tag) => Object.assign(frame(), { tag });
  const [x1, x2, a, y1, y2] = ['x1', 'x2', 'a', 'y1', 'y2'].map(mk);
  const dead = new Set([x1, x2, y1, y2]);
  s.sendable = (f) => !dead.has(f);
  let purges = 0;
  s.purge = (q) => { purges++; return q.drop((f) => f === x2); };
  s.pad = async () => ({ out: [mk('pad')], ev: [] });
  const ticks = [[x1, x2, a], [y1, y2]];
  s.tick = async () => ({ out: ticks.shift() ?? [], ev: [] });
  const r = await running({ s, nodes: 1, opened: false });
  const w = r.f.sockets[0];
  const sent = [];
  const send = w.send;
  w.send = (f) => { send(f); sent.push(f.tag ?? 'hello'); };
  w.accept();
  await r.f.advance(100);
  w.bufferedAmount = L.MAX_BUFFERED;
  await r.f.advance(1900);
  const queued = r.l.queue.length;
  w.bufferedAmount = 0;
  sent.length = 0;
  await r.f.advance(100);
  const first = sent.join();
  await r.f.advance(100);
  ok(purges >= 2 && queued === 4, `purge: the session purges the queue as frames come back (${purges} purges, ${queued} queued after dropping x2)`);
  ok(first === 'a', `purge: a refused frame does not use up the slot: the next one goes in it (${first})`);
  ok(sent.join() === 'a,pad', `purge: a slot that finds only refused frames sends a pad (${sent})`);
  r.l.leave();
}

// The send queue drops frames and keeps the order of the rest, the urgent ones still at the head: an urgent frame pushed after the drop goes
// after the urgent ones left, ahead of the others.
{
  const r = await running({ nodes: 1, opened: false });
  const mk = (tag) => Object.assign(frame(), { tag });
  const [u1, u2, u3, a, b] = ['u1', 'u2', 'u3', 'a', 'b'].map(mk);
  const urgent = (f) => [u1, u2, u3].includes(f);
  const q = r.l.queue;
  q.push([u1, u2, a, b], urgent);
  const n = q.drop((f) => f === u1 || f === a);
  q.push([u3], urgent);
  const order = [];
  while (q.length) order.push(q.shift().tag);
  ok(n === 2 && order.join() === 'u2,u3,b', `drop: the rest keep their order and the urgent ones their place (${n} dropped, ${order})`);
  r.l.leave();
}

// Once a second the link traces its load: frames handled since the last such trace, frames received and still being handled, frames waiting
// to go out.
{
  const r = await running({ nodes: 1 });
  const loads = [];
  r.ui.show = (evs) => { for (const e of evs ?? []) if (e.type === 'trace' && e.what.startsWith('load ')) loads.push(Object.fromEntries(e.what.slice(5).split(' ').map((kv) => kv.split('=')).map(([k, v]) => [k, +v]))); };
  r.s.mode.handle = 'hold';
  for (let i = 0; i < 3; i++) r.f.sockets[0].deliver(new ArrayBuffer(FRAME));
  await flush();
  for (const h of r.s.held.handle.splice(0, 2)) h.res();
  r.f.sockets[0].bufferedAmount = L.MAX_BUFFERED;
  r.l.queue.push([frame(), frame()]);
  loads.length = 0;
  await r.f.advance(1000);
  const a = loads.at(-1);
  r.s.held.handle.splice(0).forEach((h) => h.res());
  await r.f.advance(1000);
  const b = loads.at(-1);
  ok(a?.handled === 2 && a.waiting === 1 && a.out === 2, `load: two handled, one still in hand, two waiting to go out (${JSON.stringify(a)})`);
  ok(b?.handled === 1 && b.waiting === 0, `load: the count starts again each second (${JSON.stringify(b)})`);
  r.l.leave();
}

// The end destroys the session's state, once, whatever the reason, and drains the send queue.
for (const [reason, end] of [['left', (r) => r.l.leave()], ['overflow', (r) => r.l.overflow()]]) {
  const r = await running({ nodes: 1 });
  r.l.queue.push([frame(), frame()]);
  end(r);
  await settle(r);
  ok(r.s.disposed === 1 && r.l.queue.length === 0, `end (${reason}): the session is disposed once and the send queue is empty (disposed ${r.s.disposed}, queued ${r.l.queue.length})`);
}
{
  const r = await running({ nodes: 1 });
  r.l.leave();
  r.l.leave();
  r.l.overflow();
  ok(r.s.disposed === 1, `end: a second end disposes nothing again (${r.s.disposed})`);
}
{
  // A UI callback that throws still ends the session with its state destroyed.
  const r = await running({ nodes: 1 });
  r.ui.show = () => { throw new Error('ui broke'); };
  r.l.leave();
  ok(r.s.disposed === 1, `end: dispose runs even when the UI callback throws (${r.s.disposed})`);
}

if (unhandled) console.log(`FAIL   ${unhandled} unhandled rejection(s) in all`);
process.exit(failed);
