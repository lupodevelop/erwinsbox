// The web client's connection: relay sockets, node hopping, the send pacer, cover and chaff
// frames, ticks. Kept out of app.js so tests can drive it with fake sockets and timers.
//
// Contract (test/link.mjs exercises each clause; test/link_explore.mjs checks them within bounds):
// 1. Admission. Work reaches the Session only through `run`, with at most this much pending per
//    kind: handle MAX_INBOX (one more ends the session: dropping a frame would break the chain),
//    tick 1 and pad 1 (a new one is skipped while one is pending), hello 1, send and sendFile
//    MAX_SENDS together (one more throws Busy; the session stays).
// 2. Memory. Waiting frames: at most MAX_QUEUE in the Outbox (one more ends the session), plus at
//    most MAX_BUFFERED bytes handed to each socket and not yet sent by the browser. Data stops one
//    frame short of it (the pacer gives the socket nothing more until it drains); that last frame
//    is the bye's. Only binary frames of exactly FRAME bytes are taken in.
// 3. Errors. A rejection of handle, hello, tick or pad, or an exception in any callback this module
//    owns, ends the session with 'error'. UI callbacks may return promises: a rejection of one
//    ends the session the same way (what such a promise still does to the page after the end is
//    the page's to cancel: app.js checks its own validity before touching the DOM). A rejection
//    of send or sendFile while the session is up is the Session refusing that message
//    (exhausted, too long): it goes to the caller, the session stays. Once the session is over,
//    every result, value or rejection, becomes null.
// 4. Termination. end() is the only terminal transition and never throws. The bye is best effort
//    (sent only if it fits under MAX_BUFFERED); then every timer and socket is released and
//    ui.ended runs once. After it nothing calls send, opens a socket, schedules, starts Session
//    work or calls the UI. This bounds calls, not bytes on the wire: close() lets the browser
//    finish sending what it was handed before.
// 5. Connections. Every change of connection (the first one, the periodic hop, failover) goes
//    through `change`, one at a time, which checks for the end after every await. At most one
//    socket is opening at any time. The error or close of the socket in use, whichever comes
//    first, marks it lost: a change already running takes over with the failover budget (every
//    node twice), otherwise one starts. With one node there is no failover: the session ends
//    'lost'. Only the socket in use counts; a retired one may close as it likes, and the client
//    closes only retired sockets (3 s after the switch, so frames in flight still arrive) or all
//    of them at the end. A failed handshake is a node that could not be reached.
import { Outbox, FRAME, fileFrames } from './boxcrypto.js';

const OPEN = 1; // WebSocket.OPEN
export const PACE_MS = 50; // sending pace without cover traffic (server limit: 30 frames/s)
export const MAX_INBOX = 256; // frames received and not yet handled
export const MAX_SENDS = 4; // texts and files being sealed at once
export const MAX_BUFFERED = 64 * FRAME; // bytes a socket may hold unsent (about 260 KB)
export class Busy extends Error {}

// Cover traffic: Poisson send slots (exponential gaps, as in Loopix) whose mean drifts at random
// every 50-150 slots between 60 and 160 ms. Gaps stay within 40-1000 ms (under the relay's 30/s).
// Same clock as CoverClock in crates/proto.
export const COVER_MEAN_MS = [60, 160], COVER_GAP_MS = [40, 1000];
export const unit = () => { const [a, b] = crypto.getRandomValues(new Uint32Array(2)); return ((a >>> 5) * 67108864 + (b >>> 6)) / 9007199254740992; };
export const coverClock = (u = unit) => {
  let mean = 0, left = 0;
  return () => {
    if (left === 0) { mean = COVER_MEAN_MS[0] + u() * (COVER_MEAN_MS[1] - COVER_MEAN_MS[0]); left = 50 + Math.floor(u() * 101); }
    left--;
    return Math.min(COVER_GAP_MS[1], Math.max(COVER_GAP_MS[0], -mean * Math.log(1 - u())));
  };
};

// s: a Session. nodes: relay origins, the page's own first. gap: the cover clock.
// ui: { show(ev), refresh(), ready(), ended(reason) } with reason 'lost', 'overflow', 'left' or 'error'.
// env replaces the browser in tests: { socket(url), setTimeout, clearTimeout, setInterval, now, rnd, unit }.
export function link(s, { nodes, cover, crowd, gap, ui }, env = {}) {
  const {
    socket = (u) => new WebSocket(u),
    setTimeout: setT = globalThis.setTimeout, clearTimeout: clearT = globalThis.clearTimeout,
    setInterval: setI = globalThis.setInterval,
    now = () => performance.now(),
    rnd = (n) => crypto.getRandomValues(new Uint32Array(1))[0] % n,
    unit = Math.random,
  } = env;
  const queue = new Outbox();
  const timers = new Set(), sockets = new Set();
  const cap = { handle: MAX_INBOX, tick: 1, pad: 1, pull: 1, hello: 1, send: MAX_SENDS };
  const busy = { handle: 0, tick: 0, pad: 0, pull: 0, hello: 0, send: 0 };
  let ws = null, dead = false, cur = 0;

  // Clause 4.
  const end = (reason) => {
    if (dead) return;
    dead = true;
    try { if (s.byeFrame && fits(ws, 1)) ws.send(s.byeFrame); } catch { /* best effort */ }
    for (const t of timers) try { clearT(t); } catch { /* released anyway */ }
    timers.clear();
    for (const w of sockets) try { w.onmessage = w.onclose = w.onopen = w.onerror = null; w.close(); } catch { /* released anyway */ }
    sockets.clear();
    queue.clear();
    try { Promise.resolve(ui.ended(reason)).catch(() => {}); } catch { /* the session is over either way */ }
    try { s.dispose?.(); } catch { /* the session is over either way */ }
  };
  // UI callbacks: a throw or a rejected promise ends the session (clause 3).
  const call = (name, ...a) => {
    const p = ui[name](...a);
    if (p && typeof p.then === 'function') p.then(undefined, () => end('error'));
  };
  // Clause 3: a callback this module owns ends the session if it throws or rejects.
  const guard = (fn) => (...a) => {
    if (dead) return;
    try { Promise.resolve(fn(...a)).catch(() => end('error')); } catch { end('error'); }
  };
  // Clause 1. Resolves to fn's result, or to null when the kind is at its cap or the session is
  // (or becomes) over. A rejection goes to the caller.
  const run = async (kind, fn) => {
    if (dead || busy[kind] >= cap[kind]) return null;
    busy[kind]++;
    try { const r = await fn(); return dead ? null : r; } catch (e) { if (dead) return null; throw e; } finally { busy[kind]--; }
  };
  // Timers: refused once over, all cleared by end, and none runs after it.
  const later = (fn, ms) => { if (dead) return null; const t = setT(() => { timers.delete(t); if (!dead) fn(); }, ms); timers.add(t); return t; };
  const every = (fn, ms) => { if (dead) return null; const t = setI(() => { if (!dead) fn(); }, ms); timers.add(t); return t; };
  const cancel = (t) => { clearT(t); timers.delete(t); };

  // Clause 2. True if queued; false means the session is over and the caller stops there. Frames the Session marks urgent (s.urgent, when it
  // has one) go ahead of those already waiting, in their order; the others keep theirs. First the Session may drop what no longer has to go
  // out (s.purge, when it has one).
  const push = (frames) => {
    if (dead) return false;
    s.purge?.(queue);
    try { queue.push(frames, s.urgent?.bind(s)); return true; } catch { end('overflow'); return false; }
  };
  // Whether socket w is open and can take n more frames under MAX_BUFFERED.
  const fits = (w, n) => !!w && w.readyState === OPEN && (w.bufferedAmount ?? 0) + n * FRAME <= MAX_BUFFERED;
  // Data leaves one frame free for the bye.
  const room = () => !dead && fits(ws, 2);

  const onFrame = guard(async (e) => {
    if (!(e.data instanceof ArrayBuffer) || e.data.byteLength !== FRAME) return;
    if (busy.handle >= MAX_INBOX) return end('overflow');
    const r = await run('handle', () => s.handle(e.data, now()));
    handled++;
    if (r && push(r.out)) call('show', r.ev);
  });
  const open = (i) => new Promise((ok) => {
    const u = new URL(nodes[i]);
    const w = socket(`${u.protocol === 'https:' ? 'wss:' : 'ws:'}//${u.host}/ws/${s.route(crowd)}`);
    sockets.add(w);
    w.binaryType = 'arraybuffer';
    w.onmessage = onFrame;
    // Handshake: an error, a close or 30 s without opening means this node could not be reached.
    let settled = false;
    const fail = () => {
      if (settled) return;
      settled = true;
      cancel(t);
      sockets.delete(w);
      w.onmessage = w.onopen = w.onerror = w.onclose = null;
      try { w.close(); } catch { /* released anyway */ }
      ok(null);
    };
    const t = later(fail, 30000);
    w.onerror = w.onclose = fail;
    w.onopen = () => {
      if (settled) return;
      settled = true;
      cancel(t);
      w.onerror = w.onclose = null; // the caller decides what a later loss means (use)
      if (dead) w.close(); else ok(w);
    };
  });
  // Clause 5. Makes w the socket in use. Its error or close, whichever comes first, is a loss.
  const use = (w) => {
    ws = w;
    let gone = false;
    w.onerror = w.onclose = () => { if (!gone) { gone = true; onLost(w); } };
  };
  const retire = (w) => {
    w.onerror = w.onclose = null;
    later(() => { sockets.delete(w); w.onmessage = null; try { w.close(); } catch { /* released anyway */ } }, 3000);
  };
  let switching = false, lost = false;
  const budget = () => (lost ? (nodes.length > 1 ? nodes.length * 2 : 0) : 1);
  const another = () => (cur + 1 + rnd(nodes.length - 1)) % nodes.length;
  // The only owner of connection changes. A change still opening when the session ends never
  // resolves; end() has closed its socket.
  const change = async () => {
    if (switching || dead) return;
    switching = true;
    try {
      for (let tries = 0; tries < budget();) {
        const i = !ws && tries === 0 ? 0 : another();
        tries++;
        const w = await open(i);
        if (dead) return;
        if (w) {
          const old = ws;
          use(w);
          cur = i;
          lost = false;
          if (old) { retire(old); call('refresh'); }
          return;
        }
        if (!ws) lost = true; // no connection yet: keep trying as a failover
        if (lost && tries < budget()) {
          await new Promise((r) => later(r, 2000));
          if (dead) return;
        }
      }
      if (lost) end('lost');
    } finally { switching = false; }
  };
  const onLost = guard((w) => {
    if (w !== ws) return;
    lost = true;
    return change();
  });

  // Frames waiting go out first; a fake one is sealed only when nothing waits. Nothing is handed
  // to a socket that is not open or still holds MAX_BUFFERED: the frame stays in the queue.
  // The next frame the Session still lets out: one it refuses now (s.sendable, when it has one) is dropped from the queue.
  const nextOut = () => {
    while (queue.length) {
      const f = queue.shift();
      if (!s.sendable || s.sendable(f)) return f;
    }
    return null;
  };
  // A Session with a transfer going out (s.pull) has its next record sealed only when the queue is empty: before a slot that finds nothing
  // waiting, and right after a slot, so the record waits for the next one. At most one record of a transfer waits in the queue, the queue never
  // holds a whole file, and the check at the hand-over still applies to it.
  const pull = async () => {
    if (!s.pull || queue.length) return;
    const r = await run('pull', () => s.pull());
    if (r?.ev.length) call('show', r.ev);
    if (r?.out.length) push(r.out);
  };
  const beat = guard(async () => {
    later(beat, cover ? gap() : PACE_MS);
    if (!room()) return;
    await pull();
    if (dead || !room()) return;
    // A frame refused at the hand-over does not use up the slot: the next one goes in it, or a pad if none is left.
    if (queue.length) { const f = nextOut(); if (f) { ws.send(f); await pull(); return; } }
    if (!cover) return;
    // A pad is sealed only for a slot that has room and finds nothing waiting, so no pad ever waits for a later one.
    const r = await run('pad', () => s.pad());
    if (r?.ev.length) call('show', r.ev);
    if (r?.out.length && push(r.out) && room()) { const g = nextOut(); if (g) ws.send(g); }
  });
  // Without cover traffic, fake messages still go out now and then: Poisson, mean 2 s.
  const chaff = guard(async () => {
    later(chaff, Math.min(10000, Math.max(200, -2000 * Math.log(1 - unit()))));
    const r = await run('pad', () => s.pad());
    if (r?.ev.length) call('show', r.ev);
    if (r?.out.length) push(r.out);
  });
  // Each tick also traces the load, for diagnostics: frames handled since the last tick, frames received and still in hand, frames waiting to go out.
  let handled = 0;
  const tick = guard(async () => {
    call('show', [{ type: 'trace', what: `load handled=${handled} waiting=${busy.handle} out=${queue.length}` }]);
    handled = 0;
    const r = await run('tick', () => s.tick(now()));
    if (r && push(r.out)) call('show', r.ev);
  });
  const next = () => later(guard(async () => { await change(); next(); }), (20 + rnd(40)) * 1000);

  guard(async () => {
    await change();
    if (dead || !ws) return;
    call('ready');
    const hello = await run('hello', () => s.hello(false));
    // A member with nothing to say first (a v5 creator) gets null and starts all the same.
    if (dead || (hello && !push([hello]))) return;
    every(tick, 1000);
    beat();
    if (!cover) chaff();
    if (nodes.length > 1) next();
  })();

  const busyCheck = () => { if (busy.send >= MAX_SENDS) throw new Busy('still sealing earlier messages: try again in a moment'); };
  // Seal and queue a text. Resolves to true, or to null if the session ended meanwhile.
  const send = async (text, ttl, once) => {
    if (dead) return null;
    busyCheck();
    const f = await run('send', () => s.send(text, ttl, once));
    return f && push(f) ? true : null;
  };
  // Seal and queue a file. Room for every frame it can take is held first, so frames pushed while
  // it is sealed cannot fill the queue. Resolves to its frame count, or to null if the session
  // ended meanwhile. Throws if there is no room or the Session refuses the file.
  // A Session with pull takes the file whole and gives its records one by one to the pacer: nothing is reserved, and the result is its count.
  const sendFile = async (name, mime, data, ttl, once, voice = false) => {
    if (dead) return null;
    busyCheck();
    if (s.pull) return run('send', () => s.sendFile(name, mime, data, ttl, once, voice));
    const held = queue.reserve(fileFrames(data.length));
    if (!held) throw new Error('a transfer is still going out. Send this file when it is done.');
    let frames;
    try { frames = await run('send', () => s.sendFile(name, mime, data, ttl, once)); } catch (e) { held.cancel(); throw e; }
    if (!frames) { held.cancel(); return null; }
    try { held.fill(frames); } catch { end('overflow'); return null; }
    return frames.length;
  };

  return {
    queue, send, sendFile,
    // The content of a read-once message, the first time only; null after the end.
    reveal: (id) => (dead ? null : s.reveal?.(id) ?? null),
    push: (frames) => push(frames),
    overflow: () => end('overflow'),
    leave: () => end('left'),
    get up() { return !dead && !!ws && ws.readyState === OPEN; },
    get cur() { return cur; },
    get socket() { return dead ? null : ws; }, // the socket in use (tests and diagnostics)
  };
}
