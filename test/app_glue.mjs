// The real connect() and renderMembers() of web/app.js, run in a vm with a fake DOM, fake media
// and a fake link, in chosen orders. Checks that the session's end owns what the page started:
// recording, tracks, timers and pending member updates. No device is touched.
// usage: node test/app_glue.mjs
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

let failed = 0;
const ok = (c, m) => { console.log(c ? 'ok    ' : 'FAIL  ', m); if (!c) failed = 1; };
let unhandled = 0;
process.on('unhandledRejection', (e) => { if (!unhandled++) console.log('FAIL   unhandled rejection:', e.message); failed = 1; });
const tick = () => new Promise((r) => setImmediate(r));

// APP_JS: another app.js to check (test/app_glue_mutants.mjs uses it).
const source = readFileSync(process.env.APP_JS ?? new URL('../web/app.js', import.meta.url), 'utf8');
// From `from` to the first match of `to` after it. The patterns accept esbuild's reformatting too,
// so the same checks run on the portable bundle (test/portable.mjs).
const slice = (from, to) => {
  const a = source.indexOf(from);
  const m = a < 0 ? null : to.exec(source.slice(a));
  if (!m) throw new Error(`app.js no longer has ${from} ... ${to}: update this test`);
  return source.slice(a, a + m.index);
};
const code = slice('async function renderMembers(', /\n\$\((['"])enter\1\)/) + slice('function connect(s) {', /\n\(PORTABLE \?/);

// One page with a session. getUserMedia and safetyEmoji wait until the test settles them.
// fail: { construct, start } makes the recorder throw there; fail.silentStop: stop() fires no event; emoji: 'reject' makes safetyEmoji reject.
// blob: 'hold' makes Blob.arrayBuffer() wait until the test settles it (blobs).
function page({ fail = {}, emoji = 'hold', blob = 'now' } = {}) {
  let wiped = 0, navigated = 0, wipedBeforeNavigation = null;
  const lines = [];
  const invite = { nodes: [], secret: new Uint8Array([1, 2, 3]) };
  const elements = new Map(), timers = new Map(), recorders = [], tracks = [], wanted = [], emojis = [], blobs = [];
  class HeldBlob { arrayBuffer() { return new Promise((res) => blobs.push(() => res(new ArrayBuffer(1)))); } }
  let seq = 0, ui = null, mediaCalls = 0;
  const net = { up: true, cur: 0, files: 0, leave() { net.up = false; ui?.ended('left'); }, async send() { return true; }, async sendFile() { if (net.hold) return new Promise((res, rej) => net.hold.push({ res, rej })); if (!net.up) return null; net.files++; return 1; } };
  const element = () => ({
    value: '', textContent: '', hidden: false, disabled: false,
    classList: { toggle() {}, remove() {}, add() {} }, style: { setProperty() {} },
    append() {}, replaceChildren() {}, replaceWith() {}, addEventListener() {}, setAttribute() {}, focus() {}, click() {},
  });
  const $ = (id) => { if (!elements.has(id)) elements.set(id, element()); return elements.get(id); };
  class Recorder {
    static isTypeSupported() { return true; }
    constructor(stream) {
      if (fail.construct) throw new Error('NotSupportedError');
      this.state = 'inactive'; this.mimeType = 'audio/webm'; this.stream = stream; recorders.push(this);
    }
    start() { if (fail.start) throw new Error('InvalidStateError'); this.state = 'recording'; }
    // As in browsers: stop() fires dataavailable and then stop, asynchronously.
    stop() {
      if (this.state === 'inactive') return;
      this.state = 'inactive';
      if (!fail.silentStop) queueMicrotask(() => { this.ondataavailable?.({ data: new Blob(['x']) }); this.onstop?.(); });
    }
  }
  const stream = () => { const t = { stopped: false, stop() { t.stopped = true; } }; tracks.push(t); return { getTracks: () => [t] }; };
  const ctx = vm.createContext({
    $, home: 'http://localhost', invite, PORTABLE: false,
    EMOJI: [], MAX_FILE: 5 * 1024 * 1024, MAX_TEXT: 2000, MAX_VOICE_S: 60, PACE_MS: 50,
    unit: () => 0.5, coverClock: () => () => 100,
    el: () => element(), hue: () => 0, human: String, line: (...a) => { lines.push(a); }, media: () => [[], () => {}], vanish() {}, sealed() {},
    addEventListener() {}, wipeSession() { wiped++; }, location: { replace() { navigated++; wipedBeforeNavigation = wiped > 0; }, href: '', pathname: '/' }, document: { body: element() },
    session: {
      nick: 'me', fp: '0000', peers: new Map(),
      safetyEmoji: () => (emoji === 'reject' ? Promise.reject(new Error('safetyEmoji failed')) : new Promise((res) => emojis.push(res))),
      safetyCode: async () => 'CODE',
    },
    navigator: { mediaDevices: { getUserMedia: () => { mediaCalls++; return new Promise((res, rej) => wanted.push({ grant: () => res(stream()), deny: () => rej(new Error('denied')) })); } } },
    window: { MediaRecorder: Recorder }, MediaRecorder: Recorder,
    setInterval: (fn) => { timers.set(++seq, fn); return seq; },
    setTimeout: (fn) => { timers.set(++seq, fn); return seq; },
    clearInterval: (id) => timers.delete(id), clearTimeout: (id) => timers.delete(id),
    link(s, options) { ui = options.ui; return net; },
    TextEncoder, Uint8Array, Blob: blob === 'hold' ? HeldBlob : Blob, Date, Promise, queueMicrotask,
  });
  vm.runInContext(`${code}\nconnect(session);`, ctx);
  return {
    get wiped() { return wiped; }, get navigated() { return navigated; }, get wipedBeforeNavigation() { return wipedBeforeNavigation; },
    invite, lines, $, timers, recorders, tracks, wanted, emojis, blobs, net, get mediaCalls() { return mediaCalls; },
    ready: () => ui.ready(), refresh: () => ui.refresh(), show: (ev) => ui.show(ev), end: (why = 'lost') => { net.up = false; ui.ended(why); },
  };
}
const live = (p) => p.recorders.filter((r) => r.state !== 'inactive').length;
const running = (p) => p.tracks.filter((t) => !t.stopped).length;

// The end stops a recording in progress: recorder, tracks and its timers, at once (not on the
// recorder's later stop event, which a failing recorder may never fire). Nothing is sent.
for (const silentStop of [false, true]) {
  const p = page({ fail: { silentStop } });
  const click = p.$('mic').onclick();
  p.wanted[0].grant();
  await click;
  const recording = live(p) === 1 && p.timers.size === 2;
  p.end();
  const now = { tracks: running(p), timers: p.timers.size };
  for (let i = 0; i < 5; i++) await tick();
  ok(recording && now.tracks === 0 && now.timers === 0 && live(p) === 0 && running(p) === 0 && p.timers.size === 0 && p.net.files === 0,
    `media: the end stops a recording at once${silentStop ? ', even if the recorder never fires stop' : ''} (at the end: tracks ${now.tracks}, timers ${now.timers}; later: recording ${live(p)}, tracks ${running(p)}, files sent ${p.net.files})`);
}
// Microphone permission granted after the end: the stream is released at once, no recorder.
{
  const p = page();
  const click = p.$('mic').onclick();
  p.end();
  p.wanted[0].grant();
  await click;
  for (let i = 0; i < 5; i++) await tick();
  ok(p.recorders.length === 0 && running(p) === 0 && p.timers.size === 0,
    `media: permission granted after the end is released (recorders ${p.recorders.length}, tracks running ${running(p)}, timers ${p.timers.size})`);
}
// A click after the end asks for nothing.
{
  const p = page();
  const click = p.$('mic').onclick; // a handler an event already holds when the session ends
  p.end();
  click(); // not awaited: before the fix it waits for a permission never given
  await tick();
  ok(p.mediaCalls === 0, `media: a click after the end does not ask for the microphone (${p.mediaCalls} asks)`);
}
// A second click while permission is pending does not open a second stream.
{
  const p = page();
  const a = p.$('mic').onclick(), b = p.$('mic').onclick();
  for (const w of p.wanted) w.grant();
  await Promise.all([a, b]);
  const n = p.mediaCalls;
  p.end();
  for (let i = 0; i < 5; i++) await tick();
  ok(n === 1 && running(p) === 0, `media: a second click while permission is pending asks once (${n} asks, tracks running ${running(p)})`);
}
// A recording stopped by the user still sends; the end afterwards changes nothing.
{
  const p = page();
  const click = p.$('mic').onclick();
  p.wanted[0].grant();
  await click;
  await p.$('mic').onclick(); // stop
  for (let i = 0; i < 5; i++) await tick();
  ok(p.net.files === 1 && running(p) === 0 && p.timers.size === 0, `media: a recording stopped by the user is sent (${p.net.files} files)`);
}
// Stopped by the user, then the session ends while the audio is still being read: nothing is
// sent. Too dependent on timing to reproduce by hand, so it is held here.
{
  const p = page({ blob: 'hold' });
  const click = p.$('mic').onclick();
  p.wanted[0].grant();
  await click;
  await p.$('mic').onclick(); // stop
  for (let i = 0; i < 5; i++) await tick();
  const reading = p.blobs.length === 1 && running(p) === 0;
  p.end();
  p.blobs.forEach((res) => res());
  for (let i = 0; i < 5; i++) await tick();
  ok(reading && p.net.files === 0, `media: a recording stopped just before the end is not sent (reading at the end ${reading}, files sent ${p.net.files})`);
}
// A member update still waiting when the session ends never writes over "session over".
{
  const p = page();
  p.ready();
  p.end();
  const over = p.$('status').textContent;
  p.emojis.forEach((res) => res('EMOJI'));
  for (let i = 0; i < 5; i++) await tick();
  ok(over === 'box opened · session over' && p.$('status').textContent === over && p.$('sas-emoji').textContent === '',
    `members: an update pending at the end does not repaint (status "${p.$('status').textContent}")`);
}
// Of two member updates, the older one finishing last does not overwrite the newer one.
{
  const p = page();
  p.ready();
  p.refresh();
  p.emojis[1]('NEW');
  for (let i = 0; i < 5; i++) await tick();
  p.emojis[0]('OLD');
  for (let i = 0; i < 5; i++) await tick();
  ok(p.$('sas-emoji').textContent === 'NEW', `members: a stale update does not overwrite a newer one ("${p.$('sas-emoji').textContent}")`);
}

// The recorder fails to build, or to start, after permission was given: the stream is released at
// once, no timer stays, and the session's end has nothing left to stop.
for (const where of ['construct', 'start']) {
  const p = page({ fail: { [where]: true } });
  const click = p.$('mic').onclick();
  p.wanted[0].grant();
  let threw = false;
  try { await click; } catch { threw = true; }
  for (let i = 0; i < 5; i++) await tick();
  const before = { tracks: running(p), timers: p.timers.size };
  p.end();
  for (let i = 0; i < 5; i++) await tick();
  ok(before.tracks === 0 && before.timers === 0 && running(p) === 0 && p.timers.size === 0 && !threw,
    `media: a recorder that fails to ${where} releases the stream at once (tracks ${before.tracks}, timers ${before.timers}, threw ${threw})`);
}

// UI callbacks hand their promise to link.js, which ends the session if it rejects: the glue must
// return it, from ready, refresh and show (join and leave events).
for (const [name, callIt] of [['ready', (p) => p.ready()], ['refresh', (p) => p.refresh()], ['show join', (p) => p.show([{ type: 'join', nick: 'x', fp: '00' }])], ['show leave', (p) => p.show([{ type: 'leave', nick: 'x', fp: '00' }])]]) {
  const p = page({ emoji: 'reject' });
  const r = callIt(p);
  const rejected = r && typeof r.then === 'function' ? await r.then(() => false, () => true) : false;
  ok(rejected, `members: ${name} returns the update's promise, so its rejection reaches link.js (${r && typeof r.then === 'function' ? 'promise' : 'no promise'})`);
}

// Every ending releases what the page showed, before any navigation: not only leaving.
for (const reason of ['left', 'lost', 'error', 'overflow']) {
  const p = page();
  p.$('text').value = 'an unsent draft';
  p.$('sas').textContent = 'CODE';
  p.$('qr').hidden = false;
  p.$('qr').width = 300;
  p.end(reason);
  ok(p.wiped === 1, `exit (${reason}): the session's content is wiped once (${p.wiped})`);
  ok(p.$('text').value === '' && p.$('text').disabled && p.$('qr').hidden && p.$('qr').width === 0 && p.$('sas').textContent === '' && p.invite.secret.every((b) => b === 0),
    `exit (${reason}): draft, invite QR, safety code and the invite secret are cleared (draft "${p.$('text').value}", qr ${p.$('qr').width}, secret ${[...p.invite.secret]})`);
  ok(p.$('copy').onclick === null && p.$('qr-btn').onclick === null && p.$('attach').onclick === null && p.$('file').onchange === null && p.$('mic').onclick === null,
    `exit (${reason}): the invite, file and microphone controls no longer act`);
}
{
  const q = page();
  q.$('leave').onclick();
  ok(q.navigated === 1 && q.wipedBeforeNavigation === true, `exit: the wipe happens before the page navigates (wiped first: ${q.wipedBeforeNavigation})`);
}

// Callbacks that resume after the end write nothing to the page and drop the data they carry.
{
  const p = page();
  const change = p.$('file').onchange; // a handler an event already holds when the session ends
  let readFile;
  const held = new Promise((res) => { readFile = res; });
  const run = change({ target: { value: 'x', files: [{ name: 'CANARY-FILE-NAME', type: '', arrayBuffer: () => held }] } });
  p.end('lost');
  const before = p.lines.length;
  const big = new Uint8Array(5 * 1024 * 1024 + 1).fill(1); // over the limit: the size warning would name it
  readFile(big.buffer);
  await run;
  ok(!p.lines.slice(before).some((l) => l.join(' ').includes('CANARY-FILE-NAME')) && big[0] === 0 && big[big.length - 1] === 0, `late: a file read finishing after the end writes nothing to the page and is zeroed (${p.lines.slice(before).map((l) => l.join(' ')).join(' | ')}; first byte ${big[0]})`);
}
{
  const p = page();
  const change = p.$('file').onchange;
  let readFile;
  const held = new Promise((res) => { readFile = res; });
  const bytes = new Uint8Array([7, 8, 9]);
  const run = change({ target: { value: 'x', files: [{ name: 'late.bin', type: '', arrayBuffer: () => held }] } });
  p.end('lost');
  readFile(bytes.buffer);
  await run;
  ok(bytes.every((b) => b === 0) && p.net.files === 0, `late: a file read finishing after the end is zeroed and not sent (bytes ${[...bytes]}, sent ${p.net.files})`);
}
{
  // A send that fails after the end names nothing on the page.
  const p = page();
  p.net.hold = [];
  const run = p.$('file').onchange({ target: { value: 'x', files: [{ name: 'late-send.bin', type: '', arrayBuffer: async () => new Uint8Array([1, 2]).buffer }] } });
  for (let i = 0; i < 5 && p.net.hold.length === 0; i++) await tick();
  p.end('lost');
  const before = p.lines.length;
  p.net.hold[0].rej(new Error('CANARY-LATE-ERR'));
  await run;
  // The session ending while the file is sealed: the send resolves to null and the bytes are zeroed.
  const q = page();
  q.net.hold = [];
  const kept = new Uint8Array([4, 5, 6]);
  const runQ = q.$('file').onchange({ target: { value: 'x', files: [{ name: 'k.bin', type: '', arrayBuffer: async () => kept.buffer }] } });
  for (let i = 0; i < 5 && q.net.hold.length === 0; i++) await tick();
  q.end('lost');
  q.net.hold[0].res(null);
  await runQ;
  ok(kept.every((b) => b === 0), `late: a file whose send ends with the session is zeroed (bytes ${[...kept]})`);
  ok(p.net.hold.length === 1 && !p.lines.slice(before).some((l) => l.join(' ').includes('CANARY-LATE-ERR')), `late: a send that fails after the end writes nothing to the page (${p.lines.slice(before).map((l) => l.join(' ')).join(' | ')})`);
}
{
  const p = page();
  const click = p.$('mic').onclick;
  const asked = click();
  p.end('lost');
  const before = p.lines.length;
  p.wanted[0].deny();
  await asked;
  ok(p.lines.length === before, `late: a microphone refusal after the end writes nothing to the page (${p.lines.slice(before).map((l) => l.join(' ')).join(' | ')})`);
}

// What the page shows from a session, run with a small fake DOM: no blob URL, payload, timer or
// reveal callback outlives wipeSession(), whatever state the item is in, and callbacks that still
// fire afterwards put nothing back.
function shown() {
  const urls = new Set(), timers = new Map();
  let seq = 0;
  class Node {
    constructor(tag) { this.tag = tag; this.children = []; this.className = ''; this.attrs = {}; this.removed = false; this.style = { setProperty() {} }; this.classList = { add() {}, remove() {} }; }
    get firstChild() { return this.children[0]; }
    append(...c) { this.children.push(...c); }
    replaceChildren(...c) { this.children = c; }
    replaceWith() {}
    remove() { this.removed = true; }
    removeAttribute(n) { delete this.attrs[n]; if (n === 'src') this.src = ''; }
    pause() { this.paused = true; }
    load() {}
  }
  const log = new Node('ol');
  const ctx = vm.createContext({
    IMAGES: new Set(['image/png']), AUDIO: new Set(['audio/webm']), OPEN_FOR_S: 20, Blob, Uint8Array, Math, parseInt, String, Number,
    URL: { createObjectURL: () => { const u = `blob:${seq++}`; urls.add(u); return u; }, revokeObjectURL: (u) => { urls.delete(u); } },
    document: { createElement: (t) => new Node(t) },
    $: () => log,
    setTimeout: (fn) => { timers.set(++seq, fn); return seq; }, setInterval: (fn) => { timers.set(++seq, fn); return seq; },
    clearTimeout: (id) => timers.delete(id), clearInterval: (id) => timers.delete(id),
  });
  vm.runInContext(`${slice('hue = ', /\nasync function renderMembers\(/)}\nObject.assign(globalThis, { line, vanish, sealed, media, wipeSession, expiring });`, ctx);
  const find = (n, cls) => (n.className === cls ? n : (n.children ?? []).map((c) => (typeof c === 'object' ? find(c, cls) : null)).find(Boolean) ?? null);
  return { ctx, urls, timers, log, find };
}
{
  // An unopened sealed file: its bytes are zeroed and its open callback is dead.
  const t = shown();
  const data = new Uint8Array([11, 22, 33]);
  const li = t.ctx.sealed('n', 'ab12', () => t.ctx.media('f.bin', 'application/octet-stream', data), 0, () => data.fill(0));
  const open = t.find(li, 'seal');
  const callback = open.onclick;
  t.ctx.wipeSession();
  let threw = false;
  try { callback?.(); } catch { threw = true; }
  ok(data.every((b) => b === 0) && t.urls.size === 0 && !threw && open.onclick === null && t.log.children.length === 0,
    `exit: an unopened sealed file is zeroed and cannot be opened after the end (bytes ${[...data]}, blobs ${t.urls.size}, callback ${open.onclick}, threw ${threw})`);
}
{
  // An unopened sealed item with a ttl has no timer: its deadline starts at the reveal. Its node is emptied at the end.
  const t = shown();
  const li = t.ctx.sealed('n', 'ab12', () => [[], () => {}], 60, null, 'x/1/0');
  const before = t.timers.size;
  t.ctx.wipeSession();
  ok(before === 0 && t.timers.size === 0 && li.children.length === 0, `exit: an unopened sealed item holds no timer and its node is emptied (timers ${before} -> ${t.timers.size}, children ${li.children.length})`);
}
{
  // An ordinary message with a lifetime keeps no timer and no plaintext.
  const t = shown();
  const li = t.ctx.line('msg', 'n', 'ab12', 'a plaintext canary');
  t.ctx.vanish(li, 30);
  const before = t.timers.size;
  t.ctx.wipeSession();
  ok(before === 1 && t.timers.size === 0 && li.children.length === 0, `exit: a message's lifetime timer is cancelled and the detached node holds no text (timers ${before} -> ${t.timers.size}, children ${li.children.length})`);
}
{
  // An opened sealed file: countdown, auto-close timer, blob and bytes.
  const t = shown();
  const data = new Uint8Array([5, 6, 7]);
  const li = t.ctx.sealed('n', 'ab12', () => t.ctx.media('f.png', 'image/png', data), 0, () => data.fill(0), 'x/1/1');
  t.find(li, 'seal').onclick();
  const open = t.urls.size === 1 && t.timers.size === 1;
  const pending = [...t.timers.values()];
  t.ctx.wipeSession();
  for (const fn of pending) try { fn(); } catch { /* a stale callback may do nothing */ }
  ok(open && t.timers.size === 0 && t.urls.size === 0 && data.every((b) => b === 0), `exit: an opened sealed file's timers, blob and bytes go, and stale timer callbacks add nothing (blobs ${t.urls.size}, timers ${t.timers.size})`);
}
{
  // The client's expire: a received timed file leaves the log with its blob and bytes; an opened sealed file collapses; one refused by the
  // client (a second open, or after the end) shows nothing. No timer decides either.
  const t = shown();
  const data = new Uint8Array([1, 2, 3]);
  const [parts, cleanup] = t.ctx.media('t.png', 'image/png', data);
  const li = t.ctx.line('msg', 'n', 'ab12', ...parts);
  t.ctx.vanish(li, 30, cleanup, 'x/1/2');
  const timed = t.timers.size === 0 && t.urls.size === 1;
  t.ctx.expiring.get('x/1/2')();
  ok(timed && li.removed && t.urls.size === 0 && data.every((b) => b === 0) && !t.ctx.expiring.has('x/1/2'),
    `expire: a timed file goes on the client's word, with its blob and bytes (no timer ${timed}, blobs ${t.urls.size})`);
  const sd = new Uint8Array([4, 5]);
  const s = t.ctx.sealed('n', 'ab12', () => t.ctx.media('s.png', 'image/png', sd), 5, null, 'x/1/3');
  t.find(s, 'seal').onclick();
  const shownOpen = t.urls.size === 1 && t.ctx.expiring.has('x/1/3');
  t.ctx.expiring.get('x/1/3')();
  ok(shownOpen && t.urls.size === 0 && sd.every((b) => b === 0) && t.timers.size === 0 && t.find(s, 'gone'), 'expire: an opened sealed file collapses on the client\'s word, blob and bytes gone');
  const r = t.ctx.sealed('n', 'ab12', () => null, 0, null, 'x/1/4');
  let threw = null;
  try { t.find(r, 'seal').onclick(); } catch (e) { threw = e; }
  ok(!threw && t.urls.size === 0 && t.timers.size === 0 && !t.ctx.expiring.has('x/1/4') && t.find(r, 'seal'),
    `reveal refused by the client: nothing opens, no timer${threw ? ` (threw: ${threw.message})` : ''}`);
}
{
  // A received file with no lifetime stays until the end, then its blob and bytes go.
  const t = shown();
  const data = new Uint8Array([8, 9]);
  const [parts] = t.ctx.media('f.bin', 'application/octet-stream', data);
  t.ctx.line('msg', 'n', 'ab12', ...parts);
  t.ctx.wipeSession();
  ok(t.urls.size === 0 && data.every((b) => b === 0) && t.log.children.length === 0, `exit: a file shown without a lifetime is released at the end (blobs ${t.urls.size}, bytes ${[...data]})`);
}
{
  // An audio element stops and drops its source when the session ends.
  const t = shown();
  const [parts] = t.ctx.media('v.webm', 'audio/webm', new Uint8Array([1]));
  parts[0].attrs.src = 'blob:x'; parts[0].src = 'blob:x';
  t.ctx.wipeSession();
  ok(parts[0].paused === true && !parts[0].src, `exit: an audio element is paused and its source dropped (paused ${parts[0].paused}, src "${parts[0].src}")`);
}
{
  // A blob item released by its own timer is not released a second time by the end, and a payload
  // already gone does not keep a callback alive in the registry.
  const t = shown();
  const data = new Uint8Array([4]);
  const [, release] = t.ctx.media('f.bin', 'application/octet-stream', data);
  release();
  t.ctx.wipeSession();
  ok(t.urls.size === 0 && data[0] === 0, 'exit: releasing an item twice is harmless');
}

if (unhandled) console.log(`FAIL   ${unhandled} unhandled rejection(s) in all`);
process.exit(failed);
