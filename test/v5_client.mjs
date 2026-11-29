// The web client's v5 member (web/v5client.js) on an in-memory relay: a creator opens a room from a fresh link, a joiner enters with the link and
// the keyword, the creator lets it in, both read each other's messages, and the creator's Close ends the joiner. Every frame on the relay is a
// fixed-size outer frame; a frame from another room is dropped. Run: node test/v5_client.mjs
import { V5 } from '../web/v5client.js';
import * as c5 from '../web/v5codec.js';
import { link, MAX_BUFFERED } from '../web/link.js';

let failed = 0;
const ok = (c, m) => { console.log(c ? 'ok    ' : 'FAIL  ', m); if (!c) failed = 1; };

// Delivers every frame a client hands over to the other, in order, and collects the events.
async function pump(from, to, frames, evs) {
  for (const f of frames) {
    if (f.length !== c5.FRAME) ok(false, `a frame on the wire is ${c5.FRAME} bytes`);
    const r = await to.handle(f.buffer.slice(f.byteOffset, f.byteOffset + f.length));
    evs.push(...r.ev);
    if (r.out.length) await pump(to, from, r.out, evs === A.ev ? B.ev : A.ev);
  }
}
const A = { ev: [] }, B = { ev: [] };

const { client: creator, fragment } = await V5.create('wolf');
const invite = c5.parseInvite(fragment);
ok(invite && invite.keyword, 'the link parses and says a keyword is needed');
const joiner = await V5.join(invite, ' wolf ');
ok(joiner.route() === creator.route(), 'the same link and keyword give the same route');
const stranger = await V5.join(c5.parseInvite(fragment), 'other');
ok(stranger.route() !== creator.route(), 'another keyword gives another room');

await pump(joiner, creator, [await joiner.hello()], A.ev);
const knock = A.ev.find((e) => e.type === 'knock');
ok(knock && knock.fp === joiner.fp, 'the creator sees the join request with the joiner fingerprint');
const adm = await creator.admit(knock.id);
ok(adm.out.length === 5, 'the admission is approval, view, the join request, announcement and Keys');
await pump(creator, joiner, adm.out, B.ev);
ok(B.ev.some((e) => e.type === 'admitted'), 'the joiner is admitted');
ok(await creator.safetyEmoji() === await joiner.safetyEmoji() && await creator.safetyCode() === await joiner.safetyCode(), 'both read the same safety code');

await pump(creator, joiner, await creator.send('hello from the creator'), B.ev);
ok(B.ev.some((e) => e.type === 'msg' && e.text === 'hello from the creator' && e.fp === creator.fp), 'the joiner reads the creator');
await pump(joiner, creator, await joiner.send('hello back'), A.ev);
ok(A.ev.some((e) => e.type === 'msg' && e.text === 'hello back' && e.fp === joiner.fp), 'the creator reads the joiner');

// W12: a record is read only under its sender's frame key. The same record sealed under room_key, which every invitee holds, is dropped.
const rec = await creator.s.send(c5.hex(c5.textPayload(new TextEncoder().encode('under the room key'))), { mono: 1, wall: Math.floor(Date.now() / 1000) });
const underRoomKey = await c5.build('outer', { key: c5.hex(creator.roomKey), room_id: c5.hex(creator.roomId), nonce: '00'.repeat(12), inner: rec.frame, cls: '00' });
const rr = await joiner.handle(underRoomKey.buffer);
ok(!rr.ev.some((e) => e.type === 'msg'), 'a record sealed under room_key is dropped');

const other = await V5.create('');
const forged = await other.client.send('elsewhere');
const r = await joiner.handle(forged[0].buffer);
ok(r.ev.length === 1 && /^in drop/.test(r.ev[0].what) && r.out.length === 0, 'a frame of another room is dropped, with a trace only');

ok(await creator.close() === 'accept' && creator.byeFrame?.length === c5.FRAME, 'the creator closes and holds the sealed Close');
const end = await joiner.handle(creator.byeFrame.buffer);
ok(end.ev.some((e) => e.type === 'end' && e.reason === 'closed'), 'the Close ends the joiner');
// A joiner that writes as soon as it is admitted, before the creator's announcement reaches it: the record waits, and goes out after the Keys the
// joiner seals to the creator on that announcement, so the creator reads it.
{
  const { client: c, fragment: f } = await V5.create('');
  const j = await V5.join(c5.parseInvite(f), '');
  const knock = (await c.handle((await j.hello()).buffer)).ev.find((e) => e.type === 'knock');
  const [appr, view, , ann, key] = (await c.admit(knock.id)).out;
  for (const fr of [appr, view]) await j.handle(fr.buffer);
  const early = await j.send('right after the admission');
  ok(early.length === 0, 'a record before the keys of every member waits');
  const onAnn = await j.handle(ann.buffer);
  const onKey = await j.handle(key.buffer);
  const after = [...onAnn.out, ...onKey.out];
  ok(after.length === 2, 'the announcement releases the Keys for the creator, then the waiting record');
  ok(onAnn.ev.some((e) => e.type === 'diag' && e.what === 'held ready'), 'the release reports that the keys were ready');
  const traced = [...onAnn.ev, ...onKey.ev, ...(await j.tick()).ev].filter((e) => e.type === 'trace').map((e) => e.what.replace(/ t=\d+$/, ''));
  ok(traced.includes('held texts=1') && traced.includes('out rec g=1 n=0') && traced.includes('in type=2 accept'), `the traces show the text held, the record out and the frame in (${traced.join('; ')})`);
  const evs = [];
  for (const fr of after) evs.push(...(await c.handle(fr.buffer)).ev);
  ok(evs.some((e) => e.type === 'msg' && e.text === 'right after the admission'), 'the creator reads the record sent before the keys');

  // A member whose keys never arrive: after 15 s of the monotonic clock the waiting text goes out anyway.
  const j2 = await V5.join(c5.parseInvite(f), '');
  const k2 = (await c.handle((await j2.hello()).buffer)).ev.find((e) => e.type === 'knock');
  const [a2, v2] = (await c.admit(k2.id)).out;
  for (const fr of [a2, v2]) await j2.handle(fr.buffer);
  ok((await j2.send('nobody holds my keys')).length === 0 && (await j2.tick()).out.length === 0, 'the text waits while a key is missing');
  const real = performance.now;
  try {
    performance.now = () => real.call(performance) + 14000;
    const at14 = (await j2.tick()).out.length;
    performance.now = () => real.call(performance) + 16000;
    const at16 = await j2.tick();
    ok(at14 === 0 && at16.out.length === 1, 'after 15 s the waiting text goes out without the missing keys');
    ok(at16.ev.some((e) => e.type === 'diag' && e.what === 'held timeout'), 'the release reports the timeout');
    // Past the lease deadline on the monotonic clock only: the expiry is traced with both readings, the accepted send and the deadline.
    performance.now = () => real.call(performance) + 3600000;
    const late = await j2.tick();
    const line = late.ev.find((e) => e.type === 'trace' && e.what.startsWith('expired '))?.what ?? '';
    const field = (k) => Number(line.match(new RegExp(` ${k}=(-?\\d+)`))?.[1]);
    const [mono, wall, sentMono, sentWall, deadline] = ['mono', 'wall', 'sent_mono', 'sent_wall', 'deadline'].map(field);
    ok(late.ev.some((e) => e.type === 'end' && e.reason === 'expired'), 'the member ends at its deadline');
    ok(sentMono < deadline && deadline <= mono && sentWall <= wall && wall - sentWall < mono - sentMono, `the expiry is traced with its clocks (${line})`);
  } finally { performance.now = real; }
}

// Three members through a relay that forwards every frame to every other client, in order of sending, as the real relay does: the forwarded join
// request of a newcomer reaches the member before the view that admits it. After the admission all three read each other with no frame delivered
// twice. Then the creator removes one: the other two go on, the removed one ends, and the records of the new generation stay closed to it.
{
  const relay = { clients: [], log: [], hold: new Set() };
  // Delivers until the queue is empty; frames to a held client are kept aside. Events per client go to its `ev` list.
  const run = async (from, frames) => {
    const q = frames.map((f) => [from, f]);
    while (q.length) {
      const [src, f] = q.shift();
      for (const c of relay.clients) {
        if (c === src) continue;
        if (relay.hold.has(c)) { c.held.push(f); continue; }
        const r = await c.v.handle(f.buffer.slice(f.byteOffset, f.byteOffset + f.length));
        c.ev.push(...r.ev);
        for (const o of r.out) q.push([c, o]);
      }
    }
  };
  const client = (v) => { const c = { v, ev: [], held: [] }; relay.clients.push(c); return c; };
  const { client: cv, fragment: frag3 } = await V5.create('');
  const C = client(cv);
  const enter = async () => {
    const c = client(await V5.join(c5.parseInvite(frag3), ''));
    await run(c, [await c.v.hello()]);
    const k = C.ev.filter((e) => e.type === 'knock').at(-1);
    const adm = await C.v.admit(k.id);
    C.ev.push(...adm.ev);
    await run(C, adm.out);
    return c;
  };
  const A = await enter();
  const B = await enter();
  ok(A.ev.filter((e) => e.type === 'join').length === 2 && B.ev.some((e) => e.type === 'admitted'), 'three members: a sees c and b, b is admitted');
  const said = async (who, text) => run(who, await who.v.send(text));
  const reads = (who, text) => who.ev.some((e) => e.type === 'msg' && e.text === text);
  await said(C, 'c to all'); await said(A, 'a to all'); await said(B, 'b to all');
  ok(reads(A, 'c to all') && reads(B, 'c to all') && reads(C, 'a to all') && reads(B, 'a to all') && reads(C, 'b to all') && reads(A, 'b to all'),
    'all three read each other with no frame delivered again');
  ok(await A.v.safetyCode() === await B.v.safetyCode() && await B.v.safetyCode() === await C.v.safetyCode(), 'all three read the same safety code');

  // A record of a before the removal, held back from c until after it: c drops it, as a record of an earlier view.
  relay.hold.add(C);
  const lateA = await A.v.send('a before the removal');
  relay.hold.delete(C);
  // B misses the removal: it keeps receiving, but no record of the new generation opens for it.
  relay.hold.add(B);
  const idB = [...C.v.peers].find(([, p]) => p.fp === B.v.fp)[0];
  const rm = await C.v.remove(idB);
  C.ev.push(...rm.ev);
  ok(rm.out.length === 2 && rm.ev.some((e) => e.type === 'leave' && e.fp === B.v.fp), 'the creator removes b: a new view and the Keys for a');
  await run(C, rm.out);
  ok(A.ev.some((e) => e.type === 'leave' && e.fp === B.v.fp), 'a sees b leave');
  for (const f of lateA) await run(A, [f]);
  ok(!reads(C, 'a before the removal'), 'a record of the earlier view that reaches c after the rotation is dropped');
  await said(C, 'c after the removal'); await said(A, 'a after the removal');
  ok(reads(A, 'c after the removal') && reads(C, 'a after the removal'), 'the two left read each other');
  const missed = B.held.filter((f) => f !== B.held[0]);
  const seen = () => B.ev.filter((e) => e.type !== 'trace').length;
  const before = seen();
  for (const f of missed.slice(-2)) {
    const r = await B.v.handle(f.buffer.slice(f.byteOffset, f.byteOffset + f.length));
    B.ev.push(...r.ev);
  }
  ok(seen() === before && !reads(B, 'c after the removal') && !reads(B, 'a after the removal'), 'the records of the new generation do not open for b');
  const r = await B.v.handle(B.held[0].buffer.slice(B.held[0].byteOffset, B.held[0].byteOffset + B.held[0].length));
  ok(r.ev.some((e) => e.type === 'end' && e.reason === 'removed'), 'b ends when the new view reaches it');
}

// Keys sealed under a view since superseded are dropped from the send queue: every sender seals its chain again under the view it adopts, to
// every member whose keys it holds, the creator included when it admits. Two admissions back to back, with every Keys frame of the first one
// still queued when the second view is adopted: those are purged and never reach a socket, and the two newcomers, the members already inside and
// one left behind (the creator's frames reach it only at the end, after everyone else's Keys of the second view) all read each other's first text.
{
  const { Outbox } = await import('../web/boxcrypto.js');
  const all = [], behind = new Set();
  const client = (v) => { const c = { v, ev: [], q: new Outbox(), late: [], purged: 0, staleSent: 0 }; all.push(c); return c; };
  const deliver = async (c, f) => {
    const r = await c.v.handle(f.buffer.slice(f.byteOffset, f.byteOffset + f.length));
    c.ev.push(...r.ev);
    c.purged += c.v.purge(c.q);
    c.q.push(r.out);
  };
  // Hands c's queue to the socket, frame by frame, as the pacer does: each frame is checked at the hand-over, then goes to every other client.
  const drain = async (c) => {
    while (c.q.length) {
      const f = c.q.shift();
      if (c.v.stale(f)) c.staleSent += c.v.sendable(f) ? 1 : 0;
      else if (!c.v.sendable(f)) continue;
      for (const o of all) {
        if (o === c) continue;
        if (behind.has(o) && c === Cr) o.late.push(f);
        else await deliver(o, f);
      }
    }
  };
  const drainAll = async () => { while (all.some((c) => c.q.length)) for (const c of all) await drain(c); };
  const { client: cv, fragment } = await V5.create('');
  const Cr = client(cv);
  const knockOf = (c) => Cr.ev.filter((e) => e.type === 'knock' && e.fp === c.v.fp).at(-1).id;
  const admit = async (c) => { const r = await Cr.v.admit(knockOf(c)); Cr.ev.push(...r.ev); Cr.q.push(r.out); Cr.purged += Cr.v.purge(Cr.q); };
  const enter = async () => {
    const c = client(await V5.join(c5.parseInvite(fragment), ''));
    c.q.push([await c.v.hello()]);
    await drain(c);
    await admit(c);
    await drainAll();
    return c;
  };
  const A = await enter();
  const L = await enter();
  const N1 = client(await V5.join(c5.parseInvite(fragment), '')), N2 = client(await V5.join(c5.parseInvite(fragment), ''));
  for (const c of [N1, N2]) { c.q.push([await c.v.hello()]); await drain(c); }
  behind.add(L);
  await admit(N1);
  const firstView = [...Array(Cr.q.length)].map(() => Cr.q.shift());
  Cr.q.push(firstView);
  await admit(N2);
  await drain(Cr);
  await drainAll();
  behind.delete(L);
  for (const f of L.late.splice(0)) await deliver(L, f);
  await drainAll();
  const members = [Cr, A, L, N1, N2];
  for (const c of members) { c.q.push(await c.v.send(`first from ${c.v.fp}`)); await drainAll(); }
  const reads = (c, o) => c.ev.some((e) => e.type === 'msg' && e.text === `first from ${o.v.fp}`);
  const missing = members.flatMap((c) => members.filter((o) => o !== c && !reads(c, o)).map((o) => `${members.indexOf(c)}<-${members.indexOf(o)}`));
  ok(Cr.purged > 0 && A.purged > 0, `superseded Keys: the creator's and a member's Keys of the first view are purged (${Cr.purged}, ${A.purged})`);
  ok(members.every((c) => c.staleSent === 0), 'superseded Keys: none reaches a socket');
  const stale = firstView.filter((f) => Cr.v.stale(f));
  ok(stale.length > 0 && stale.every((f) => !Cr.v.sendable(f)), `superseded Keys: one that escaped the purge is refused at the hand-over (${stale.length})`);
  ok(!missing.length, `superseded Keys: the newcomers, the members inside and the one behind read each other's first text (missing ${missing})`);
}

// Removal across two views, with the removed member as an insider: it keeps its keys, ignores its removal and is handed every frame the relay
// carried except the view that removes it. A member that has not adopted the removal still sends on the old generation, which the insider reads
// and the members that adopted the removal drop; from each sender's own adoption on, no frame opens under a key the insider held, no Keys item
// is addressed to it, and a later view that only adds a member changes nothing for it.
{
  const relay = { clients: [], hold: new Set() };
  const run = async (from, frames) => {
    const q = frames.map((f) => [from, f]);
    while (q.length) {
      const [src, f] = q.shift();
      for (const c of relay.clients) {
        if (c === src) continue;
        if (relay.hold.has(c)) { c.held.push(f); continue; }
        const r = await c.v.handle(f.buffer.slice(f.byteOffset, f.byteOffset + f.length));
        c.ev.push(...r.ev);
        for (const o of r.out) q.push([c, o]);
      }
    }
  };
  const client = (v) => { const c = { v, ev: [], held: [] }; relay.clients.push(c); return c; };
  const { client: cv, fragment } = await V5.create('');
  const Cr = client(cv);
  const enter = async () => {
    const c = client(await V5.join(c5.parseInvite(fragment), ''));
    await run(c, [await c.v.hello()]);
    const adm = await Cr.v.admit(Cr.ev.filter((e) => e.type === 'knock').at(-1).id);
    await run(Cr, adm.out);
    return c;
  };
  const A = await enter();
  const X = await enter();
  const say = async (who, text) => run(who, await who.v.send(text));
  const reads = (who, text) => who.ev.some((e) => e.type === 'msg' && e.text === text);
  // The generations of the records a member sent, from its traces.
  const gens = async (who) => { who.ev.push(...(await who.v.tick()).ev); return who.ev.filter((e) => e.type === 'trace' && e.what.startsWith('out rec g=')).map((e) => Number(e.what.split(' ')[2].slice(2))); };
  await say(A, 'a before'); await say(Cr, 'creator before');
  ok(reads(X, 'a before') && reads(X, 'creator before'), 'insider: x is a member and reads a and the creator');
  const [knownA, knownCr] = [(await gens(A)).length, (await gens(Cr)).length];
  const inv = c5.parseInvite(fragment);
  const { roomId, roomKey } = await c5.deriveRoom(inv.secret, inv.incarnation, '');
  const keys = [...X.v.s.chains.values()].map((ch) => ch.fk.slice());
  const xId = c5.hex(X.v.s.id);
  let opened = 0, toX = 0;
  // Every frame the relay held for the insider, except its removal view; what it sends back goes nowhere.
  const show = async (removal) => {
    for (const f of X.held.splice(0).filter((f) => f !== removal)) {
      for (const k of keys) if (await c5.openOuter(k, roomId, 1, f)) opened++;
      const inner = await c5.openOuter(roomKey, roomId, 0, f);
      try { toX += c5.parseKey(c5.unwrap(inner)).items.filter((i) => c5.hex(i.to) === xId).length; } catch { /* not a Keys frame */ }
      X.ev.push(...(await X.v.handle(f.buffer.slice(f.byteOffset, f.byteOffset + f.length))).ev);
    }
  };
  ok(keys.length === 2, 'insider: x holds the frame keys of the creator and of a');
  relay.hold.add(A); relay.hold.add(X);
  const rm = await Cr.v.remove([...Cr.v.peers].find(([, p]) => p.fp === X.v.fp)[0]);
  const removal = rm.out[0];
  await run(Cr, rm.out);
  await say(A, 'a behind');
  await show(removal);
  ok(reads(X, 'a behind') && opened === 1, 'insider: a has not adopted the removal, so its record is on the generation x holds');
  await say(Cr, 'creator after');
  await show(removal);
  ok(!reads(X, 'creator after'), 'insider: the creator adopted the removal when it signed it');
  // A record sealed before a's adoption and still in a's local queue when a adopts: it leaves afterwards on the old generation.
  const queued = await A.v.send('a queued');
  relay.hold.delete(A);
  for (const f of A.held.splice(0)) {
    const r = await A.v.handle(f.buffer.slice(f.byteOffset, f.byteOffset + f.length));
    A.ev.push(...r.ev);
    await run(A, r.out);
  }
  ok(!reads(Cr, 'a behind') && reads(A, 'creator after'), 'insider: the creator drops the record stamped with the view it left; a reads the new generation');
  await run(A, queued);
  await show(removal);
  ok(reads(X, 'a queued') && opened === 2 && !reads(Cr, 'a queued'), 'insider: the queue is not purged at the adoption, so a record sealed before it opens for x and the creator drops it');
  await say(A, 'a after');
  await show(removal);
  ok(reads(Cr, 'a after') && !reads(X, 'a after'), 'insider: after its own adoption a sends on a generation x never held');
  const D = await enter();
  await say(Cr, 'creator to d'); await say(A, 'a to d'); await say(D, 'd to all');
  await show(removal);
  ok(reads(D, 'creator to d') && reads(D, 'a to d') && reads(A, 'd to all') && reads(Cr, 'd to all'), 'insider: a view that only adds d, and all three read each other');
  ok(['creator to d', 'a to d', 'd to all'].every((t) => !reads(X, t)), 'insider: x reads nothing after the addition');
  ok(toX === 0 && opened === 2, `insider: no Keys item for x and no frame under its old keys after each sender's adoption (items ${toX}, opened ${opened})`);
  const [ga, gc] = [await gens(A), await gens(Cr)];
  const old = (g, n) => Math.max(0, ...g.slice(0, n));
  ok(ga.length > knownA + 2 && ga.slice(knownA + 2).every((g) => g > old(ga, knownA)) && gc.length > knownCr && gc.slice(knownCr).every((g) => g > old(gc, knownCr)),
    `insider: each sender sends on a new generation from its own adoption (a ${ga}, creator ${gc})`);
}

// The emission boundary in the browser: a runs behind the real link.js on a fake socket and clock. A record handed to the socket before a
// adopts the removal of x reaches x later and opens; one queued while the socket is full waits through the adoption and is never handed over
// once the socket drains, nor is a pad sealed and queued before it; the next record reaches the creator and not x.
{
  const flush = async () => { for (let i = 0; i < 30; i++) await new Promise((r) => setImmediate(r)); };
  let t = 0, seq = 0;
  const due = new Map();
  let w = null;
  const handed = [];
  const env = {
    now: () => t, rnd: () => 0, unit: () => 0.5,
    setTimeout: (fn, ms) => { due.set(++seq, { at: t + ms, fn }); return seq; },
    setInterval: (fn, ms) => { due.set(++seq, { at: t + ms, fn, every: ms }); return seq; },
    clearTimeout: (id) => { due.delete(id); },
    socket: () => {
      w = { readyState: 0, bufferedAmount: 0, close() { this.readyState = 3; } };
      w.send = (f) => { handed.push(f); };
      return w;
    },
  };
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
  const cs = [];
  const add = (v) => { const c = { v, ev: [] }; cs.push(c); return c; };
  const deliver = async (to, frames) => { for (const f of frames) to.ev.push(...(await to.v.handle(f.buffer.slice(f.byteOffset, f.byteOffset + f.length))).ev); };
  const { client: cv, fragment } = await V5.create('');
  const Cr = add(cv);
  const enter = async () => {
    const c = add(await V5.join(c5.parseInvite(fragment), ''));
    const q = [[c, [await c.v.hello()]]];
    while (q.length) {
      const [src, frames] = q.shift();
      for (const f of frames) for (const d of cs) if (d !== src) { const r = await d.v.handle(f.buffer.slice(f.byteOffset, f.byteOffset + f.length)); d.ev.push(...r.ev); if (r.out.length) q.push([d, r.out]); }
      if (src === c && Cr.ev.some((e) => e.type === 'knock' && e.fp === c.v.fp) && !c.ev.some((e) => e.type === 'admitted')) q.push([Cr, (await Cr.v.admit(Cr.ev.filter((e) => e.type === 'knock').at(-1).id)).out]);
    }
    return c;
  };
  const A = await enter();
  const X = await enter();
  const reads = (who, text) => who.ev.some((e) => e.type === 'msg' && e.text === text);
  const inv = c5.parseInvite(fragment);
  const { roomId } = await c5.deriveRoom(inv.secret, inv.incarnation, '');
  const oldKeys = [...X.v.s.chains.values()].map((ch) => ch.fk.slice());
  const net = link(A.v, { nodes: ['http://relay.test'], cover: true, crowd: false, gap: () => 100, ui: { show() {}, refresh() {}, ready() {}, ended() {} } }, env);
  await advance(0);
  w.readyState = 1; w.onopen?.({});
  await advance(200);
  await net.send('a early');
  await advance(200);
  // The next slot seals a pad, and the socket fills while it is sealed: the pad stays queued, sealed under the generation a is about to leave.
  let padQueued = null;
  const realPad = A.v.pad.bind(A.v);
  A.v.pad = async () => { const r = await realPad(); A.v.pad = realPad; padQueued = r.out[0]; w.bufferedAmount = MAX_BUFFERED; return r; };
  await advance(100);
  const early = handed.length;
  await net.send('a queued');
  await advance(200);
  const blocked = handed.length === early && net.queue.length === 2 && !!padQueued && !handed.includes(padQueued);
  const rm = await Cr.v.remove([...Cr.v.peers].find(([, p]) => p.fp === X.v.fp)[0]);
  const atRemoval = handed.length;
  for (const f of rm.out) w.onmessage({ data: f.buffer.slice(f.byteOffset, f.byteOffset + f.length) });
  await advance(100);
  w.bufferedAmount = 0;
  await advance(500);
  await net.send('a after');
  await advance(500);
  net.leave();
  let opened = 0;
  // Every slot without a record carries a pad: those before the adoption are on the old keys too, none after it.
  for (const f of handed.slice(atRemoval)) for (const k of oldKeys) if (await c5.openOuter(k, roomId, 1, f)) opened++;
  await deliver(Cr, handed);
  await deliver(X, handed);
  ok(blocked, 'browser queue: the pad and the record wait while the socket is full');
  ok(!handed.includes(padQueued), 'browser queue: a pad sealed and queued before the adoption is never handed over once the pacer goes on');
  ok(opened === 0 && reads(X, 'a early'), `browser queue: the record handed over before the adoption reaches x later and opens; nothing after the adoption is on the old keys (${opened})`);
  ok(!reads(X, 'a queued') && !reads(Cr, 'a queued'), 'browser queue: the record queued across the adoption is never handed to the socket');
  ok(reads(Cr, 'a after') && !reads(X, 'a after'), 'browser queue: the next record reaches the creator, not x');
}

// A lease request behind a backlog: a runs behind the real link.js on a fake socket and clock, and its Keys for two members admitted while
// its socket was full wait in its queue when the request is sealed. The request leaves at the next slot, the creator accepts it although
// those Keys have not reached anyone, its answer renews a's lease, and the Keys then leave in their order: both members read what a sends.
{
  const realPerf = performance.now;
  let dm = 0;
  performance.now = () => realPerf.call(performance) + dm * 1000;
  const flush = async () => { for (let i = 0; i < 30; i++) await new Promise((r) => setImmediate(r)); };
  let t = 0, seq = 0;
  const due = new Map();
  let w = null;
  const handed = [];
  const env = {
    now: () => t, rnd: () => 0, unit: () => 0.5,
    setTimeout: (fn, ms) => { due.set(++seq, { at: t + ms, fn }); return seq; },
    setInterval: (fn, ms) => { due.set(++seq, { at: t + ms, fn, every: ms }); return seq; },
    clearTimeout: (id) => { due.delete(id); },
    socket: () => {
      w = { readyState: 0, bufferedAmount: 0, close() { this.readyState = 3; } };
      w.send = (f) => { handed.push(f); };
      return w;
    },
  };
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
  const buf = (f) => f.buffer.slice(f.byteOffset, f.byteOffset + f.length);
  const cs = [];
  const add = (v) => { const c = { v, ev: [] }; cs.push(c); return c; };
  const deliver = async (to, frames) => { for (const f of frames) to.ev.push(...(await to.v.handle(buf(f))).ev); };
  const { client: cv, fragment } = await V5.create('');
  const Cr = add(cv);
  // A member enters; what would reach `behind` is kept for it instead, in order.
  const enter = async (behind = null, kept = []) => {
    const c = add(await V5.join(c5.parseInvite(fragment), ''));
    const q = [[c, [await c.v.hello()]]];
    while (q.length) {
      const [src, frames] = q.shift();
      for (const f of frames) for (const d of cs) if (d !== src) {
        if (d === behind) { kept.push(f); continue; }
        const r = await d.v.handle(buf(f)); d.ev.push(...r.ev); if (r.out.length) q.push([d, r.out]);
      }
      if (src === c && Cr.ev.some((e) => e.type === 'knock' && e.fp === c.v.fp) && !c.ev.some((e) => e.type === 'admitted')) q.push([Cr, (await Cr.v.admit(Cr.ev.filter((e) => e.type === 'knock').at(-1).id)).out]);
    }
    return c;
  };
  const reads = (who, text) => who.ev.some((e) => e.type === 'msg' && e.text === text);
  try {
    const A = await enter();
    const shown = [];
    const net = link(A.v, { nodes: ['http://relay.test'], cover: true, crowd: false, gap: () => 100, ui: { show(ev) { shown.push(...ev); }, refresh() {}, ready() {}, ended() {} } }, env);
    await advance(0);
    w.readyState = 1; w.onopen?.({});
    await advance(200);
    w.bufferedAmount = MAX_BUFFERED;
    const toA = [];
    const B = await enter(A, toA);
    const D = await enter(A, toA);
    for (const f of toA) w.onmessage({ data: buf(f) });
    await advance(100);
    const backlog = net.queue.length;
    dm += 60;
    await advance(1000);
    const asked = shown.some((e) => e.type === 'diag' && e.what === 'lease request') && net.queue.length > backlog;
    const before = handed.length;
    w.bufferedAmount = 0;
    await advance(100);
    const first = handed.slice(before);
    const atCreator = first.length === 1 ? await Cr.v.handle(buf(first[0])) : { ev: [], out: [] };
    const accepted = atCreator.ev.some((e) => e.type === 'trace' && e.what.startsWith(`in type=${c5.T.lreq} accept`)) && atCreator.out.length === 1;
    for (const f of atCreator.out) w.onmessage({ data: buf(f) });
    await advance(100 * (backlog + 2));
    const renewed = shown.some((e) => e.type === 'diag' && e.what === 'lease renewed');
    const rest = handed.slice(before + 1);
    await deliver(B, rest);
    await deliver(D, rest);
    await net.send('after the backlog');
    await advance(500);
    await deliver(B, handed.slice(before + 1 + rest.length));
    await deliver(D, handed.slice(before + 1 + rest.length));
    net.leave();
    ok(backlog >= 2 && asked, `lease priority: the request is sealed while a's Keys for two members wait in its queue (${backlog} waiting)`);
    ok(accepted, 'lease priority: the request leaves at the next slot and the creator accepts it before those Keys reach anyone');
    ok(renewed, "lease priority: the creator's answer renews a's lease");
    ok(reads(B, 'after the backlog') && reads(D, 'after the backlog'), 'lease priority: the Keys then leave in their order, and both members read what a sends');
  } finally { performance.now = realPerf; }
}

// Close, the lease and the clocks at the hand-over. A creator and one admitted joiner, with the joiner's clocks moved by hand: mono through
// performance.now, wall through Date.now. Premise on the local clocks: mono never goes back; a suspension stops mono and not wall; a jump moves
// wall alone. The lease counts the larger of the two, and a gap only wall saw (or wall gone back) leaves it unverified until a fresh request
// is answered within fresh_window.
{
  const realPerf = performance.now, realDate = Date.now;
  let dm = 0, dw = 0;
  performance.now = () => realPerf.call(performance) + dm * 1000;
  Date.now = () => realDate() + dw * 1000;
  const buf = (f) => f.buffer.slice(f.byteOffset, f.byteOffset + f.length);
  const pair = async () => {
    const { client: c, fragment } = await V5.create('');
    const j = await V5.join(c5.parseInvite(fragment), '');
    const k = (await c.handle(buf(await j.hello()))).ev.find((e) => e.type === 'knock');
    for (const f of (await c.admit(k.id)).out) for (const o of (await j.handle(buf(f))).out) await c.handle(buf(o));
    return { c, j };
  };
  // Every frame of `from`'s output to `to`, and back, once.
  const exchange = async (to, out) => { const back = []; for (const f of out) back.push(...(await to.handle(buf(f))).out); return back; };
  const monoNow = () => Math.floor(performance.now() / 1000);
  try {
    // After Close, nothing waiting goes out: the record and a lease request alike.
    let { c, j } = await pair();
    const waiting = await j.send('waiting');
    dm += 60;
    const requests = (await j.tick()).out;
    await c.close();
    const ended = (await j.handle(buf(c.byeFrame))).ev;
    ok(requests.length > 0 && ended.some((e) => e.type === 'end' && e.reason === 'closed') && [...waiting, ...requests].every((f) => !j.sendable(f)),
      'lease: after Close nothing waiting is handed over, records and lease requests alike');
    dm = 0;
    // Past the deadline on the clock, before any tick: nothing waiting goes out; the next tick ends the session.
    ({ c, j } = await pair());
    const late = await j.send('waiting');
    dm += 300;
    const refused = late.every((f) => !j.sendable(f));
    ok(refused && (await j.tick()).ev.some((e) => e.type === 'end' && e.reason === 'expired'), 'lease: past the deadline, before any tick, nothing is handed over, and the next tick ends it');
    dm = 0;
    // A suspension longer than the window: wall passed the deadline, mono did not. Before any tick, nothing waiting goes out.
    ({ c, j } = await pair());
    const slept = await j.send('waiting');
    dw += 300;
    ok(slept.every((f) => !j.sendable(f)), 'lease: past the deadline on the wall clock alone (a suspension), nothing waiting is handed over');
    dw = 0;
    // A suspension: wall moved on, mono did not. The lease is unverified and asks at once; the answer renews it from the fresh request's send.
    ({ c, j } = await pair());
    dm += 5; dw += 15;
    const woke = await j.tick();
    const sentAt = monoNow();
    const asked = woke.ev.some((e) => e.type === 'diag' && e.what === 'lease request') && woke.out.length > 0;
    const answers = await exchange(c, woke.out);
    dm += 3; dw += 3;
    const renewal = (await Promise.all(answers.map((f) => j.handle(buf(f))))).flatMap((r) => r.ev).find((e) => e.what === 'lease renewed');
    ok(asked && renewal && renewal.deadline === sentAt + 300,
      `lease: after a suspension a fresh request goes out at once, and its answer, 3 s later, sets the deadline from that send (${renewal?.deadline} for a send at ${sentAt})`);
    dw = 0;
    // The same, unanswered: past fresh_window the session ends, and what waits is not handed over.
    ({ c, j } = await pair());
    const pending = await j.send('waiting');
    dw += 10;
    const asked2 = (await j.tick()).out.length > 0;
    dm += 15; dw += 15;
    const end2 = (await j.tick()).ev.some((e) => e.type === 'end' && e.reason === 'expired');
    ok(asked2 && end2 && pending.every((f) => !j.sendable(f)), 'lease: unanswered within fresh_window after a suspension, the session ends and nothing waiting goes out');
    dm = 0; dw = 0;
    // A wall clock that goes back: unverified, a fresh request at once.
    ({ c, j } = await pair());
    dw -= 10;
    const back = await j.tick();
    ok(back.ev.some((e) => e.type === 'diag' && e.what === 'lease request') && back.out.length > 0, 'lease: a wall clock gone back leaves the lease unverified and asks at once');
    dw = 0;
    // Every call reads the clock first, so a request can leave with a pad or a frame handled: it is said there too.
    ({ c, j } = await pair());
    dw += 15;
    const withPad = await j.pad();
    ok(withPad.ev.some((e) => e.type === 'diag' && e.what === 'lease request') && withPad.out.length === 1, 'lease: a request that leaves with a pad is said with it (no pad goes out while the lease is unverified)');
    dw = 0;
    ({ c, j } = await pair());
    const cpad = (await c.pad()).out[0];
    dw += 15;
    const withFrame = await j.handle(buf(cpad));
    ok(withFrame.ev.some((e) => e.type === 'diag' && e.what === 'lease request') && withFrame.out.length > 0, 'lease: a request that leaves while a frame is handled is said with it');
  } finally { performance.now = realPerf; Date.now = realDate; }
}

// The browser pacer at the end: the joiner runs behind the real link.js on a fake socket and clock. A record waits while the socket is full;
// then Close arrives, or the lease deadline passes on the clock between two ticks. When the socket drains, the first slot of the pacer hands
// nothing over.
{
  const buf = (f) => f.buffer.slice(f.byteOffset, f.byteOffset + f.length);
  const realPerf = performance.now;
  let dm = 0;
  performance.now = () => realPerf.call(performance) + dm * 1000;
  const linked = async (j) => {
    const flush = async () => { for (let i = 0; i < 30; i++) await new Promise((r) => setImmediate(r)); };
    let t = 0, seq = 0, w = null;
    const due = new Map(), handed = [];
    const env = {
      now: () => t, rnd: () => 0, unit: () => 0.5,
      setTimeout: (fn, ms) => { due.set(++seq, { at: t + ms, fn }); return seq; },
      setInterval: (fn, ms) => { due.set(++seq, { at: t + ms, fn, every: ms }); return seq; },
      clearTimeout: (id) => { due.delete(id); },
      socket: () => { w = { readyState: 0, bufferedAmount: 0, close() { this.readyState = 3; }, send: (f) => handed.push(f) }; return w; },
    };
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
    const net = link(j, { nodes: ['http://relay.test'], cover: true, crowd: false, gap: () => 100, ui: { show() {}, refresh() {}, ready() {}, ended() {} } }, env);
    await advance(0);
    w.readyState = 1; w.onopen?.({});
    await advance(1100);
    return { net, w: () => w, handed, advance };
  };
  const pair = async () => {
    const { client: c, fragment } = await V5.create('');
    const j = await V5.join(c5.parseInvite(fragment), '');
    const k = (await c.handle(buf(await j.hello()))).ev.find((e) => e.type === 'knock');
    for (const f of (await c.admit(k.id)).out) for (const o of (await j.handle(buf(f))).out) await c.handle(buf(o));
    return { c, j };
  };
  try {
    let { c, j } = await pair();
    let L = await linked(j);
    L.w().bufferedAmount = MAX_BUFFERED;
    await L.net.send('waiting');
    await c.close();
    L.w().onmessage({ data: buf(c.byeFrame) });
    await L.advance(10);
    const before = L.handed.length;
    L.w().bufferedAmount = 0;
    await L.advance(60);
    ok(L.handed.length === before, `pacer: a record waiting when Close arrives is not handed over at the next slot (${L.handed.length - before} sent)`);
    ({ c, j } = await pair());
    L = await linked(j);
    L.w().bufferedAmount = MAX_BUFFERED;
    await L.net.send('waiting');
    await L.advance(100);
    dm += 300;
    const before2 = L.handed.length;
    L.w().bufferedAmount = 0;
    await L.advance(60);
    ok(L.handed.length === before2, `pacer: past the deadline between two ticks, the first slot hands nothing over (${L.handed.length - before2} sent)`);
    L.net.leave();
    // A transfer through the pacer: the announcement goes out at a slot and the first chunk is sealed right after it, waiting for the next slot,
    // when the socket stops draining and the sender adopts the removal of x, a view that admits y (same generation), or takes Close. Once the
    // socket drains again, the waiting chunk is not handed over, nothing more of the transfer is sealed, and no member gets a partial file.
    for (const what of ['removal', 'admission', 'close']) {
      const close = what === 'close';
      const { client: cc, fragment } = await V5.create('');
      const cs = [cc];
      const deliver = async (from, frames) => {
        const q = frames.map((f) => [from, f]);
        while (q.length) { const [src, f] = q.shift(); for (const d of cs) if (d !== src) for (const o of (await d.handle(buf(f))).out) q.push([d, o]); }
      };
      for (let i = 0; i < 2; i++) {
        const jj = await V5.join(c5.parseInvite(fragment), '');
        cs.push(jj);
        const k = (await cc.handle(buf(await jj.hello()))).ev.find((e) => e.type === 'knock');
        await deliver(cc, (await cc.admit(k.id)).out);
      }
      const [, a, x] = cs;
      const oldFk = a.s.tx.fk.slice();
      let event;
      if (close) event = (await cc.close(), [cc.byeFrame]);
      else if (what === 'removal') event = (await cc.remove(c5.hex(x.s.id))).out;
      else {
        const y = await V5.join(c5.parseInvite(fragment), '');
        const k = (await cc.handle(buf(await y.hello()))).ev.find((e) => e.type === 'knock');
        event = (await cc.admit(k.id)).out;
      }
      const La = await linked(a);
      const photo = Uint8Array.from({ length: 4 * c5.CHUNK }, (_, i) => i % 251);
      await La.net.sendFile('cut.bin', 'application/octet-stream', photo, 0, false);
      await La.advance(60);
      const n0 = La.handed.length;
      La.w().bufferedAmount = MAX_BUFFERED;
      for (const f of event) La.w().onmessage({ data: buf(f) });
      await La.advance(200);
      La.w().bufferedAmount = 0;
      await La.advance(500);
      const after = La.handed.slice(n0);
      const old = [];
      for (const f of after) if (await c5.openOuter(oldFk, a.roomId, 1, new Uint8Array(f))) old.push(f);
      let partial = 0;
      for (const f of La.handed) partial += (await x.handle(f)).ev.filter((e) => e.type === 'file').length;
      // The slots carry pads. An admission keeps the frame key, so pads after it are on that key; the creator accepts them with no trace, and
      // any other record of a, the waiting chunk included, would leave one.
      let traced = 0;
      if (what === 'admission') for (const f of after) traced += (await cc.handle(f)).ev.filter((e) => e.type === 'trace' && e.what.startsWith('in type=4')).length;
      const boundary = what === 'removal' ? old.length === 0 : what === 'admission' ? traced === 0 : after.length === 0;
      ok(n0 >= 1 && boundary && partial === 0,
        `pacer: a chunk waiting when the ${what} arrives is never handed over, and nothing partial is delivered (${n0} before, ${after.length} after, ${old.length} on the old key, ${traced} records traced)`);
      La.net.leave();
    }
  } finally { performance.now = realPerf; }
}

// A pending client whose Close was lost and whose admission arrives late. Its lease counts from the send of its join request: before that
// deadline the admission makes it a member; at the deadline or after it ends as expired, with no frame and no member state, in either order
// of approval and view, and a second delivery changes nothing.
{
  const buf = (f) => f.buffer.slice(f.byteOffset, f.byteOffset + f.length);
  const realPerf = performance.now;
  let dm = 0;
  performance.now = () => realPerf.call(performance) + dm * 1000;
  // crossing: the readings the session's own clock gives at its checks, after the call's reading of `secs`.
  const admittedAt = async (secs, viewFirst, crossing = null) => {
    dm = 0;
    const { client: c, fragment } = await V5.create('');
    const j = await V5.join(c5.parseInvite(fragment), '');
    const k = (await c.handle(buf(await j.hello()))).ev.find((e) => e.type === 'knock');
    const bundle = (await c.admit(k.id)).out;
    await c.close();
    if (viewFirst) [bundle[0], bundle[1]] = [bundle[1], bundle[0]];
    dm = secs;
    if (crossing) {
      const base = { mono: Math.floor(performance.now() / 1000), wall: Math.floor(Date.now() / 1000) };
      const reads = [...crossing];
      j.s.clock = () => { const d = reads.length > 1 ? reads.shift() : reads[0]; return { mono: base.mono + d, wall: base.wall + d }; };
    }
    const out = [], ev = [], again = [];
    for (const f of bundle) { const r = await j.handle(buf(f)); out.push(...r.out); ev.push(...r.ev); }
    for (const f of bundle) again.push(...(await j.handle(buf(f))).out);
    return { out, ev, again, peers: j.s.peers.size, phase: j.s.phase };
  };
  try {
    for (const viewFirst of [false, true]) {
      const early = await admittedAt(298, viewFirst);
      ok(early.ev.some((e) => e.type === 'admitted') && early.out.length > 0, `late admission: before the deadline it goes through (view first: ${viewFirst})`);
      for (const secs of [300, 301]) {
        const r = await admittedAt(secs, viewFirst);
        ok(r.out.length === 0 && r.again.length === 0 && !r.ev.some((e) => e.type === 'admitted') && r.ev.some((e) => e.type === 'end' && e.reason === 'expired')
          && r.peers === 0 && r.phase === 'terminal', `late admission: at ${secs} s the client ends as expired, with no frame and no member state (view first: ${viewFirst})`);
      }
    }
    // The deadline passes while the admission waits on the judge and on the view: the call carried a reading 1 s before it, the clock read at
    // the change of state is past it.
    const crossed = await admittedAt(299, false, [0, 1]);
    ok(crossed.out.length === 0 && crossed.phase === 'terminal' && !crossed.ev.some((e) => e.type === 'admitted'),
      'late admission: a deadline that passes during the admission, after the first check, ends the client at the change of state');
  } finally { performance.now = realPerf; }
}

// Admission and rejoin (K13). Every admission needs the creator's approval of this identity, its keys and this join request's challenge, for
// the view it names; a rejoin is a new identity with a new approval; after Close the incarnation admits nobody. Every refusal leaves the state
// as it was (a pending client may keep a verified approval while it waits for its view) and gives no frame and no admission.
{
  const buf = (f) => f.buffer.slice(f.byteOffset, f.byteOffset + f.length);
  const { client: c, fragment } = await V5.create('');
  // A fresh parse for each join: joining wipes the invitation's secret.
  const join = () => V5.join(c5.parseInvite(fragment), '');
  const knock = async (hello) => (await c.handle(buf(hello))).ev.find((e) => e.type === 'knock')?.id;
  const state = async (x) => JSON.stringify(await x.s.state());
  const refused = async (j, frames, what) => {
    const before = await state(j);
    const out = [], ev = [];
    for (const f of frames) { const r = await j.handle(buf(f)); out.push(...r.out); ev.push(...r.ev); }
    ok(out.length === 0 && !ev.some((e) => e.type === 'admitted') && (await state(j)) === before, `K13: ${what}: no frame, no admission, state unchanged`);
  };
  const deliver = async (j, frames) => { for (const f of frames) for (const o of (await j.handle(buf(f))).out) await c.handle(buf(o)); };
  const j1 = await join();
  const hello1 = await j1.hello();
  const bundle1 = (await c.admit(await knock(hello1))).out;
  await deliver(j1, bundle1);
  const id1 = c5.hex(j1.s.id);
  const rm = await c.remove(id1);
  for (const f of rm.out) await j1.handle(buf(f));
  ok(j1.s.phase === 'terminal', 'K13: the first identity is removed');
  const before = await state(c);
  await knock(hello1);
  const again = (await c.admit(id1)).out;
  ok(again.length === 0 && (await state(c)) === before, 'K13: a seen identity is never admitted again in this incarnation');
  const j2 = await join();
  const hello2 = await j2.hello();
  await refused(j2, bundle1.slice(0, 1), "J1's approval at J2 (another challenge and identity)");
  const bundle2 = (await c.admit(await knock(hello2))).out;
  await refused(j2, bundle1.slice(1, 2), "J1's view at J2 (it does not name J2)");
  await deliver(j2, bundle2);
  ok(j2.s.phase === 'member', 'K13: the new identity, with its own approval, is admitted');
  const j3 = await join();
  const bundle3 = (await c.admit(await knock(await j3.hello()))).out;
  const j4 = await join();
  const bundle4 = (await c.admit(await knock(await j4.hello()))).out;
  const laterView = bundle4[1];
  // J4's approval at J3: its view names J3 too, so only the challenge and the binding keep J3 from being admitted on it.
  await refused(j3, bundle4.slice(0, 1), "another newcomer's approval, whose view also names the client");
  const r1 = await j3.handle(buf(laterView));
  const heldView = JSON.stringify((await j3.s.state()).held) === JSON.stringify({ approval: false, view: (await c.s.state()).view.seq });
  const r2 = await j3.handle(buf(bundle3[0]));
  const kept = JSON.stringify((await j3.s.state()).held) === JSON.stringify({ approval: true, view: null });
  ok(heldView && kept && r1.out.length === 0 && r2.out.length === 0 && j3.s.phase === 'pending',
    'K13: an approval with a later view that names the client: the digest refuses it, the view is dropped and the approval kept');
  ok((await j3.handle(buf(bundle3[1]))).ev.some((e) => e.type === 'admitted'), 'K13: with the view its approval names, the client is admitted');
  const j5 = await join();
  const k5 = await knock(await j5.hello());
  await c.close();
  const closedState = await state(c);
  const late = (await c.admit(k5)).out;
  ok(late.length === 0 && (await state(c)) === closedState, 'K13: after Close the creator lets nobody in, not even a client that knocked before');
  await refused(j5, [bundle2[0], bundle2[1], bundle3[0], bundle3[1]], 'old approvals and views after Close');
  const end = (await j5.handle(buf(c.byeFrame))).ev;
  ok(end.some((e) => e.type === 'end' && e.reason === 'closed') && j5.s.phase === 'terminal', 'K13: the Close ends the client on the old link');
}

// A pending client that holds its approval and never gets the view: it has no lease of its own (its lease would start at the admission,
// counted from the send of its join request), so past that deadline a tick or the approval again changes nothing and emits nothing; the
// matching view, arriving late, ends it as expired with no frame; Close would end it at any time.
{
  const buf = (f) => f.buffer.slice(f.byteOffset, f.byteOffset + f.length);
  const realPerf = performance.now;
  let dm = 0;
  performance.now = () => realPerf.call(performance) + dm * 1000;
  try {
    const { client: c, fragment } = await V5.create('');
    const j = await V5.join(c5.parseInvite(fragment), '');
    const k = (await c.handle(buf(await j.hello()))).ev.find((e) => e.type === 'knock');
    const bundle = (await c.admit(k.id)).out;
    await j.handle(buf(bundle[0]));
    dm = 400;
    const t = await j.tick();
    ok(t.out.length === 0 && !t.ev.some((e) => e.type === 'end') && j.s.phase === 'pending', 'pending: a tick past the deadline changes nothing');
    const a = await j.handle(buf(bundle[0]));
    ok(a.out.length === 0 && !a.ev.some((e) => e.type === 'end' || e.type === 'admitted'), 'pending: the approval again changes nothing');
    const v = await j.handle(buf(bundle[1]));
    ok(v.out.length === 0 && v.ev.some((e) => e.type === 'end' && e.reason === 'expired') && !v.ev.some((e) => e.type === 'admitted'),
      'pending: the late view ends it as expired, with no frame');
  } finally { performance.now = realPerf; }
}

// The budgets at their edges: a chain sends at most 2^24 records on one generation (index 2^24 - 1 is sealed, 2^24 is refused with no frame,
// and the member keeps receiving); a room holds at most 64 members, the creator included (W7), and a view of 65 is refused.
{
  const buf = (f) => f.buffer.slice(f.byteOffset, f.byteOffset + f.length);
  const { client: c, fragment } = await V5.create('');
  const admitOne = async () => {
    const j = await V5.join(c5.parseInvite(fragment), '');
    const k = (await c.handle(buf(await j.hello()))).ev.find((e) => e.type === 'knock');
    return { j, out: (await c.admit(k.id)).out };
  };
  const first = await admitOne();
  for (const f of first.out) for (const o of (await first.j.handle(buf(f))).out) await c.handle(buf(o));
  const j = first.j;
  j.s.tx.n = 2 ** 24 - 1;
  const last = await j.send('the last record');
  const traced = (await j.tick()).ev.some((e) => e.type === 'trace' && e.what.startsWith('out rec g=1 n=16777215 '));
  let refused = 0;
  for (let i = 0; i < 2; i++) await j.send('one too many').catch(() => { refused++; });
  const back = await c.send('still read');
  const read = (await Promise.all(back.map((f) => j.handle(buf(f))))).flatMap((r) => r.ev).some((e) => e.type === 'msg' && e.text === 'still read');
  ok(last.length > 0 && traced && refused === 2 && read, 'budget: index 2^24 - 1 is sealed, 2^24 and the next are refused, and the member still receives');
  for (let i = 0; i < 62; i++) await admitOne();
  const full = (await c.s.state()).members;
  const before = JSON.stringify(await c.s.state());
  const over = await admitOne();
  ok(full === 64 && over.out.length === 0 && JSON.stringify(await c.s.state()) === before, `budget: a room holds 64 members, the next admission gives no frame and no change (${full})`);
  const ids = Array.from({ length: 65 }, (_, i) => c5.hex(new Uint8Array(32).fill(i))).sort();
  const view = async (m) => c5.parseView(c5.unwrap(await c5.build('view', { room_id: c5.hex(new Uint8Array(32).fill(1)), incarnation: c5.hex(new Uint8Array(8).fill(2)),
    rules_hash: c5.hex(new Uint8Array(32).fill(3)), authority_seed: c5.hex(new Uint8Array(32).fill(7)), seq: '0000000000000002', pred: c5.hex(new Uint8Array(32).fill(4)), members: m })));
  ok((await view(ids.slice(0, 64))).membersOk && !(await view(ids)).membersOk, 'budget: a view of 64 members parses, one of 65 is refused');
}

// Files and voice (W19): a member sends a file and another a voice message; every other member gets the same bytes once, after an
// announcement, and the sender is told when the last record went out. One transfer at a time. A transfer is cut by a change of view or by
// Close: its record still in the queue is not handed over, nothing more is sealed, and no member gets a partial file.
{
  const buf = (f) => f.buffer.slice(f.byteOffset, f.byteOffset + f.length);
  const { client: c, fragment } = await V5.create('');
  const cs = [c];
  const evs = new Map();
  const run = async (from, frames) => {
    const q = frames.map((f) => [from, f]);
    while (q.length) {
      const [src, f] = q.shift();
      for (const d of cs) if (d !== src) { const r = await d.handle(buf(f)); evs.set(d, [...(evs.get(d) ?? []), ...r.ev]); for (const o of r.out) q.push([d, o]); }
    }
  };
  const enter = async () => {
    const j = await V5.join(c5.parseInvite(fragment), '');
    cs.push(j);
    const k = (await c.handle(buf(await j.hello()))).ev.find((e) => e.type === 'knock');
    await run(c, (await c.admit(k.id)).out);
    return j;
  };
  // Hands the sender's records to the others as the pacer would: one pull whenever the queue is empty, each record checked at the hand-over.
  const drain = async (from, max = 1e9) => {
    const ev = [];
    for (let i = 0; i < max; i++) {
      const r = await from.pull();
      ev.push(...r.ev);
      if (!r.out.length) break;
      await run(from, r.out.filter((f) => from.sendable(f)));
    }
    return ev;
  };
  const files = (d) => (evs.get(d) ?? []).filter((e) => e.type === 'file');
  const a = await enter();
  const b = await enter();
  const photo = Uint8Array.from({ length: 3 * c5.CHUNK + 7 }, (_, i) => (i * 7) % 256);
  ok(await a.sendFile('holiday/photo.png', 'image/png', photo) === 5, 'files: an announcement and four chunks');
  const busy = await a.sendFile('other.png', 'image/png', photo).then(() => 'sent', (e) => e.message);
  ok(busy.startsWith('a transfer is still going out'), 'files: one transfer at a time');
  const sentEv = await drain(a);
  for (const d of [c, b]) {
    const f = files(d);
    ok(f.length === 1 && c5.hex(f[0].data) === c5.hex(photo) && f[0].name === 'holidayphoto.png' && f[0].mime === 'image/png' && !f[0].voice, 'files: each member gets the file once, bytes equal');
    ok((evs.get(d) ?? []).some((e) => e.type === 'filestart' && e.size === photo.length), 'files: and its announcement first');
  }
  ok(sentEv.some((e) => e.type === 'sent' && e.name === 'holidayphoto.png'), 'files: the sender is told when the last record went out');
  const voice = Uint8Array.from({ length: 9000 }, (_, i) => i % 199);
  await b.sendFile('voice.ogg', 'audio/ogg;codecs=opus', voice, 0, false, true);
  await drain(b);
  for (const d of [c, a]) {
    const f = files(d).at(-1);
    ok(f.voice && f.mime === 'audio/ogg' && f.name === 'voice message' && c5.hex(f.data) === c5.hex(voice), 'voice: each member gets it, bytes equal, as audio');
  }
  ok(await b.sendFile('v', 'image/png', voice, 0, false, true).then(() => false, () => true), 'voice: only an audio type');
  ok(await a.sendFile('x', 'text/html', Uint8Array.of(1)).then(async (n) => { await drain(a); return n === 2 && files(c).at(-1).mime === 'application/octet-stream'; }), 'files: another type goes as application/octet-stream');
  // Cut by a removal: a's chunk is sealed and waits in the queue when a adopts the view that removes b.
  const before = files(c).length + files(b).length;
  await a.sendFile('cut.bin', 'application/octet-stream', photo);
  await drain(a, 1);
  const queued = (await a.pull()).out;
  ok(queued.length === 1, 'cut: one chunk waits in the queue');
  const rm = await c.remove(c5.hex(b.s.id));
  await run(c, rm.out);
  ok((evs.get(a) ?? []).some((e) => e.type === 'notsent' && e.name === 'cut.bin'), 'cut: the sender is told the transfer was cut');
  ok(queued.every((f) => !a.sendable(f)), 'cut: the queued chunk is not handed over after the removal');
  ok((await a.pull()).out.length === 0, 'cut: nothing more is sealed');
  ok(files(c).length + files(b).length === before, 'cut: no member gets a partial file');
  // Cut by Close: a's chunk waits when the creator's Close arrives.
  await a.sendFile('closed.bin', 'application/octet-stream', photo);
  await drain(a, 1);
  const waiting = (await a.pull()).out;
  await c.close();
  const end = await a.handle(buf(c.byeFrame));
  ok(end.ev.some((e) => e.type === 'end') && waiting.every((f) => !a.sendable(f)) && files(c).length + files(b).length === before, 'cut: after Close the queued chunk is not handed over and nothing partial is delivered');
}

// L11 and L12: at most 2^16 encryptions under room_key in a session (the 65,536th goes out, the next attempt ends the session with no frame
// and is never made) and at most 2^24 under one frame key (the next is refused before it is made, room_key frames still go out, and a new
// frame key starts the count again). Each is counted before the encryption.
{
  const buf = (f) => f.buffer.slice(f.byteOffset, f.byteOffset + f.length);
  const realPerf = performance.now;
  let dm = 0;
  performance.now = () => realPerf.call(performance) + dm * 1000;
  try {
    const { client: c, fragment } = await V5.create('');
    const cs = [c];
    const run = async (from, frames) => {
      const q = frames.map((f) => [from, f]);
      while (q.length) { const [src, f] = q.shift(); for (const d of cs) if (d !== src) for (const o of (await d.handle(buf(f))).out) q.push([d, o]); }
    };
    const enter = async () => {
      const j = await V5.join(c5.parseInvite(fragment), '');
      cs.push(j);
      const k = (await c.handle(buf(await j.hello()))).ev.find((e) => e.type === 'knock');
      await run(c, (await c.admit(k.id)).out);
      return j;
    };
    const a = await enter();
    const x = await enter();
    a.roomUses = 2 ** 16 - 1;
    dm += 60;
    const t1 = await a.tick();
    const ok1 = t1.out.length > 0 && !t1.ev.some((e) => e.type === 'end') && a.roomUses === 2 ** 16;
    dm += 60;
    const t2 = await a.tick();
    const sendAfter = await a.send('after').then(() => 'sent', () => 'refused');
    ok(ok1 && t2.out.length === 0 && t2.ev.some((e) => e.type === 'end' && e.reason === 'exhausted') && a.roomUses === 2 ** 16 && sendAfter === 'refused',
      'budget L11: the 65,536th room_key encryption goes out, the next ends the session with no frame and is never made');
    // L12 on the other joiner, x.
    x.frameKey = x.s.tx.fk;
    x.frameUses = 2 ** 24 - 1;
    const last = await x.send('the last one');
    const tooMany = await x.send('one too many').then(() => 'sent', () => 'refused');
    const atLimit = x.frameUses === 2 ** 24;
    dm += 60;
    const room = (await x.tick()).out.length > 0;
    const rm = await c.remove(c5.hex(a.s.id));
    await run(c, rm.out);
    const fresh = await x.send('on a new generation').catch(() => []);
    ok(last.length > 0 && tooMany === 'refused' && atLimit && room && fresh.length > 0 && x.frameUses === 1,
      'budget L12: the 2^24th encryption under a frame key goes out, the next is refused and never made, room_key frames still go out, a new frame key starts again');
  } finally { performance.now = realPerf; }
}

// Both newcomers knock before any approval, through the same relay: A is still pending when B's join request reaches it. The creator lets A in,
// then B; B's admission forwards B's request after the view, and A and B read each other.
{
  const clients = [];
  const run = async (from, frames) => {
    const q = frames.map((f) => [from, f]);
    while (q.length) {
      const [src, f] = q.shift();
      for (const c of clients) {
        if (c === src) continue;
        const r = await c.v.handle(f.buffer.slice(f.byteOffset, f.byteOffset + f.length));
        c.ev.push(...r.ev);
        for (const o of r.out) q.push([c, o]);
      }
    }
  };
  const add = (v) => { const c = { v, ev: [] }; clients.push(c); return c; };
  const { client: cv, fragment: fx } = await V5.create('');
  const C = add(cv);
  const A = add(await V5.join(c5.parseInvite(fx), ''));
  const B = add(await V5.join(c5.parseInvite(fx), ''));
  await run(A, [await A.v.hello()]);
  await run(B, [await B.v.hello()]);
  for (const who of [A, B]) {
    const k = C.ev.find((e) => e.type === 'knock' && e.fp === who.v.fp);
    const adm = await C.v.admit(k.id);
    await run(C, adm.out);
  }
  await run(A, await A.v.send('a to b, crossed'));
  await run(B, await B.v.send('b to a, crossed'));
  const reads = (who, text) => who.ev.some((e) => e.type === 'msg' && e.text === text);
  ok(reads(B, 'a to b, crossed') && reads(A, 'b to a, crossed') && reads(C, 'a to b, crossed') && reads(C, 'b to a, crossed'), 'crossed knocks: a and b read each other');
}

// Read-once and timed presentation (W20) on a controlled clock: the monotonic and the wall readings move apart from the real ones.
{
  const pair = async () => {
    const { client: c, fragment: f } = await V5.create('');
    const j = await V5.join(c5.parseInvite(f), '');
    const k = (await c.handle((await j.hello()).buffer)).ev.find((e) => e.type === 'knock');
    for (const fr of (await c.admit(k.id)).out) for (const o of (await j.handle(fr.buffer)).out) await c.handle(o.buffer);
    return [c, j];
  };
  const realMono = performance.now, realWall = Date.now;
  let mono = 0, wall = 0;
  performance.now = () => realMono.call(performance) + mono * 1000;
  Date.now = () => realWall() + wall * 1000;
  const deliver = async (j, frames) => { const ev = []; for (const f of frames) ev.push(...(await j.handle(f.buffer)).ev); return ev; };
  const expired = async (j) => (await j.tick()).ev.filter((e) => e.type === 'expire').map((e) => e.id);
  try {
    const [c, j] = await pair();
    let m = await c.send('vanishing', 30, false);
    const shown = (await deliver(j, m)).find((e) => e.type === 'msg');
    ok(shown?.text === 'vanishing' && shown.ttl === 30 && !shown.once && shown.id, 'timed: shown at once, with its ttl and id');
    mono += 10;
    ok(!(await deliver(j, m)).some((e) => e.type === 'msg'), 'timed: the same record again shows nothing');
    ok(j.presentAgainForTest(shown.id).length === 0, 'timed: a message shown and not yet gone is not shown again');
    mono += 19;
    ok((await expired(j)).length === 0, 'timed: kept at 29 s');
    mono += 1;
    ok(JSON.stringify(await expired(j)) === JSON.stringify([shown.id]), 'timed: gone at 30 s; the duplicate at 10 s did not move the start');
    ok((await expired(j)).length === 0 && j.reveal(shown.id) === null, 'timed: gone once, and an ordinary message is not revealed');
    m = await c.send('wall', 30, false);
    const w = (await deliver(j, m)).find((e) => e.type === 'msg');
    wall += 29;
    ok((await expired(j)).length === 0, 'timed: kept at 29 s on the wall clock');
    wall += 1;
    ok(JSON.stringify(await expired(j)) === JSON.stringify([w.id]), 'timed: the wall clock moved 30 s ahead: gone');
    m = await c.send('kept', 0, false);
    ok((await deliver(j, m)).some((e) => e.type === 'msg' && e.ttl === 0), 'no ttl: shown');
    mono += 200;
    ok((await expired(j)).length === 0, 'no ttl: no deadline');
  } finally { mono = 0; wall = 0; }
  try {
    const [c, j] = await pair();
    let m = await c.send('secret', 0, true);
    const s = (await deliver(j, m)).find((e) => e.type === 'msg');
    ok(s?.once && s.text === '', 'read-once: sealed, no content until revealed');
    mono += 100;
    ok((await expired(j)).length === 0, 'read-once: no deadline before the reveal');
    ok(j.reveal(s.id)?.text === 'secret' && j.reveal(s.id) === null, 'read-once: revealed once');
    mono += 19;
    ok((await expired(j)).length === 0, 'read-once: open at 19 s');
    mono += 1;
    ok(JSON.stringify(await expired(j)) === JSON.stringify([s.id]) && j.reveal(s.id) === null, 'read-once: closed at 20 s');
    ok(j.presentAgainForTest(s.id).length === 0, 'read-once: a consumed message shows nothing again, past its deadline too');
    m = await c.send('short', 5, true);
    const sh = (await deliver(j, m)).find((e) => e.type === 'msg');
    ok(sh.ttl === 5 && j.reveal(sh.id) !== null, 'read-once with ttl 5: revealed');
    mono += 4;
    ok((await expired(j)).length === 0, 'read-once with ttl 5: open at 4 s');
    mono += 1;
    ok(JSON.stringify(await expired(j)) === JSON.stringify([sh.id]), 'read-once: a ttl under 20 s closes it sooner');
    m = await c.send('long', 60, true);
    const lg = (await deliver(j, m)).find((e) => e.type === 'msg');
    j.reveal(lg.id);
    mono += 20;
    ok(JSON.stringify(await expired(j)) === JSON.stringify([lg.id]), 'read-once: a ttl over 20 s still closes it at 20 s');
    const photo = new Uint8Array(c5.CHUNK + 3).map((_, i) => i % 251);
    await c.sendFile('p.png', 'image/png', photo, 0, true, false);
    const got = [];
    for (;;) { const r = await c.pull(); if (!r.out.length) break; got.push(...(await deliver(j, r.out))); }
    const f = got.find((e) => e.type === 'file');
    ok(f?.once && f.data.length === 0, 'read-once file: no bytes until revealed');
    const rf = j.reveal(f.id);
    ok(rf && rf.data.length === photo.length && rf.data.every((x, i) => x === photo[i]) && j.reveal(f.id) === null, 'read-once file: the bytes, once');
    const late = (await deliver(j, await c.send('too late', 0, true))).find((e) => e.type === 'msg');
    await c.close();
    ok((await j.handle(c.byeFrame.buffer)).ev.some((e) => e.type === 'end') && j.reveal(late.id) === null, 'nothing is revealed after the end');
  } finally { performance.now = realMono; Date.now = realWall; }
}

// Cover (W21), as the Rust client's tests have it: a pad is one record of the sender's chain under its frame key, with no content. Every other
// member accepts it and shows nothing, not even a trace; a repeat is traced as a duplicate, as any record is; a text after pads is read. Up to
// 64 lost pads are skipped. A member admitted after long cover reads everyone. No pad without a chain or after the end.
{
  const room = async (n) => {
    const cs = [];
    const run = async (from, frames) => {
      const q = frames.map((f) => [from, f]);
      while (q.length) {
        const [src, f] = q.shift();
        for (const c of cs) {
          if (c === src) continue;
          const r = await c.v.handle(f.buffer.slice(f.byteOffset, f.byteOffset + f.length));
          c.ev.push(...r.ev);
          for (const o of r.out) q.push([c, o]);
        }
      }
    };
    const add = (v) => { const c = { v, ev: [] }; cs.push(c); return c; };
    const { client: cv, fragment: f } = await V5.create('');
    const C = add(cv);
    const enter = async () => {
      const c = add(await V5.join(c5.parseInvite(f), ''));
      await run(c, [await c.v.hello()]);
      const adm = await C.v.admit(C.ev.filter((e) => e.type === 'knock').at(-1).id);
      await run(C, adm.out);
      return c;
    };
    for (let i = 0; i < n; i++) await enter();
    const say = async (c, t) => run(c, await c.v.send(t));
    const reads = (c, t) => c.ev.some((e) => e.type === 'msg' && e.text === t);
    return { cs, run, enter, say, reads };
  };
  for (const n of [1, 2]) {
    const { cs, run, say, reads } = await room(n);
    for (const c of cs) { await c.v.tick(); c.ev = []; }
    let shape = true, charged = true;
    for (const c of cs) {
      const uses = c.v.frameUses;
      for (let i = 0; i < 3; i++) { const r = await c.v.pad(); shape &&= r.ev.length === 0 && r.out.length === 1; await run(c, r.out); }
      charged &&= c.v.frameUses === uses + 3;
    }
    ok(shape && charged, `cover, ${n + 1} members: one pad record per call, no event, each charged to the frame key`);
    ok(cs.every((c) => c.ev.length === 0), `cover, ${n + 1} members: nobody shows anything for pads, not even a trace`);
    const again = (await cs[0].v.pad()).out;
    await run(cs[0], again);
    await run(cs[0], again);
    ok(cs.every((c) => c.ev.every((e) => e.type === 'trace' && e.what.includes(' duplicate '))), `cover, ${n + 1} members: a repeated pad is traced as a duplicate and shows nothing`);
    for (const [i, c] of cs.entries()) await say(c, `after pads ${i}`);
    ok(cs.every((c, i) => cs.every((k, j) => j === i || reads(k, `after pads ${i}`))), `cover, ${n + 1} members: every text after the pads is read by everyone`);
  }
  {
    const { cs, say, reads } = await room(1);
    for (let i = 0; i < 64; i++) await cs[0].v.pad();
    await say(cs[0], 'after 64 lost pads');
    ok(reads(cs[1], 'after 64 lost pads'), 'cover: up to 64 lost pads are skipped');
  }
  {
    const { cs, say, reads } = await room(2);
    for (let i = 0; i < 65; i++) await cs[0].v.pad();
    await say(cs[0], 'after 65 lost pads');
    await say(cs[0], 'and another');
    await say(cs[2], 'from the other member');
    const gaps = cs[1].ev.filter((e) => e.type === 'gap');
    ok(!reads(cs[1], 'after 65 lost pads') && !reads(cs[1], 'and another') && gaps.length === 1 && gaps[0].fp === cs[0].v.fp && reads(cs[1], 'from the other member'),
      `cover: past 64 lost records the receiver says once that it lost that sender, and still reads the others (${gaps.length} said)`);
  }
  {
    const { cs, run, enter, say, reads } = await room(1);
    for (let i = 0; i < 200; i++) for (const c of cs) await run(c, (await c.v.pad()).out);
    const b = await enter();
    for (const [i, c] of [...cs].entries()) await say(c, `hello from ${i}`);
    ok(reads(b, 'hello from 0') && reads(b, 'hello from 1') && reads(cs[0], 'hello from 2') && reads(cs[1], 'hello from 2'), 'cover: a member admitted after long cover reads everyone, and everyone reads it');
  }
  {
    const { client: cv, fragment: f } = await V5.create('');
    const pending = await V5.join(c5.parseInvite(f), '');
    const { cs } = await room(1);
    await cs[0].v.close();
    const after = await cs[0].v.pad();
    await cs[1].v.handle(cs[0].v.byeFrame.buffer);
    const ended = await cs[1].v.pad();
    ok((await pending.pad()).out.length === 0 && after.out.length === 0 && ended.out.length === 0 && cv,
      'cover: no pad from a pending client, after the Close, or after the end');
  }
  // The outer keys a member has imported are those of room_key and of the chains its session holds: a removed member's frame key, which opened
  // its frames before, opens nothing after the removal; after the Close or dispose none is kept.
  {
    const { cs, run, say, reads } = await room(2);
    const [C, A, B] = cs;
    await say(B, 'before the removal');
    const held = (await B.v.pad()).out[0];
    const keysOf = (c) => [...c.v.outerKeys.keys()];
    const bFk = A.v.s.chains.get(c5.hex(B.v.s.id)).fk, before = A.v.outerKeys.has(bFk) && reads(A, 'before the removal');
    await run(C, (await C.v.remove(c5.hex(B.v.s.id))).out);
    A.ev = [];
    const r = await A.v.handle(held.buffer.slice(held.byteOffset, held.byteOffset + held.length));
    const live = [A.v.roomKey, ...[...A.v.s.chains.values()].map((ch) => ch.fk)];
    ok(before && !A.v.outerKeys.has(bFk) && r.ev.some((e) => e.type === 'trace' && e.what.startsWith('in drop'))
      && keysOf(A).length === live.length && keysOf(A).every((k) => live.includes(k)),
      `outer keys: a removed member's frame key opens nothing after the removal and is no longer kept (${keysOf(A).length} kept, ${live.length} held)`);
    await C.v.close();
    await A.v.handle(C.v.byeFrame.buffer);
    const D = (await room(1)).cs[1];
    await D.v.pad();
    const kept = keysOf(D).length;
    D.v.dispose();
    ok(keysOf(A).length === 0 && kept > 0 && keysOf(D).length === 0, `outer keys: none kept after the Close (${keysOf(A).length}) or dispose (${kept} then ${keysOf(D).length})`);
  }
}

console.log(failed ? 'FAILED' : 'ok: v5 client');
process.exit(failed);
