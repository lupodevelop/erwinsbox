// The minimal v5 session, Rust and JS, in every assignment of the roles. Two parties: a creator and a joiner run the same scenario: admission, installation of keys,
// two records each way, duplicates and rejections that must leave the state as it was, and a lease with a controlled clock. Every party is driven through
// the same operations; the transcript of each party (frames and state after each step) must be the same whichever language plays it.
// Three parties: a creator admits two joiners, the members learn each other's receive keys from the forwarded join requests, then the creator removes
// the second joiner; the creator and the remaining member rotate to a new generation, and the removed member's frames and the old view's records are
// refused. The session tests check behavior in Rust and JavaScript. The test covers the behavior of the two implementations.
// Lease-request counters (W17): two requests answered in order, then the first again, the same counter with another nonce and an invalid signature,
// none answered and none moving the creator's highest counter; and the counter of one member kept across a view that adds and one that removes.
// Recovery of a missing view (W6, W11): Keys of view 4 reach a member at view 3; it queues them, asks for view 4 and installs them only after
// adopting it, or drops them at the expiry of the queue; the bounds of the queue, of the requests and of the answers.
// Announcements (W8): a later epoch replaces a member's receive keys; duplicates, earlier epochs, equivocation and forgeries change nothing.
// Rotation of receive keys (K-6): a member's own announcement, a Keys sealed to its new epoch, a late one to an epoch it still keeps, one past them.
// Admission after a rotation: the current announcement of the creator and of each member reaches the newcomer; a Keys before it waits and then opens.
// Close (S4): a member two views behind, with a Keys queued, takes it and ends; so does a pending client, and its admission delivered later opens nothing; members that never receive it expire at their deadline
// while authentic records between them keep arriving.
// MAX_TTL (W14): at 7 days the creator's first event sends one Close and ends it; members end at the deadline already granted.
// Files in chunks (W18, W19): a chunk counts only for an announcement of the same sender and generation in the current view, once per index,
// with its exact length; the content is delivered once, and only with the announced digest. Bounds: 2 incomplete transfers per sender, 8 in
// all, 60 s with no new chunk.
// Join budget (L13): 8 join requests per identity, 4 identities per load of the client.
// At the last counter: a request with counter 2^64-1 is answered; the next renewal ends the session without a frame.
// usage: node test/v5_session.mjs <path to the v5_session binary>   (with `--js-only`, the JS parties only)
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createInterface } from 'node:readline';
import * as c5 from '../web/v5codec.js';
import { ml_kem768 } from '../web/mlkem.js';
import { Session, Load } from '../web/v5session.js';

const bin = process.argv[2];
if (!bin) { console.log('FAIL   no path to the Rust process'); process.exit(2); }
const jsOnly = bin === '--js-only';
let failed = 0;
const ok = (cond, msg) => { if (!cond) { failed = 1; console.log('FAIL  ', msg); } };
// Key order does not matter: the Rust side prints its objects sorted.
const canon = (x) => JSON.stringify(x, (k, v) => (v && typeof v === 'object' && !Array.isArray(v) ? Object.fromEntries(Object.entries(v).sort(([a], [b]) => (a < b ? -1 : 1))) : v));
const same = (a, b, msg) => ok(canon(a) === canon(b), `${msg}: ${canon(a)} != ${canon(b)}`);

const PARAMS = { window: 300, slack: 5, period: 60, fresh_window: 15 };
// Every scenario starts its clock at mono 0, wall 1000; the creator's incarnation starts there.
const START = { mono: 0, wall: 1000 };
const MAX_TTL = 7 * 24 * 3600;

// Deterministic randomness, one stream per party: SHA-256 of tag and counter.
const stream = (tag) => { let i = 0; return (n) => { let out = Buffer.alloc(0); while (out.length < n) out = Buffer.concat([out, createHash('sha256').update(`v5-session/${tag}/${i++}`).digest()]); return new Uint8Array(out.subarray(0, n)); }; };

// ---------------------------------------------------------------- the two kinds of party
class JsParty {
  constructor(kind, tag, invite) {
    this.decaps = 0;
    const kem = { keygen: (seed) => ml_kem768.keygen(seed), encapsulate: (pk, m) => ml_kem768.encapsulate(pk, m), decapsulate: (ct, sk) => { this.decaps += 1; return ml_kem768.decapsulate(ct, sk); } };
    this.kem = kem;
    this.load = new Load();
    this.ready = this.#make(kind, tag, invite);
  }
  // A new session in the same load of the client; a joiner past the budget of the load is refused and the held session stays.
  async #make(kind, tag, invite) {
    const o = { rand: stream(tag), kem: this.kem, params: PARAMS };
    try {
      this.s = kind === 'creator' ? await Session.creator({ ...o, now: START }) : await this.load.joiner({ ...o, invite });
      this.seed = this.s.authoritySeed ?? null;
      return {};
    } catch (e) { return { verdict: e.message }; }
  }
  async call(op, a = {}) {
    const made = await this.ready;
    if (op === 'new') return this.ready = this.#make(a.kind, a.tag, a.invite);
    if (op === 'made') return made;
    const s = this.s;
    if (op === 'invite') return s.invite();
    if (op === 'join_request') return await s.joinRequest(a.now);
    if (op === 'admit') return await s.admit(a.join_request, a.now);
    if (op === 'remove') return await s.remove(a.identity, a.now);
    if (op === 'receive') return withText(await s.receive(a.frame, a.now));
    if (op === 'send') return await s.send(a.text, a.now);
    if (op === 'send_unchecked') return await s.send(a.text, a.now, true);
    if (op === 'tick') return await s.tick(a.now);
    if (op === 'state') return { ...(await s.state()), decaps: this.decaps };
    if (op === 'set_counter') { s.lreqC = BigInt(`0x${a.counter}`); return {}; }
    if (op === 'rotate') return await s.rotate(a.now);
    if (op === 'set_epoch') { s.e = parseInt(a.epoch, 16); return {}; }
    if (op === 'close') return await s.close(a.now);
    // Whether the session still holds the authority key, and whether the seed buffer it held is now all zero.
    if (op === 'authority') return { held: !!(s.authoritySeed || s.authoritySigner), zeroed: this.seed ? this.seed.every((b) => b === 0) : null };
    throw new Error(`op ${op}`);
  }
  close() {}
}

class RustParty {
  constructor(kind, tag, invite) {
    this.p = spawn(bin, [], { stdio: ['pipe', 'pipe', 'inherit'] });
    this.lines = []; this.waiting = null;
    createInterface({ input: this.p.stdout }).on('line', (l) => { if (this.waiting) { const w = this.waiting; this.waiting = null; w(l); } else this.lines.push(l); });
    this.init = this.call('new', { kind, tag, invite, params: PARAMS, now: START });
  }
  async call(op, a = {}) {
    if (op !== 'new') await this.init;
    this.p.stdin.write(`${JSON.stringify({ op, ...a })}\n`);
    const line = this.lines.length ? this.lines.shift() : await new Promise((r) => { this.waiting = r; });
    const r = JSON.parse(line);
    if (r.error) throw new Error(`rust ${op}: ${r.error}`);
    return withText(r);
  }
  close() { this.p.stdin.end(); }
}

// ---------------------------------------------------------------- the scenario
const frames = (o) => Object.fromEntries(Object.entries(o).filter(([, v]) => typeof v === 'string' || Array.isArray(v)));
const digest = (x) => (typeof x === 'string' && x.length > 200 ? createHash('sha256').update(x).digest('hex').slice(0, 16) : Array.isArray(x) ? x.map(digest) : x);
// The seeds a party draws first, so the test can sign as the creator: identity, receive X25519, ML-KEM, then the authority key.
const seedsOf = (tag) => { const r = stream(tag); return { id: r(32), x: r(32), m: r(64), authority: r(32) }; };
// A text as the payload a client sends; a delivered record reports its payload, written back to those bytes as `text` for the comparisons.
const txt = (s) => c5.hex(c5.textPayload(new TextEncoder().encode(s)));
const withText = (r) => (r && r.payload ? { ...r, text: c5.hex(c5.encodePayload(r.payload)) } : r);
const flipAt = (hexFrame, at) => { const b = c5.unhex(hexFrame); b[at] ^= 1; return c5.hex(b); };

// Edits a frame at the canonical level so the padding stays valid.
const editKey = (hexFrame, f) => { const k = c5.parseKey(c5.unwrap(c5.unhex(hexFrame))); f(k); return c5.hex(c5.wrap(c5.encodeKey(k))); };
const editRecord = (hexFrame, f) => { const r = c5.parseRecord(c5.unwrap(c5.unhex(hexFrame))); f(r); return c5.hex(c5.wrap(c5.encodeRecord(r))); };

async function scenario(label, Creator, Joiner, order = 'approval-first') {
  const log = [];
  const t = { t0: 1000 };
  const at = (dt) => ({ mono: dt, wall: t.t0 + dt });
  const step = async (who, name, op, args, check) => {
    const r = await who.call(op, args);
    const st = await who.call('state');
    log.push({ name, out: digest(frames(r)), verdict: r.verdict, text: r.text, state: st });
    if (check) check(r, st);
    return { r, st };
  };
  const C = new Creator('creator', 'c');
  const invite = await C.call('invite');
  const J = new Joiner('joiner', 'j', invite);
  const need = (cond, msg) => ok(cond, `${label}: ${msg}`);
  try {
    // 1. The creator is a member of a view of one; the joiner is pending and cannot send.
    const c0 = await C.call('state'); const j0 = await J.call('state');
    need(c0.phase === 'member' && c0.view.seq === 1 && c0.send.g === 1 && c0.send.n === 0, `creator state ${JSON.stringify(c0)}`);
    need(j0.phase === 'pending' && j0.view === null, `joiner starts pending ${JSON.stringify(j0)}`);
    const s0 = await J.call('send', { text: txt('too early'), now: at(0) });
    same(s0.verdict, 'refuse:pending', `${label}: a pending client does not send`);

    // 2. The joiner sends its signed join request; the creator admits it: a new view, an approval bound to the request, keys for the joiner.
    // A join request that does not verify, or the same one replayed after the admission, changes nothing at the creator.
    const { r: jrq } = await step(J, 'join request', 'join_request', { now: at(0) });
    same((await J.call('join_request', { now: at(1) })).frame, jrq.frame, `${label}: a resent join request carries the same bytes`);
    const jr = { identity: c5.hex(c5.parseJoin(c5.unwrap(c5.unhex(jrq.frame))).identity) };
    const forgedJoin = c5.hex(c5.wrap((() => { const b = c5.unwrap(c5.unhex(jrq.frame)); b[100] ^= 1; return b; })()));
    same((await C.call('admit', { join_request: forgedJoin, now: at(0) })).verdict, 'refuse:signature', `${label}: join request with altered keys`);
    same((await C.call('state')).view, c0.view, `${label}: a refused join request leaves the view`);
    const { r: adm, st: c1 } = await step(C, 'admit', 'admit', { join_request: jrq.frame, now: at(0) });
    need(c1.view.seq === 2 && c1.members === 2 && c1.send.n === 0, `creator after admit ${JSON.stringify(c1)}`);
    same((await C.call('admit', { join_request: jrq.frame, now: at(1) })).verdict, 'refuse:member', `${label}: a replayed join request after admission`);
    same((await C.call('state')).view, c1.view, `${label}: the replay leaves the view`);

    // 3. Before the joiner is admitted nothing installs; a view that does not carry the approval's digest or the joiner's identity keeps it pending.
    const j1 = await J.call('receive', { frame: adm.key, now: at(1) });
    same(j1.verdict, 'hold:pending', `${label}: keys before admission`);
    same((await J.call('state')).decaps, 0, `${label}: no decapsulation before admission`);
    const auth = c5.hex(c5.unwrap(c5.unhex(adm.view)).slice(74, 106));
    need(auth === invite.authority, 'the view is signed under the invitation key');
    // a view of another authority, with the joiner's identity and the right digest of nothing: refused, still pending
    const forged = c5.hex(await c5.build('view', { room_id: invite.room_id, incarnation: invite.incarnation, rules_hash: invite.rules_hash, authority_seed: c5.hex(stream('forger')(32)), seq: '0000000000000002', pred: '00'.repeat(32), members: [jr.identity] }));
    const fv = await J.call('receive', { frame: forged, now: at(1) });
    need(fv.verdict.startsWith('refuse:') || fv.verdict.startsWith('pending:'), `a foreign view is not admission (${fv.verdict})`);
    same((await J.call('state')).phase, 'pending', `${label}: still pending after a foreign view`);

    const first = order === 'approval-first' ? [['approval', adm.approval], ['view', adm.view]] : [['view', adm.view], ['approval', adm.approval]];
    const a1 = await step(J, `deliver ${first[0][0]}`, 'receive', { frame: first[0][1], now: at(1) });
    same(a1.st.phase, 'pending', `${label}: pending after only the ${first[0][0]}`);
    same(a1.r.verdict, first[0][0] === 'approval' ? 'approval-verified' : 'pending:approval', `${label}: verdict of the ${first[0][0]} alone`);
    if (order === 'approval-first') {
      // With the approval held, a view signed by the authority that does not match it is refused and the client stays pending.
      const tidy = { room_id: invite.room_id, incarnation: invite.incarnation, rules_hash: invite.rules_hash, authority_seed: c5.hex(seedsOf('c').authority), seq: '0000000000000002', pred: c0.view.chk };
      const otherSet = await c5.build('view', { ...tidy, members: [invite.creator.identity, jr.identity, 'ab'.repeat(32)].sort() });
      const noJoiner = await c5.build('view', { ...tidy, members: [invite.creator.identity] });
      same((await J.call('receive', { frame: c5.hex(otherSet), now: at(1) })).verdict, 'refuse:view-digest', `${label}: a view that is not the one approved`);
      same((await J.call('receive', { frame: c5.hex(noJoiner), now: at(1) })).verdict, 'refuse:membership', `${label}: a view without the joiner`);
      same((await J.call('state')).phase, 'pending', `${label}: still pending after the foreign views`);
    }
    const a2 = await step(J, `deliver ${first[1][0]}`, 'receive', { frame: first[1][1], now: at(2) });
    same(a2.r.verdict, 'admitted', `${label}: both together admit`);
    need(a2.st.phase === 'member' && a2.st.view.seq === 2 && a2.st.view.chk === c1.view.chk, `joiner adopted the creator's view ${JSON.stringify(a2.st)}`);
    need(a2.r.out.length === 1, 'the admitted joiner emits its own keys');
    const keyJ = a2.r.out[0];

    // 4. Installation of keys. Items that are not for the receiver or whose signature fails never reach the decapsulator.
    const toOther = editKey(adm.key, (k) => { k.items[0].to = c5.unhex('ab'.repeat(32)); });
    const badSig = editKey(adm.key, (k) => { k.items[0].sig[3] ^= 1; });
    const stranger = editKey(adm.key, (k) => { k.frm = c5.unhex('cd'.repeat(32)); });
    const oldChk = editKey(adm.key, (k) => { k.chk = c5.unhex('ef'.repeat(32)); });
    const before = await J.call('state');
    for (const [name, f, want] of [['to another recipient', toOther, 'refuse:recipient'], ['invalid signature', badSig, 'refuse:signature'], ['sender outside the view', stranger, 'refuse:sender'], ['unknown checkpoint', oldChk, 'hold:unknown-no-signal']]) {
      const r = await J.call('receive', { frame: f, now: at(3) });
      const st = await J.call('state');
      if (name === 'unknown checkpoint') need(r.verdict.startsWith('hold:unknown') || r.verdict.startsWith('refuse:signature'), `${name}: ${r.verdict}`);
      else same(r.verdict, want, `${label}: ${name}`);
      same(st.decaps, 0, `${label}: ${name} does not reach the decapsulator`);
      same(st.chains, before.chains, `${label}: ${name} installs nothing`);
    }
    const k1 = await step(J, 'install creator keys', 'receive', { frame: adm.key, now: at(3) });
    same(k1.r.verdict, 'accept', `${label}: honest keys`);
    same(k1.st.decaps, 1, `${label}: one decapsulation for the honest item`);
    need(Object.keys(k1.st.chains).length === 1, 'one chain installed');
    const k1b = await step(J, 'the same keys again', 'receive', { frame: adm.key, now: at(3) });
    same(k1b.r.verdict, 'refuse:stale', `${label}: the same generation again changes nothing`);
    same(k1b.st.chains, k1.st.chains, `${label}: chain unchanged by a repeated item`);
    const kc = await step(C, 'install joiner keys', 'receive', { frame: keyJ, now: at(3) });
    same(kc.r.verdict, 'accept', `${label}: the creator installs the joiner's keys`);
    same(kc.st.decaps, 1, `${label}: one decapsulation at the creator`);

    // 5. Records, two each way. A duplicate and a rejection leave chain and index as they were; the next valid record is delivered.
    const send = async (who, text, dt) => (await step(who, `send ${text}`, 'send', { text: txt(text), now: at(dt) })).r.frame;
    const recv = async (who, frame, dt, name) => step(who, name, 'receive', { frame, now: at(dt) });
    const m1 = await send(C, 'one', 4); const m2 = await send(C, 'two', 5);
    const d1 = await recv(J, m1, 6, 'deliver one');
    same([d1.r.verdict, d1.r.text], ['accept', txt('one')], `${label}: first record`);
    const d2 = await recv(J, m2, 6, 'deliver two');
    same([d2.r.verdict, d2.r.text], ['accept', txt('two')], `${label}: second record`);
    const dup = await recv(J, m2, 6, 'duplicate of two');
    same(dup.r.verdict, 'duplicate', `${label}: duplicate`);
    same(dup.st.chains, d2.st.chains, `${label}: duplicate leaves chain and index`);
    const m3 = await send(C, 'three', 7);
    const bad = await recv(J, editRecord(m3, (r) => { r.ct[5] ^= 1; }), 7, 'altered three');
    same(bad.r.verdict, 'refuse:signature', `${label}: altered record`);
    same(bad.st.chains, d2.st.chains, `${label}: rejected record leaves chain and index`);
    const wrongChain = await recv(J, editRecord(m3, (r) => { r.g = c5.u32(9); }), 7, 'another generation');
    same(wrongChain.st.chains, d2.st.chains, `${label}: a record of a generation never installed leaves the chain`);
    need(wrongChain.r.verdict.startsWith('hold:') || wrongChain.r.verdict.startsWith('refuse:'), `another generation: ${wrongChain.r.verdict}`);
    const d3 = await recv(J, m3, 7, 'deliver three');
    same([d3.r.verdict, d3.r.text], ['accept', txt('three')], `${label}: the next valid record is delivered`);
    need(d3.st.chains[Object.keys(d3.st.chains)[0]].n === 3, 'index after three records is 3');
    // Records signed by the creator that the chain key does not open: refused after the signature, and chain and index stay.
    const csd = seedsOf('c');
    const signedWrong = (n, g = 1) => c5.build('record', { from_seed: c5.hex(csd.id), room_id: invite.room_id, incarnation: invite.incarnation, rules_hash: invite.rules_hash, chk: c1.view.chk,
      g: c5.hex(c5.u32(g)), n: c5.hex(c5.u32(n)), ck: 'aa'.repeat(32), nonce: '00'.repeat(12), members: [invite.creator.identity, jr.identity].sort(), payload: txt('x') }).then(c5.hex);
    for (const [name, n, want] of [['the next index', 3, 'refuse:aead'], ['an index ahead, within the skip', 10, 'refuse:aead'], ['an index too far ahead', 3 + 65, 'refuse:gap']]) {
      const r = await recv(J, await signedWrong(n), 7, `signed record, wrong key, ${name}`);
      same(r.r.verdict, want, `${label}: signed record with the wrong key, ${name}`);
      same(r.st.chains, d3.st.chains, `${label}: chain and index stay after ${name}`);
    }
    const j1m = await send(J, 'back one', 8); const j2m = await send(J, 'back two', 9);
    same((await recv(C, j1m, 10, 'creator gets one')).r.text, txt('back one'), `${label}: first record from the joiner`);
    same((await recv(C, j2m, 10, 'creator gets two')).r.text, txt('back two'), `${label}: second record from the joiner`);
    same((await recv(C, j1m, 10, 'creator, duplicate')).r.verdict, 'duplicate', `${label}: duplicate at the creator`);
    // Cover (W21): a pad is a record like any other, sealed with no text. Accepted, it moves the sender's chain; again, it is a duplicate.
    const pad = c5.hex(c5.encodePayload({ kind: 'pad' }));
    const padFrame = (await step(J, 'send a pad', 'send', { text: pad, now: at(10) })).r.frame;
    const dp = await recv(C, padFrame, 10, 'creator gets the pad');
    same([dp.r.verdict, dp.r.payload?.kind, dp.r.text], ['accept', 'pad', pad], `${label}: a pad is accepted, its payload the kind byte alone`);
    need(Object.values(dp.st.chains).some((ch) => ch.n === 3), `the pad moved the joiner's chain to index 3: ${JSON.stringify(dp.st.chains)}`);
    same((await recv(C, padFrame, 10, 'creator, the pad again')).r.verdict, 'duplicate', `${label}: a pad again is a duplicate`);

    // 6. The lease. The joiner's lease began at the send of its join request (reading 0), not at admission. A request goes out after one period; the answer renews the deadline from the SEND of that
    // request. A later request without answer leaves that deadline in force while authentic records keep arriving, and the session ends at it.
    const p = PARAMS;
    const tk = async (dt, name) => step(J, name, 'tick', { now: at(dt) });
    const q1 = await tk(p.period, 'first request');
    need(q1.r.status === 'active' && q1.r.out.length === 1 && q1.r.pending === 1, `first request goes out ${JSON.stringify(frames(q1.r))} ${q1.r.pending}`);
    const sentAt1 = p.period;
    const mid = await send(C, 'while pending', sentAt1 + 5);
    const dm = await recv(J, mid, sentAt1 + 6, 'record while pending');
    same(dm.r.verdict, 'accept', `${label}: authentic record while a request is pending`);
    same(dm.st.lease.deadline, p.window, `${label}: peer records do not move the deadline`);
    const ans = await step(C, 'creator answers the request', 'receive', { frame: q1.r.out[0], now: at(sentAt1 + 7) });
    need(ans.r.out.length === 1, 'the creator answers with a lease frame');
    const replay = await C.call('receive', { frame: q1.r.out[0], now: at(sentAt1 + 7) });
    same([replay.verdict, replay.out.length], ['refuse:replay', 0], `${label}: the last answered request replayed is not answered again`);
    const got = await step(J, 'renewal', 'receive', { frame: ans.r.out[0], now: at(sentAt1 + 8) });
    same(got.r.verdict, 'accept', `${label}: the lease answer`);
    same([got.st.lease.deadline, got.st.lease.pending], [sentAt1 + p.window, null], `${label}: the deadline follows the send of the answered request`);
    const again = await recv(J, ans.r.out[0], sentAt1 + 9, 'the same answer again');
    same(again.st.lease, got.st.lease, `${label}: a repeated answer changes nothing`);
    const sentAt2 = sentAt1 + p.period;
    const q2 = await tk(sentAt2, 'second request');
    need(q2.r.pending === 2 && q2.r.out.length === 1, 'second request goes out');
    same(q2.st.lease.deadline, sentAt1 + p.window, `${label}: a pending request leaves the last renewal in force`);

    // W17: the creator answers a counter only above the highest it answered for that identity, and moves the highest only after a valid request.
    // The answers produced here are not delivered to the joiner, so the expiry below is unchanged.
    const lq = (f) => c5.unwrap(c5.unhex(f));
    const counterOf = (f) => Number(BigInt(`0x${c5.hex(lq(f).slice(106, 114))}`));
    same([counterOf(q1.r.out[0]), counterOf(q2.r.out[0])], [1, 2], `${label}: the counters of the first two requests`);
    const jid = c5.hex(lq(q2.r.out[0]).slice(42, 74));
    const forge = async (c, nonce, badSig = false) => {
      const f = await c5.build('lreq', { room_id: invite.room_id, incarnation: invite.incarnation, from_seed: c5.hex(seedsOf('j').id), chk: c5.hex(lq(q2.r.out[0]).slice(74, 106)),
        c: c5.hex(c5.u64(c)), nonce });
      return badSig ? c5.hex(c5.wrap((() => { const b = c5.unwrap(f); b[150] ^= 1; return b; })())) : c5.hex(f);
    };
    const ans2 = await step(C, 'creator answers the second request', 'receive', { frame: q2.r.out[0], now: at(sentAt2 + 1) });
    same([ans2.r.verdict, ans2.r.out.length, ans2.st.answered[jid]], ['accept', 1, '0000000000000002'], `${label}: two consecutive requests are answered`);
    for (const [name, frame, want] of [['the first request again', q1.r.out[0], 'refuse:replay'], ['the same counter with another nonce', await forge(2, 'cd'.repeat(16)), 'refuse:replay'],
      ['counter 3 with an invalid signature', await forge(3, 'ef'.repeat(16), true), 'refuse:signature']]) {
      const r = await C.call('receive', { frame, now: at(sentAt2 + 2) });
      same([r.verdict, r.out.length], [want, 0], `${label}: ${name}`);
      same((await C.call('state')).answered, ans2.st.answered, `${label}: ${name} leaves the highest counter`);
    }
    const ans3 = await step(C, 'counter 3 after the refused one', 'receive', { frame: await forge(3, 'ef'.repeat(16)), now: at(sentAt2 + 3) });
    same([ans3.r.verdict, ans3.r.out.length, ans3.st.answered[jid]], ['accept', 1, '0000000000000003'], `${label}: a refused signature did not consume counter 3`);
    let n = 0;
    for (const dt of [sentAt2 + 30, sentAt2 + 90, sentAt1 + p.window - 2]) {
      const m = await send(C, `peer ${n++}`, dt);
      const dr = await recv(J, m, dt + 1, `record at ${dt}`);
      same(dr.r.verdict, 'accept', `${label}: authentic record at ${dt}`);
      same(dr.st.lease.deadline, sentAt1 + p.window, `${label}: still the old deadline at ${dt}`);
      need(dr.st.lease.pending !== null, `request still pending at ${dt}`);
    }
    const late = await send(C, 'after the deadline', sentAt1 + p.window + 1);
    const ex = await tk(sentAt1 + p.window + 1, 'deadline passes');
    same(ex.st.phase, 'terminal', `${label}: the session ends at the deadline of the last renewal`);
    const dl = await recv(J, late, sentAt1 + p.window + 2, 'record after expiry');
    same(dl.r.verdict, 'refuse:terminal', `${label}: nothing is delivered after expiry`);
    const sl = await J.call('send', { text: txt('too late'), now: at(sentAt1 + p.window + 3) });
    same(sl.verdict, 'refuse:terminal', `${label}: nothing is sent after expiry`);
  } finally {
    C.close(); J.close();
  }
  return log;
}

async function group(label, Creator, First, Second, order) {
  const log = [];
  const at = (dt) => ({ mono: dt, wall: 1000 + dt });
  const step = async (who, tag, name, op, args) => {
    const r = await who.call(op, args);
    const st = await who.call('state');
    log.push({ who: tag, name, out: digest(frames(r)), verdict: r.verdict, text: r.text, state: st });
    return { r, st };
  };
  const C = new Creator('creator', 'gc');
  const invite = await C.call('invite');
  const A = new First('joiner', 'ga', invite);
  const B = new Second('joiner', 'gb', invite);
  const need = (cond, msg) => ok(cond, `${label}: ${msg}`);
  const unchanged = async (who, before, msg) => same(await who.call('state'), before, `${label}: ${msg} leaves the state`);
  const recv = (who, tag, frame, dt, name) => step(who, tag, name, 'receive', { frame, now: at(dt) });
  const send = async (who, tag, text, dt) => (await step(who, tag, `send ${text}`, 'send', { text: txt(text), now: at(dt) })).r;
  try {
    // A joins; C and A install each other's keys.
    const ja = (await step(A, 'a', 'join request', 'join_request', { now: at(0) })).r.frame;
    const admA = (await step(C, 'c', 'admit a', 'admit', { join_request: ja, now: at(0) })).r;
    await recv(A, 'a', admA.approval, 1, 'approval');
    const inA = await recv(A, 'a', admA.view, 1, 'view');
    same(inA.r.verdict, 'admitted', `${label}: a admitted`);
    same((await recv(C, 'c', inA.r.out[0], 2, 'keys of a')).r.verdict, 'accept', `${label}: c installs a`);
    same((await recv(A, 'a', admA.key, 2, 'keys of c')).r.verdict, 'accept', `${label}: a installs c`);
    const idA = c5.hex(c5.parseJoin(c5.unwrap(c5.unhex(ja))).identity);

    // B joins: view V3. A learns B's keys from B's join request and seals its chain to B after its own announcement; B learns A's keys from that
    // announcement. With `approval-first` the forwarded join request reaches A before view 3, as on the relay: it waits and is taken at the adoption.
    const jb = (await step(B, 'b', 'join request', 'join_request', { now: at(3) })).r.frame;
    const idB = c5.hex(c5.parseJoin(c5.unwrap(c5.unhex(jb))).identity);
    const admB = (await step(C, 'c', 'admit b', 'admit', { join_request: jb, now: at(3) })).r;
    await recv(B, 'b', admB.approval, 4, 'approval');
    const inB = await recv(B, 'b', admB.view, 4, 'view');
    same([inB.r.verdict, inB.r.out.length], ['admitted', 1], `${label}: b admitted, keys for c only`);
    let fromA;
    if (order === 'view-first') {
      const v3 = await recv(A, 'a', admB.view, 5, 'view 3');
      same([v3.r.verdict, v3.r.out.length], ['accept', 1], `${label}: a adopts view 3 and seals again to c`);
      const j = await recv(A, 'a', jb, 5, 'join of b');
      same([j.r.verdict, j.r.out.length], ['accept', 2], `${label}: a sends its announcement and seals to b`);
      fromA = j.r.out;
    } else {
      const w = await recv(A, 'a', jb, 5, 'join of b before its view');
      same([w.r.verdict, w.r.out, w.st.waiting.length], ['hold:not-member', [], 1], `${label}: a keeps a join request before its view`);
      const w2 = await recv(A, 'a', jb, 5, 'join of b before its view, again');
      same([w2.r.verdict, w2.st.waiting.length], ['hold:not-member', 1], `${label}: the same join request is kept once`);
      const v3 = await recv(A, 'a', admB.view, 5, 'view 3');
      same([v3.r.verdict, v3.r.out.length, v3.st.waiting.length], ['accept', 3, 0], `${label}: a adopts view 3, seals again to c, takes the waiting join, announces and seals to b`);
      same((await recv(C, 'c', v3.r.out[0], 5, 'a\'s chain again')).r.verdict, 'refuse:stale', `${label}: c already holds a's chain`);
      fromA = v3.r.out.slice(1);
    }
    same(c5.unwrap(c5.unhex(fromA[0]))[0], c5.T.announce, `${label}: a's announcement comes before its Keys`);
    const again = await A.call('receive', { frame: jb, now: at(5) });
    same([again.verdict, again.out.length], ['duplicate', 0], `${label}: a replayed join is not sealed to twice`);
    const jbx = c5.hex(await c5.build('join', { room_id: invite.room_id, incarnation: invite.incarnation, from_seed: c5.hex(seedsOf('gb').id), e: '00000001',
      keys: 'ab'.repeat(c5.JOIN_KEYS), challenge: '00'.repeat(32) }));
    same((await A.call('receive', { frame: jbx, now: at(5) })).verdict, 'refuse:equivocation', `${label}: other keys under b's identity`);
    const keyAB = fromA[1];
    const kBA = await recv(B, 'b', fromA[0], 6, 'announcement of a');
    same([kBA.r.verdict, kBA.r.out.length], ['accept', 1], `${label}: b takes a's keys from its announcement and seals to a`);
    same((await recv(B, 'b', ja, 6, 'join of a, late')).r.verdict, 'duplicate', `${label}: a's own join request after its announcement changes nothing`);
    same((await recv(B, 'b', admB.key, 6, 'keys of c')).r.verdict, 'accept', `${label}: b installs c`);
    same((await recv(B, 'b', keyAB, 6, 'keys of a')).r.verdict, 'accept', `${label}: b installs a`);
    same((await recv(C, 'c', inB.r.out[0], 6, 'keys of b')).r.verdict, 'accept', `${label}: c installs b`);
    same((await recv(A, 'a', kBA.r.out[0], 6, 'keys of b')).r.verdict, 'accept', `${label}: a installs b`);

    // One record from each, under view 3.
    const c1 = await send(C, 'c', 'c one', 7);
    const a1 = await send(A, 'a', 'a one', 7);
    const b1 = await send(B, 'b', 'b one', 7);
    for (const [who, tag, f, text] of [[A, 'a', c1, 'c one'], [B, 'b', c1, 'c one'], [C, 'c', a1, 'a one'], [B, 'b', a1, 'a one'], [C, 'c', b1, 'b one'], [A, 'a', b1, 'b one']]) {
      const d = await recv(who, tag, f.frame, 8, `deliver ${text}`);
      same([d.r.verdict, d.r.text], ['accept', txt(text)], `${label}: ${tag} gets ${text}`);
    }
    const lateC = await send(C, 'c', 'c late', 9);

    // C removes B: view 4 and a new generation, sealed to A only.
    const rm = await step(C, 'c', 'remove b', 'remove', { identity: idB, now: at(10) });
    same([rm.r.verdict, rm.r.out.length, rm.st.members, rm.st.send.g, rm.st.send.n], ['accept', 1, 2, 2, 0], `${label}: c removes b and rotates`);
    need(!(idB in rm.st.chains), 'c drops the chain of b');
    same((await C.call('admit', { join_request: jb, now: at(10) })).verdict, 'refuse:member', `${label}: b's join replayed after removal`);
    const keyCA2 = rm.r.out[0];
    const c2 = await send(C, 'c', 'c two', 11);

    // B has not adopted view 4: the new generation stays closed to it.
    const bBefore = await B.call('state');
    same((await B.call('receive', { frame: keyCA2, now: at(11) })).verdict, 'refuse:recipient', `${label}: b gets the new keys of c for a`);
    same((await B.call('receive', { frame: c2.frame, now: at(11) })).verdict, 'hold:unknown-no-signal', `${label}: b gets a record of the new view`);
    await unchanged(B, bBefore, 'the new generation at b');
    const b2 = await send(B, 'b', 'b after', 11);

    // A: a record of the new generation before its keys waits; then view 4, rotation, and the new keys.
    const aBefore = await A.call('state');
    same((await A.call('receive', { frame: c2.frame, now: at(12) })).verdict, 'hold:unknown-no-signal', `${label}: a record of view 4 before view 4`);
    await unchanged(A, aBefore, 'a record of view 4 before view 4');
    const v4 = await recv(A, 'a', rm.r.view, 12, 'view 4');
    same([v4.r.verdict, v4.r.out.length, v4.st.members, v4.st.send.g, v4.st.send.n], ['accept', 1, 2, 2, 0], `${label}: a adopts view 4 and rotates`);
    need(!(idB in v4.st.chains), 'a drops the chain of b');
    const early = await recv(A, 'a', c2.frame, 12, 'c two before its keys');
    same(early.r.verdict, 'hold:no-chain', `${label}: a record of generation 2 before its keys`);
    same((await recv(A, 'a', keyCA2, 13, 'keys of c, generation 2')).r.verdict, 'accept', `${label}: a installs generation 2 of c`);
    same((await recv(C, 'c', v4.r.out[0], 13, 'keys of a, generation 2')).r.verdict, 'accept', `${label}: c installs generation 2 of a`);
    const got = await recv(A, 'a', c2.frame, 13, 'c two');
    same([got.r.verdict, got.r.text], ['accept', txt('c two')], `${label}: a reads generation 2`);
    same((await recv(A, 'a', lateC.frame, 13, 'late record of view 3')).r.verdict, 'classify:earlier', `${label}: a record of view 3 after view 4`);
    same((await recv(A, 'a', b2.frame, 13, 'record of b after removal')).r.verdict, 'refuse:sender', `${label}: a record of b after removal, at a`);
    same((await recv(C, 'c', b2.frame, 13, 'record of b after removal')).r.verdict, 'refuse:sender', `${label}: a record of b after removal, at c`);
    const a2 = await send(A, 'a', 'a two', 14);
    const backC = await recv(C, 'c', a2.frame, 14, 'a two');
    same([backC.r.verdict, backC.r.text], ['accept', txt('a two')], `${label}: c reads generation 2 of a`);

    // B adopts view 4: removed, terminal, nothing more.
    const gone = await recv(B, 'b', rm.r.view, 15, 'view 4');
    same([gone.r.verdict, gone.st.phase, gone.st.chains, gone.st.send], ['removed', 'terminal', {}, null], `${label}: b is removed and erased`);
    same((await B.call('send', { text: txt('x'), now: at(15) })).verdict, 'refuse:terminal', `${label}: b sends nothing after removal`);
  } finally {
    C.close(); A.close(); B.close();
  }
  return log;
}

// W17 across views: A's lease-request counter keeps growing when the view changes (a member added, then removed), and the creator still refuses a
// request of an earlier view whose counter it has passed.
async function counterAcrossViews(label, Creator, First, Second) {
  const log = [];
  const at = (dt) => ({ mono: dt, wall: 1000 + dt });
  const step = async (who, tag, name, op, args) => {
    const r = await who.call(op, args);
    const st = await who.call('state');
    log.push({ who: tag, name, out: digest(frames(r)), verdict: r.verdict, state: st });
    return { r, st };
  };
  const C = new Creator('creator', 'kc');
  const invite = await C.call('invite');
  const A = new First('joiner', 'ka', invite);
  const B = new Second('joiner', 'kb', invite);
  const field = (f, from, len) => c5.hex(c5.unwrap(c5.unhex(f)).slice(from, from + len));
  try {
    const ja = (await step(A, 'a', 'join request', 'join_request', { now: at(0) })).r.frame;
    const idA = field(ja, 42, 32);
    const admA = (await step(C, 'c', 'admit a', 'admit', { join_request: ja, now: at(0) })).r;
    await step(A, 'a', 'approval', 'receive', { frame: admA.approval, now: at(1) });
    same((await step(A, 'a', 'view 2', 'receive', { frame: admA.view, now: at(1) })).r.verdict, 'admitted', `${label}: a admitted`);
    const reqs = [];
    const ask = async (t, viewName) => {
      const q = await step(A, 'a', `request under ${viewName}`, 'tick', { now: at(t) });
      same(q.r.out.length, 1, `${label}: a request goes out under ${viewName}`);
      same(field(q.r.out[0], 74, 32), q.st.view.chk, `${label}: the request carries ${viewName}`);
      const ans = await step(C, 'c', `answer under ${viewName}`, 'receive', { frame: q.r.out[0], now: at(t) });
      same([ans.r.verdict, ans.r.out.length], ['accept', 1], `${label}: the creator answers under ${viewName}`);
      same((await step(A, 'a', `renewal under ${viewName}`, 'receive', { frame: ans.r.out[0], now: at(t + 1) })).r.verdict, 'accept', `${label}: renewal under ${viewName}`);
      reqs.push(q.r.out[0]);
      return ans.st;
    };
    await ask(PARAMS.period, 'view 2');
    const jb = (await step(B, 'b', 'join request', 'join_request', { now: at(61) })).r.frame;
    const admB = (await step(C, 'c', 'admit b', 'admit', { join_request: jb, now: at(61) })).r;
    same((await step(A, 'a', 'view 3', 'receive', { frame: admB.view, now: at(62) })).r.verdict, 'accept', `${label}: a adopts view 3`);
    await ask(2 * PARAMS.period, 'view 3');
    const rm = await step(C, 'c', 'remove b', 'remove', { identity: field(jb, 42, 32), now: at(122) });
    same((await step(A, 'a', 'view 4', 'receive', { frame: rm.r.view, now: at(123) })).r.verdict, 'accept', `${label}: a adopts view 4`);
    const last = await ask(3 * PARAMS.period, 'view 4');
    same(reqs.map((f) => field(f, 106, 8)), ['0000000000000001', '0000000000000002', '0000000000000003'], `${label}: the counter is not reset by a change of view`);
    same(last.answered[idA], '0000000000000003', `${label}: the creator's highest counter for a`);
    const old = await C.call('receive', { frame: reqs[1], now: at(181) });
    same([old.verdict, old.out.length], ['refuse:replay', 0], `${label}: a request of view 3 replayed under view 4`);
    same((await C.call('state')).answered, last.answered, `${label}: the replay leaves the highest counter`);
  } finally {
    C.close(); A.close(); B.close();
  }
  return log;
}

// W17 at the limit: the joiner's counter starts at 2^64-2, so its next request carries 2^64-1 and is answered. The renewal after it has no counter left:
// the session ends, the receive chain it held is erased, nothing goes out then, and every later call is refused with nothing out; the creator's highest
// counter stays at 2^64-1.
async function counterAtLimit(label, Creator, Joiner) {
  const log = [];
  const at = (dt) => ({ mono: dt, wall: 1000 + dt });
  const step = async (who, tag, name, op, args) => {
    const r = await who.call(op, args);
    const st = await who.call('state');
    log.push({ who: tag, name, out: digest(frames(r)), verdict: r.verdict, state: st });
    return { r, st };
  };
  const field = (f, from, len) => c5.hex(c5.unwrap(c5.unhex(f)).slice(from, from + len));
  const C = new Creator('creator', 'lc');
  const invite = await C.call('invite');
  const J = new Joiner('joiner', 'lj', invite);
  try {
    const jf = (await step(J, 'j', 'join request', 'join_request', { now: at(0) })).r.frame;
    const id = field(jf, 42, 32);
    const adm = (await step(C, 'c', 'admit', 'admit', { join_request: jf, now: at(0) })).r;
    await step(J, 'j', 'approval', 'receive', { frame: adm.approval, now: at(1) });
    same((await step(J, 'j', 'view 2', 'receive', { frame: adm.view, now: at(1) })).r.verdict, 'admitted', `${label}: admitted`);
    const keys = await step(J, 'j', 'creator keys', 'receive', { frame: adm.key, now: at(2) });
    same([keys.r.verdict, Object.keys(keys.st.chains).length], ['accept', 1], `${label}: a receive chain is installed`);
    await J.call('set_counter', { counter: 'fffffffffffffffe' });
    const q = await step(J, 'j', 'last request', 'tick', { now: at(PARAMS.period) });
    same((q.r.out ?? []).length, 1, `${label}: the last request goes out`);
    same(field(q.r.out[0], 106, 8), 'ffffffffffffffff', `${label}: it carries 2^64-1`);
    const ans = await step(C, 'c', 'answer', 'receive', { frame: q.r.out[0], now: at(PARAMS.period) });
    same([ans.r.verdict, ans.r.out.length, ans.st.answered[id]], ['accept', 1, 'ffffffffffffffff'], `${label}: the creator answers 2^64-1`);
    const ren = await step(J, 'j', 'renewal', 'receive', { frame: ans.r.out[0], now: at(PARAMS.period + 1) });
    same([ren.r.verdict, ren.st.chains], ['accept', keys.st.chains], `${label}: renewed, the receive chain still held`);
    const end = await step(J, 'j', 'exhausted', 'tick', { now: at(2 * PARAMS.period) });
    same([end.r.verdict, end.r.out ?? []], ['terminal:exhausted', []], `${label}: the next renewal ends the session with no frame`);
    same([end.st.phase, end.st.send, end.st.chains, end.st.lease], ['terminal', null, {}, null], `${label}: keys erased, no lease`);
    for (const [op, args] of [['tick', { now: at(3 * PARAMS.period) }], ['tick', { now: at(4 * PARAMS.period) }], ['send', { text: txt('after the end'), now: at(4 * PARAMS.period) }]]) {
      const r = (await step(J, 'j', `${op} after the end`, op, args)).r;
      same([r.verdict, r.out], ['refuse:terminal', []], `${label}: ${op} after the end is refused and emits nothing`);
    }
    same((await C.call('state')).answered, ans.st.answered, `${label}: the creator's highest counter stays`);
  } finally {
    C.close(); J.close();
  }
  return log;
}

// W6 and W11: A holds view 3 when the Keys of C's new generation for view 4 arrive. A verifies the signature, queues the frame, asks for view 4 and
// installs the keys only after adopting it; the bench delivers the Keys once. Modes: `answered` (C serves the view), `expired` (the answer comes after
// the 30 s of the queue: the frame is dropped), `bounds` (4 queued frames per sender, 4 view requests per missing view, one answer per 10 s).
async function recovery(label, Creator, Member, mode) {
  const log = [];
  const at = (dt) => ({ mono: dt, wall: 1000 + dt });
  const step = async (who, tag, name, op, args) => {
    const r = await who.call(op, args);
    const st = await who.call('state');
    log.push({ who: tag, name, out: digest(frames(r)), verdict: r.verdict, text: r.text, state: st });
    return { r, st };
  };
  const field = (f, from, len) => c5.hex(c5.unwrap(c5.unhex(f)).slice(from, from + len));
  const kind = (f) => c5.unwrap(c5.unhex(f))[0];
  const vreqs = (out) => (out ?? []).filter((f) => kind(f) === c5.T.vreq);
  const tag = `w6${mode}`;
  const C = new Creator('creator', `${tag}c`);
  const invite = await C.call('invite');
  const A = new Member('joiner', `${tag}a`, invite);
  const B = new JsParty('joiner', `${tag}b`, invite);
  // Keys signed by C under a checkpoint A does not know: the signature verifies, the AEAD is never reached.
  const forged = (i) => c5.build('key', { from_seed: c5.hex(seedsOf(`${tag}c`).id), room_id: invite.room_id, incarnation: invite.incarnation, rules_hash: invite.rules_hash,
    chk: c5.hex(createHash('sha256').update(`unknown/${i}`).digest()), se: '00000001', g: '00000009', n: '00000000', x_ss: '11'.repeat(32), m_ss: '22'.repeat(32),
    items: [{ to: idA, re: '00000001', kct: '33'.repeat(1088), nonce: '44'.repeat(12), pt: '55'.repeat(64) }] }).then(c5.hex);
  const queueOf = async (frames) => Promise.all(frames.map(async (f) => c5.hex(await c5.sha256(c5.unwrap(c5.unhex(f))))));
  let idA;
  try {
    const ja = (await step(A, 'a', 'join request', 'join_request', { now: at(0) })).r.frame;
    idA = field(ja, 42, 32);
    const admA = (await step(C, 'c', 'admit a', 'admit', { join_request: ja, now: at(0) })).r;
    await step(A, 'a', 'approval', 'receive', { frame: admA.approval, now: at(1) });
    const inA = await step(A, 'a', 'view 2', 'receive', { frame: admA.view, now: at(1) });
    same((await step(C, 'c', 'keys of a', 'receive', { frame: inA.r.out[0], now: at(2) })).r.verdict, 'accept', `${label}: c installs a`);
    same((await step(A, 'a', 'keys of c', 'receive', { frame: admA.key, now: at(2) })).r.verdict, 'accept', `${label}: a installs c`);
    const jb = await B.call('join_request', { now: at(3) });
    const admB = (await step(C, 'c', 'admit b', 'admit', { join_request: jb.frame, now: at(3) })).r;
    same((await step(A, 'a', 'view 3', 'receive', { frame: admB.view, now: at(4) })).r.verdict, 'accept', `${label}: a adopts view 3`);
    const idC = invite.creator.identity;
    const rm = await step(C, 'c', 'remove b', 'remove', { identity: field(jb.frame, 42, 32), now: at(10) });
    const keyCA2 = rm.r.out[0];
    const before = await A.call('state');
    same(before.chains[idC].g, 1, `${label}: a holds generation 1 of c`);

    if (mode === 'bounds') {
      const fs = [];
      for (let i = 0; i < 5; i++) fs.push(await forged(i));
      const first = await step(A, 'a', 'unknown keys 0', 'receive', { frame: fs[0], now: at(20) });
      same([first.r.verdict, vreqs(first.r.out).length], ['hold:unknown-signed', 1], `${label}: the first unknown keys ask once`);
      for (let i = 1; i < 5; i++) {
        const r = await step(A, 'a', `unknown keys ${i}`, 'receive', { frame: fs[i], now: at(20) });
        same([r.r.verdict, vreqs(r.r.out).length], ['hold:unknown-signed', 0], `${label}: no second request within 10 s (${i})`);
      }
      same((await A.call('state')).queue, await queueOf(fs.slice(1)), `${label}: four per sender, the oldest dropped`);
      same((await A.call('receive', { frame: fs[4], now: at(21) })).verdict, 'duplicate', `${label}: the same frame is queued once`);
      const late = await forged(5);
      const tick = async (t, want) => same(vreqs((await step(A, 'a', `tick ${t}`, 'tick', { now: at(t) })).r.out).length, want, `${label}: view requests at ${t}`);
      await tick(30, 1);
      const l = await step(A, 'a', 'unknown keys 5', 'receive', { frame: late, now: at(35) });
      same([l.r.verdict, vreqs(l.r.out).length], ['hold:unknown-signed', 0], `${label}: a new signal 5 s after a request asks nothing`);
      for (const [t, want] of [[40, 1], [50, 1], [59, 0], [64, 0]]) await tick(t, want);
      same((await A.call('state')).asking, { seq: 4, count: 4 }, `${label}: at most 4 requests for view 4`);
      same((await A.call('state')).queue, await queueOf([late]), `${label}: the frames of 20 expired at 50, the one of 35 is held`);
      // The responder: one answer per 10 s per requester, only views it keeps, only members of a kept view.
      const ask4 = c5.hex(await c5.build('vreq', { room_id: invite.room_id, incarnation: invite.incarnation, from_seed: c5.hex(seedsOf(`${tag}a`).id), seq: c5.hex(c5.u64(4)) }));
      for (const [t, f, want, n] of [[20, ask4, 'accept', 1], [29, ask4, 'refuse:rate', 0], [30, ask4, 'accept', 1]]) {
        const r = await step(C, 'c', `view request at ${t}`, 'receive', { frame: f, now: at(t) });
        same([r.r.verdict, r.r.out.length], [want, n], `${label}: view request at ${t}`);
      }
      const ask9 = c5.hex(await c5.build('vreq', { room_id: invite.room_id, incarnation: invite.incarnation, from_seed: c5.hex(seedsOf(`${tag}a`).id), seq: c5.hex(c5.u64(9)) }));
      same((await C.call('receive', { frame: ask9, now: at(45) })).verdict, 'refuse:not-held', `${label}: a view not kept`);
      const askB = c5.hex(await c5.build('vreq', { room_id: invite.room_id, incarnation: invite.incarnation, from_seed: c5.hex(seedsOf(`${tag}b`).id), seq: c5.hex(c5.u64(4)) }));
      const toB = await C.call('receive', { frame: askB, now: at(45) });
      same([toB.verdict, toB.out], ['accept', [rm.r.view]], `${label}: a removed member gets the view that removes it`);
      const askX = c5.hex(await c5.build('vreq', { room_id: invite.room_id, incarnation: invite.incarnation, from_seed: '66'.repeat(32), seq: c5.hex(c5.u64(4)) }));
      same((await C.call('receive', { frame: askX, now: at(45) })).verdict, 'refuse:sender', `${label}: a stranger asks`);
      return log;
    }

    const bad = flipAt(keyCA2, 4 + 79 + 700);
    same((await A.call('receive', { frame: bad, now: at(20) })).verdict, 'refuse:signature', `${label}: unknown keys with a bad signature`);
    same(await A.call('state'), before, `${label}: a bad signature queues nothing and asks nothing`);
    const held = await step(A, 'a', 'keys of view 4 at view 3', 'receive', { frame: keyCA2, now: at(20) });
    same([held.r.verdict, held.r.out.length, held.st.queue, held.st.asking, held.st.chains], ['hold:unknown-signed', 1, await queueOf([keyCA2]), { seq: 4, count: 1 }, before.chains],
      `${label}: queued, view 4 asked for, nothing installed`);
    const ask = held.r.out[0];
    same([kind(ask), field(ask, 42, 32), field(ask, 74, 8)], [c5.T.vreq, idA, '0000000000000004'], `${label}: the request names a and view 4`);
    const c2 = (await step(C, 'c', 'send c two', 'send', { text: txt('c two'), now: at(21) })).r;

    if (mode === 'expired') {
      const t49 = await step(A, 'a', 'tick 49', 'tick', { now: at(49) });
      same([vreqs(t49.r.out).length, t49.st.queue.length, t49.st.asking], [1, 1, { seq: 4, count: 2 }], `${label}: at 29 s the frame waits and the request is sent again`);
      // View 4 arrives at 30 s, with no tick in between: the frame has expired and is dropped at the adoption.
      const v4 = await step(A, 'a', 'view 4 at the expiry', 'receive', { frame: rm.r.view, now: at(50) });
      same([v4.r.verdict, v4.r.drained, v4.st.queue, v4.st.asking, v4.st.chains[idC].g], ['accept', [], [], null, 1], `${label}: view 4 adopted, the expired keys not installed`);
      same((await step(A, 'a', 'c two', 'receive', { frame: c2.frame, now: at(52) })).r.verdict, 'hold:no-chain', `${label}: generation 2 stays closed`);
      return log;
    }

    const ans = await step(C, 'c', 'view request', 'receive', { frame: ask, now: at(22) });
    same([ans.r.verdict, ans.r.out], ['accept', [rm.r.view]], `${label}: c answers with the signed view 4`);
    const v4 = await step(A, 'a', 'view 4', 'receive', { frame: ans.r.out[0], now: at(23) });
    same([v4.r.verdict, v4.r.drained, v4.st.queue, v4.st.asking, v4.st.chains[idC].g], ['accept', ['accept'], [], null, 2], `${label}: view 4 adopted, then the queued keys installed`);
    const got = await step(A, 'a', 'c two', 'receive', { frame: c2.frame, now: at(24) });
    same([got.r.verdict, got.r.text], ['accept', txt('c two')], `${label}: a reads generation 2`);
    same((await A.call('receive', { frame: keyCA2, now: at(25) })).verdict, 'refuse:stale', `${label}: the keys again after installation`);
  } finally {
    C.close(); A.close(); B.close();
  }
  return log;
}

// W8: receive keys of a later epoch replace the held ones only when a member of the held view signed them; the same epoch and keys again, an earlier
// epoch, other keys for the held epoch, a forged signature, a stranger and a join request of epoch 1 after an announcement all leave the state.
async function announce(label, Creator, Joiner) {
  const log = [];
  const at = (dt) => ({ mono: dt, wall: 1000 + dt });
  const step = async (who, tag, name, op, args) => {
    const r = await who.call(op, args);
    const st = await who.call('state');
    log.push({ who: tag, name, out: digest(frames(r)), verdict: r.verdict, state: st });
    return { r, st };
  };
  const C = new Creator('creator', 'w8c');
  const invite = await C.call('invite');
  const J = new Joiner('joiner', 'w8j', invite);
  const keysOf = async (i) => c5.hex(c5.cat(await c5.x25519Public(stream(`w8keys/${i}`)(32)), ml_kem768.keygen(stream(`w8kem/${i}`)(64)).publicKey));
  const ann = async (tag, e, keys, seed) => c5.hex(await c5.build('announce', { room_id: invite.room_id, incarnation: invite.incarnation,
    from_seed: c5.hex(seed ?? seedsOf(tag).id), e: c5.hex(c5.u32(e)), keys }));
  const keyHash = async (k) => c5.hex(await c5.sha256(c5.unhex(k)));
  try {
    const jf = (await step(J, 'j', 'join request', 'join_request', { now: at(0) })).r.frame;
    const idJ = field4(jf, 42, 32);
    const adm = (await step(C, 'c', 'admit', 'admit', { join_request: jf, now: at(0) })).r;
    await step(J, 'j', 'approval', 'receive', { frame: adm.approval, now: at(1) });
    same((await step(J, 'j', 'view 2', 'receive', { frame: adm.view, now: at(1) })).r.verdict, 'admitted', `${label}: admitted`);
    const c0 = await C.call('state');
    same(c0.peers[idJ].e, 1, `${label}: the creator holds the keys of epoch 1 from the join request`);
    const [k2, k3, k5] = [await keysOf(2), await keysOf(3), await keysOf(5)];
    const a2 = await ann('w8j', 2, k2);
    const up = await step(C, 'c', 'epoch 2', 'receive', { frame: a2, now: at(2) });
    same([up.r.verdict, up.r.out, up.st.peers[idJ]], ['accept', [], { e: 2, keys: await keyHash(k2) }], `${label}: a later epoch replaces the keys`);
    // The next Keys frame for J comes with a rotation: a third member joins and is removed. Its item for J names the epoch of the keys it was sealed to.
    const rotate = async (n, t) => {
      const B = new JsParty('joiner', `w8b${n}`, invite);
      const jb = (await B.call('join_request', { now: at(t) })).frame;
      await step(C, 'c', `admit b${n}`, 'admit', { join_request: jb, now: at(t) });
      const rm = await step(C, 'c', `remove b${n}`, 'remove', { identity: field4(jb, 42, 32), now: at(t) });
      B.close();
      const items = rm.r.out.flatMap((f) => c5.parseKey(c5.unwrap(c5.unhex(f))).items).filter((i) => c5.hex(i.to) === idJ);
      return { st: rm.st, re: items.map((i) => c5.hex(i.re)) };
    };
    const r1 = await rotate(1, 2);
    same(r1.re, ['00000002'], `${label}: the next Keys for j after epoch 2 has re = 2`);
    for (const [name, f, want] of [['the same announcement', a2, 'duplicate'], ['an earlier epoch', await ann('w8j', 1, k3), 'refuse:stale'],
      ['other keys for epoch 2', await ann('w8j', 2, k3), 'refuse:equivocation'], ['signed by another key', flipAt(a2, 4 + 1300), 'refuse:signature'],
      ['a stranger', await ann('w8x', 3, k3), 'refuse:sender'], ['the join request again', jf, 'refuse:stale']]) {
      const r = await C.call('receive', { frame: f, now: at(3) });
      same([r.verdict, r.out ?? []], [want, []], `${label}: ${name}`);
      same(await C.call('state'), r1.st, `${label}: ${name} leaves the state`);
    }
    same((await rotate(2, 3)).re, ['00000002'], `${label}: after the refused announcements re is still 2`);
    const skip = await step(C, 'c', 'epoch 5', 'receive', { frame: await ann('w8j', 5, k5), now: at(4) });
    same([skip.r.verdict, skip.st.peers[idJ]], ['accept', { e: 5, keys: await keyHash(k5) }], `${label}: a skipped epoch is accepted`);
    same((await C.call('receive', { frame: a2, now: at(5) })).verdict, 'refuse:stale', `${label}: epoch 2 after epoch 5`);
    const idC = invite.creator.identity;
    const fromC = await step(J, 'j', 'epoch 2 of the creator', 'receive', { frame: await ann('w8c', 2, k3), now: at(5) });
    same([fromC.r.verdict, fromC.st.peers[idC]], ['accept', { e: 2, keys: await keyHash(k3) }], `${label}: the joiner takes the creator's epoch 2`);
  } finally {
    C.close(); J.close();
  }
  return log;
}

// K-6: a member rotates its own receive keys and announces them. The creator's next Keys for it is sealed to the new epoch and opens; a Keys sealed to
// an epoch the member still keeps (the 4 latest, its current one included) opens after three more rotations, and one sealed to an epoch past them is
// refused and changes nothing. A Keys whose sender epoch is later than the one the receiver holds waits and opens when the announcement arrives. A rotation forced
// by a view leaves the epoch as it was; at the last epoch the session ends without a frame.
async function rotation(label, Creator, Member) {
  const log = [];
  const at = (dt) => ({ mono: dt, wall: 1000 + dt });
  const step = async (who, tag, name, op, args) => {
    const r = await who.call(op, args);
    const st = await who.call('state');
    log.push({ who: tag, name, out: digest(frames(r)), verdict: r.verdict, state: st });
    return { r, st };
  };
  const C = new Creator('creator', 'k6c');
  const invite = await C.call('invite');
  const A = new Member('joiner', 'k6a', invite);
  const reOf = (f) => c5.parseKey(c5.unwrap(c5.unhex(f))).items.map((i) => c5.hex(i.re));
  // A third member joins and is removed: the creator's rotation seals a Keys frame to A under the epoch it holds for A.
  const round = async (n, t) => {
    const B = new JsParty('joiner', `k6b${n}`, invite);
    const jb = (await B.call('join_request', { now: at(t) })).frame;
    const adm = (await step(C, 'c', `admit b${n}`, 'admit', { join_request: jb, now: at(t) })).r;
    const rm = (await step(C, 'c', `remove b${n}`, 'remove', { identity: field4(jb, 42, 32), now: at(t) })).r;
    B.close();
    same(rm.out.length, 1, `${label}: round ${n} seals one Keys frame, for a`);
    return { views: [adm.view, rm.view], key: rm.out[0] };
  };
  // A adopts both views; the removal starts its own generation, sealed to the creator.
  const views = async (r, t) => {
    same((await step(A, 'a', 'view add', 'receive', { frame: r.views[0], now: at(t) })).r.verdict, 'accept', `${label}: a adopts the view that adds`);
    const rm = await step(A, 'a', 'view remove', 'receive', { frame: r.views[1], now: at(t) });
    same([rm.r.verdict, rm.r.out.length], ['accept', 1], `${label}: a adopts the view that removes and seals its new generation to c`);
    return rm;
  };
  const rotate = async (t) => {
    const r = await step(A, 'a', 'rotate', 'rotate', { now: at(t) });
    same([r.r.verdict, r.r.out.length], ['accept', 1], `${label}: a rotation emits one announcement`);
    return r;
  };
  try {
    const jf = (await step(A, 'a', 'join request', 'join_request', { now: at(0) })).r.frame;
    const idA = field4(jf, 42, 32);
    same((await A.call('rotate', { now: at(0) })).verdict, 'refuse:pending', `${label}: a joiner does not rotate`);
    const adm = (await step(C, 'c', 'admit', 'admit', { join_request: jf, now: at(0) })).r;
    await step(A, 'a', 'approval', 'receive', { frame: adm.approval, now: at(1) });
    await step(A, 'a', 'view 2', 'receive', { frame: adm.view, now: at(1) });
    same((await step(A, 'a', 'keys of c', 'receive', { frame: adm.key, now: at(1) })).r.verdict, 'accept', `${label}: a installs the creator's chain`);

    // A fresh epoch: announced, taken by the creator, used by its next Keys, opened by A.
    const r2 = await rotate(2);
    const a2 = r2.r.out[0];
    same([c5.unwrap(c5.unhex(a2))[0], field4(a2, 42, 32), field4(a2, 74, 4), r2.st.epochs], [c5.T.announce, idA, '00000002', [2, 1]], `${label}: the announcement names a and epoch 2`);
    ok(field4(a2, 78, 1216) !== field4(jf, 78, 1216), `${label}: epoch 2 has new keys`);
    const up = await step(C, 'c', 'epoch 2 of a', 'receive', { frame: a2, now: at(2) });
    same([up.r.verdict, up.st.peers[idA].e, up.st.peers[idA].keys], ['accept', 2, c5.hex(await c5.sha256(c5.unhex(field4(a2, 78, 1216))))], `${label}: the creator takes epoch 2`);
    const k1 = await round(1, 3);
    same(reOf(k1.key), ['00000002'], `${label}: the creator's next Keys for a has re = 2`);
    const v1 = await views(k1, 3);
    same(v1.st.epochs, [2, 1], `${label}: a rotation forced by a view leaves the epoch`);
    same((await step(C, 'c', 'keys of a, se 2', 'receive', { frame: v1.r.out[0], now: at(3) })).r.verdict, 'accept', `${label}: the creator opens a's Keys of epoch 2`);
    const o1 = await step(A, 'a', 'keys re 2', 'receive', { frame: k1.key, now: at(3) });
    same([o1.r.verdict, o1.st.chains[invite.creator.identity].g], ['accept', 2], `${label}: a opens the Keys sealed to its new epoch`);

    // A late Keys: sealed to epoch 2, delivered after three more rotations, when epoch 2 is the oldest kept.
    const k2 = await round(2, 4);
    same(reOf(k2.key), ['00000002'], `${label}: the late Keys has re = 2`);
    const anns = [];
    for (let t = 5; t <= 7; t++) anns.push((await rotate(t)).r.out[0]);
    const v2 = await views(k2, 8);
    same(v2.st.epochs, [5, 4, 3, 2], `${label}: a keeps its 4 latest epochs`);
    const early = await step(C, 'c', 'keys of a, se 5', 'receive', { frame: v2.r.out[0], now: at(8) });
    same([early.r.verdict, early.r.out, early.st.queue.length, early.st.chains[idA].g], ['hold:no-announce', [], 1, 2], `${label}: a Keys of sender epoch 5 waits for its announcement`);
    for (const [i, f] of anns.entries()) {
      const r = await step(C, 'c', 'announcement', 'receive', { frame: f, now: at(8) });
      same([r.r.verdict, r.r.drained], ['accept', [i < 2 ? 'hold:no-announce' : 'accept']], `${label}: the creator takes a's epoch ${i + 3}`);
    }
    same((await C.call('state')).chains[idA].g, 3, `${label}: after the announcement of epoch 5 the held Keys opens`);
    same((await C.call('receive', { frame: v2.r.out[0], now: at(8) })).verdict, 'refuse:stale', `${label}: the same Keys again`);
    same((await C.call('receive', { frame: v1.r.out[0], now: at(8) })).verdict, 'refuse:epoch', `${label}: a Keys of an earlier sender epoch`);
    const a8 = await A.call('state');
    for (const [name, re] of [['an epoch a never had', 6], ['epoch 0', 0]]) {
      const r = await A.call('receive', { frame: editKey(k2.key, (k) => { k.items[0].re = c5.u32(re); }), now: at(8) });
      same(r.verdict, 'refuse:epoch', `${label}: a Keys for ${name}`);
      same(await A.call('state'), a8, `${label}: a Keys for ${name} leaves the state`);
    }
    const o2 = await step(A, 'a', 'late keys re 2', 'receive', { frame: k2.key, now: at(8) });
    same([o2.r.verdict, o2.st.chains[invite.creator.identity].g], ['accept', 3], `${label}: a opens the late Keys of its oldest kept epoch`);

    // Past the window: sealed to epoch 5, delivered after four more rotations.
    const k3 = await round(3, 9);
    same(reOf(k3.key), ['00000005'], `${label}: the Keys has re = 5`);
    for (let t = 10; t <= 13; t++) await rotate(t);
    const v3 = await views(k3, 14);
    same(v3.st.epochs, [9, 8, 7, 6], `${label}: epoch 5 is no longer kept`);
    const gone = await step(A, 'a', 'keys re 5', 'receive', { frame: k3.key, now: at(14) });
    same([gone.r.verdict, gone.r.out], ['refuse:epoch', []], `${label}: a Keys for an epoch past the window is refused`);
    same(gone.st, v3.st, `${label}: the refused Keys leaves the state`);

    // The last epoch: the next rotation ends the session and sends nothing.
    await A.call('set_epoch', { epoch: 'ffffffff' });
    const last = await step(A, 'a', 'rotate at the last epoch', 'rotate', { now: at(15) });
    same([last.r.verdict, last.r.out ?? [], last.st.phase, last.st.epochs, last.st.send, last.st.chains], ['terminal:exhausted', [], 'terminal', [4294967295], null, {}],
      `${label}: at the last epoch the session ends and keeps no earlier epoch and no chain`);
    same((await step(A, 'a', 'rotate after the end', 'rotate', { now: at(16) })).r.verdict, 'refuse:terminal', `${label}: no rotation after the end`);
  } finally {
    C.close(); A.close();
  }
  return log;
}

// Admission after a rotation: the creator rotates and admits A; the admission carries its current announcement, and A opens the creator's Keys at
// epoch 2. A member that rotated sends its current announcement with the Keys it seals to a newcomer. With `key-first` each Keys arrives before the
// announcement: it waits, asks for no view, and opens when the announcement is accepted. With `join-last` the newcomer gets a member's announcement
// and Keys before that member's forwarded join request: the announcement gives the first keys, and the late join request changes nothing.
async function admitAfterRotation(label, Creator, First, Second, order) {
  const log = [];
  const at = (dt) => ({ mono: dt, wall: 1000 + dt });
  const step = async (who, tag, name, op, args) => {
    const r = await who.call(op, args);
    const st = await who.call('state');
    log.push({ who: tag, name, out: digest(frames(r)), verdict: r.verdict, drained: r.drained, state: st });
    return { r, st };
  };
  const C = new Creator('creator', 'arc');
  const invite = await C.call('invite');
  const A = new First('joiner', 'ara', invite);
  const B = new Second('joiner', 'arb', invite);
  const idC = invite.creator.identity;
  const seOf = (f) => c5.hex(c5.parseKey(c5.unwrap(c5.unhex(f))).se);
  // The Keys and the announcement of one sender, in the order of the run. Key-first: the Keys waits without a view request, also on a tick.
  const deliver = async (who, tag, sender, key, ann, t) => {
    if (order === 'key-first') {
      const h = await step(who, tag, 'keys before the announcement', 'receive', { frame: key, now: at(t) });
      same([h.r.verdict, h.r.out, h.st.queue.length, h.st.chains[sender]], ['hold:no-announce', [], 1, undefined], `${label}: ${tag} holds the Keys of a later sender epoch`);
      const tk = await step(who, tag, 'tick while held', 'tick', { now: at(t + 11) });
      same([tk.r.out, tk.st.queue.length], [[], 1], `${label}: ${tag} asks for no view for it`);
      const a = await step(who, tag, 'announcement', 'receive', { frame: ann, now: at(t + 12) });
      same([a.r.verdict, a.r.drained, a.st.queue.length], ['accept', ['accept'], 0], `${label}: ${tag} opens the held Keys once the announcement is accepted`);
      return a.st;
    }
    same((await step(who, tag, 'announcement', 'receive', { frame: ann, now: at(t) })).r.verdict, 'accept', `${label}: ${tag} takes the announcement`);
    const k = await step(who, tag, 'keys', 'receive', { frame: key, now: at(t) });
    same(k.r.verdict, 'accept', `${label}: ${tag} opens the Keys`);
    return k.st;
  };
  try {
    const rc = await step(C, 'c', 'rotate', 'rotate', { now: at(0) });
    const annC = rc.r.out[0];
    const ja = (await step(A, 'a', 'join request', 'join_request', { now: at(0) })).r.frame;
    const idA = field4(ja, 42, 32);
    const admA = (await step(C, 'c', 'admit a', 'admit', { join_request: ja, now: at(0) })).r;
    same([admA.announce === annC, seOf(admA.key)], [true, '00000002'], `${label}: the admission carries the creator's current announcement and a Keys of epoch 2`);
    await step(A, 'a', 'approval', 'receive', { frame: admA.approval, now: at(1) });
    same((await step(A, 'a', 'view 2', 'receive', { frame: admA.view, now: at(1) })).r.verdict, 'admitted', `${label}: a admitted`);
    const sa = await deliver(A, 'a', idC, admA.key, admA.announce, 1);
    same([sa.peers[idC].e, sa.chains[idC].g], [2, 1], `${label}: a holds the creator at epoch 2 and its chain`);

    // A rotates, then B joins: A sends its current announcement with the Keys it seals to B.
    const ra = await step(A, 'a', 'rotate', 'rotate', { now: at(20) });
    same((await step(C, 'c', 'epoch 2 of a', 'receive', { frame: ra.r.out[0], now: at(20) })).r.verdict, 'accept', `${label}: the creator takes a's epoch 2`);
    const jb = (await step(B, 'b', 'join request', 'join_request', { now: at(21) })).r.frame;
    const admB = (await step(C, 'c', 'admit b', 'admit', { join_request: jb, now: at(21) })).r;
    same(admB.announce === annC, true, `${label}: the next admission carries the same announcement`);
    same((await step(A, 'a', 'view 3', 'receive', { frame: admB.view, now: at(22) })).r.verdict, 'accept', `${label}: a adopts view 3`);
    const jA = await step(A, 'a', 'join of b', 'receive', { frame: jb, now: at(22) });
    same([jA.r.verdict, jA.r.out.length, jA.r.out[0] === ra.r.out[0], seOf(jA.r.out[1])], ['accept', 2, true, '00000002'], `${label}: a sends its announcement and a Keys of epoch 2 to b`);
    await step(B, 'b', 'approval', 'receive', { frame: admB.approval, now: at(23) });
    same((await step(B, 'b', 'view 3', 'receive', { frame: admB.view, now: at(23) })).r.verdict, 'admitted', `${label}: b admitted`);
    await deliver(B, 'b', idC, admB.key, admB.announce, 23);
    if (order === 'join-last') {
      // View, announcement, Keys, and only then the forwarded join request: the announcement gives b a's first keys, and b seals its chain to a.
      const an = await step(B, 'b', 'announcement of a', 'receive', { frame: jA.r.out[0], now: at(36) });
      same([an.r.verdict, an.r.out.length, an.st.peers[idA].e], ['accept', 1, 2], `${label}: b takes a's first keys from the announcement and seals to a`);
      same((await step(A, 'a', 'keys of b', 'receive', { frame: an.r.out[0], now: at(36) })).r.verdict, 'accept', `${label}: a opens b's Keys`);
      same((await step(B, 'b', 'keys of a', 'receive', { frame: jA.r.out[1], now: at(36) })).r.verdict, 'accept', `${label}: b opens a's Keys`);
      const sb = await B.call('state');
      const late = await step(B, 'b', 'late join of a', 'receive', { frame: ja, now: at(37) });
      same([late.r.verdict, late.r.out], ['refuse:stale', []], `${label}: the late join request is refused`);
      same(late.st, sb, `${label}: the late join request leaves a at epoch 2`);
      same([late.st.peers[idA].e, late.st.chains[idA].g], [2, 1], `${label}: b holds a at epoch 2 and its chain`);
    } else {
      same((await step(B, 'b', 'join of a', 'receive', { frame: ja, now: at(36) })).r.verdict, 'accept', `${label}: b learns a's keys of epoch 1`);
      const sb = await deliver(B, 'b', idA, jA.r.out[1], jA.r.out[0], 36);
      same([sb.peers[idA].e, sb.chains[idA].g], [2, 1], `${label}: b holds a at epoch 2 and its chain`);
    }
  } finally {
    C.close(); A.close(); B.close();
  }
  return log;
}

// L13: eight join requests of one identity go out, the ninth produces no frame; a load creates at most four identities, the fifth is refused and the
// session held stays; a new load starts again from zero.
async function joinBudget(label, Party) {
  const log = [];
  const at = (dt) => ({ mono: dt, wall: 1000 + dt });
  const C = new JsParty('creator', 'l13c');
  const invite = await C.call('invite');
  const P = new Party('joiner', 'l13j1', invite);
  const push = async (name, r) => { log.push({ name, out: digest(frames(r)), verdict: r.verdict, state: await P.call('state') }); return r; };
  try {
    const first = await push('join 1', await P.call('join_request', { now: at(0) }));
    for (let i = 2; i <= 8; i++) {
      const r = await push(`join ${i}`, await P.call('join_request', { now: at(i) }));
      same(r.frame, first.frame, `${label}: join request ${i} goes out with the same bytes`);
    }
    const before = await P.call('state');
    const ninth = await push('join 9', await P.call('join_request', { now: at(9) }));
    same([ninth.verdict, ninth.frame], ['refuse:budget', undefined], `${label}: the ninth join request produces no frame`);
    same(await P.call('state'), before, `${label}: the ninth leaves the state`);
    for (let i = 2; i <= 4; i++) {
      same(await push(`identity ${i}`, await P.call('new', { kind: 'joiner', tag: `l13j${i}`, invite, params: PARAMS })), {}, `${label}: identity ${i} of the load`);
      need4((await P.call('join_request', { now: at(10 + i) })).frame, `${label}: identity ${i} sends its join request`);
    }
    const held = await P.call('state');
    const fifth = await push('identity 5', await P.call('new', { kind: 'joiner', tag: 'l13j5', invite, params: PARAMS }));
    same(fifth, { verdict: 'refuse:budget' }, `${label}: the fifth identity of the load is refused`);
    same(await P.call('state'), held, `${label}: the session held stays`);
    const Q = new Party('joiner', 'l13j5', invite);
    need4((await Q.call('join_request', { now: at(20) })).frame, `${label}: a new load starts again`);
    Q.close();
  } finally {
    C.close(); P.close();
  }
  return log;
}
// A join request that reaches a member before the view naming its identity waits, at most 4 of them and for 30 s by the larger clock. Past 30 s
// the adoption takes nothing; a fifth request pushes out the oldest; the next adoption takes the one it names and the others keep waiting; the
// end drops them.
async function waitingJoins(label, Creator, Member) {
  const log = [];
  const at = (dt) => ({ mono: dt, wall: 1000 + dt });
  const step = async (who, name, op, args) => {
    const r = await who.call(op, args);
    const st = await who.call('state');
    log.push({ name, out: digest(frames(r)), verdict: r.verdict, state: st });
    return { r, st };
  };
  const C = new Creator('creator', 'wjc');
  const invite = await C.call('invite');
  const A = new Member('joiner', 'wja', invite);
  const others = ['wjb', 'wjs1', 'wjs2', 'wjs3', 'wjs4', 'wjs5'].map((t) => new JsParty('joiner', t, invite));
  try {
    const ja = (await A.call('join_request', { now: at(0) })).frame;
    const admA = await C.call('admit', { join_request: ja, now: at(0) });
    for (const f of [admA.approval, admA.view, admA.key]) await A.call('receive', { frame: f, now: at(1) });
    const [jb, ...rest] = await Promise.all(others.map(async (P) => (await P.call('join_request', { now: at(2) })).frame));
    const [strangers, p5] = [rest.slice(0, 4), rest[4]];
    const admB = await C.call('admit', { join_request: jb, now: at(2) });

    // Expiry: b's request waits from 3; view 3 at 33 takes nothing, and a later delivery of the request is taken at once.
    same((await step(A, 'join of b', 'receive', { frame: jb, now: at(3) })).st.waiting.length, 1, `${label}: the join request of b waits`);
    const late = await step(A, 'view 3, 30 s later', 'receive', { frame: admB.view, now: at(33) });
    same([late.r.verdict, late.r.out.length, late.st.waiting.length], ['accept', 1, 0], `${label}: a request past 30 s is dropped at the adoption (the only frame is a's chain again for the creator)`);
    same(admB.join, jb, `${label}: the admission carries the newcomer's own join request`);
    const fwd = await step(A, 'join of b, forwarded by the creator', 'receive', { frame: admB.join, now: at(34) });
    same([fwd.r.verdict, fwd.r.out.length], ['accept', 2], `${label}: the forwarded request after the view is taken: announcement and Keys`);
    const dup = await A.call('receive', { frame: admB.join, now: at(34) });
    same([dup.verdict, dup.out.length], ['duplicate', 0], `${label}: the forwarded request again makes no other Keys`);
    same(await A.call('state'), fwd.st, `${label}: the duplicate leaves the state`);

    // Bound: four strangers fill the waiting list, a fifth pushes the first out; none is named by a view, so all four keep waiting.
    for (const [i, f] of strangers.entries()) await step(A, `stranger ${i + 1}`, 'receive', { frame: f, now: at(35) });
    const full = await A.call('state');
    same(full.waiting.length, 4, `${label}: four requests wait`);
    const fifth = await step(A, 'stranger 5', 'receive', { frame: p5, now: at(36) });
    same([fifth.st.waiting.length, fifth.st.waiting.slice(0, 3)], [4, full.waiting.slice(1)], `${label}: the fifth request pushes out the oldest`);
    const admS = await C.call('admit', { join_request: strangers[2], now: at(37) });
    const v4 = await step(A, 'view 4 with stranger 3', 'receive', { frame: admS.view, now: at(37) });
    same([v4.r.verdict, v4.r.out.length, v4.st.waiting.length], ['accept', 4, 3], `${label}: the next view takes the request it names, the others keep waiting (a's chain again for the creator and b, then the announcement and Keys for the stranger)`);
    const end = await step(A, 'close', 'receive', { frame: (await C.call('close', { now: at(38) })).out[0], now: at(38) });
    same([end.r.verdict, end.st.waiting], ['terminal:closed', []], `${label}: the end drops the waiting requests`);
  } finally {
    C.close(); A.close(); for (const P of others) P.close();
  }
  return log;
}
// Both newcomers knock before any approval: A is still pending when B's join request is forwarded to it and cannot keep it. The creator admits
// A, then B; B's admission carries B's join request after the view, and A, now a member, takes it. Then A and B read each other.
async function crossedJoins(label, Creator, First, Second) {
  const log = [];
  const at = (dt) => ({ mono: dt, wall: 1000 + dt });
  const step = async (who, tag, name, op, args) => {
    const r = await who.call(op, args);
    const st = await who.call('state');
    log.push({ who: tag, name, out: digest(frames(r)), verdict: r.verdict, text: r.text, state: st });
    return { r, st };
  };
  const C = new Creator('creator', 'xjc');
  const invite = await C.call('invite');
  const A = new First('joiner', 'xja', invite);
  const B = new Second('joiner', 'xjb', invite);
  try {
    const ja = (await step(A, 'a', 'join request', 'join_request', { now: at(0) })).r.frame;
    const jb = (await step(B, 'b', 'join request', 'join_request', { now: at(0) })).r.frame;
    const before = await A.call('state');
    same((await A.call('receive', { frame: jb, now: at(1) })).verdict, 'hold:pending', `${label}: a pending member does not take b's request`);
    same(await A.call('state'), before, `${label}: b's request leaves the pending a as it was`);
    const admA = (await step(C, 'c', 'admit a', 'admit', { join_request: ja, now: at(2) })).r;
    const admB = (await step(C, 'c', 'admit b', 'admit', { join_request: jb, now: at(3) })).r;
    same([admA.join, admB.join], [ja, jb], `${label}: each admission carries the newcomer's join request`);
    const toC = [];
    for (const f of [admA.approval, admA.view, admA.join, admA.announce, admA.key]) toC.push(...(await step(A, 'a', 'admission of a', 'receive', { frame: f, now: at(4) })).r.out);
    const v3 = await step(A, 'a', 'view 3', 'receive', { frame: admB.view, now: at(5) });
    same([v3.r.verdict, v3.r.out.length], ['accept', 1], `${label}: a adopts view 3 with nothing waiting and seals again to the creator`);
    const fromA = (await step(A, 'a', 'join of b, forwarded', 'receive', { frame: admB.join, now: at(5) })).r;
    same([fromA.verdict, fromA.out.length], ['accept', 2], `${label}: a takes b's forwarded request: announcement and Keys`);
    const fromB = [];
    for (const f of [admB.approval, admB.view, admB.join, admB.announce, admB.key, ...fromA.out]) fromB.push(...(await step(B, 'b', 'admission of b and a\'s frames', 'receive', { frame: f, now: at(6) })).r.out);
    for (const f of [...toC, ...fromB]) await step(C, 'c', 'keys', 'receive', { frame: f, now: at(7) });
    for (const f of fromB) await step(A, 'a', 'keys of b', 'receive', { frame: f, now: at(7) });
    const a1 = (await step(A, 'a', 'send', 'send', { text: txt('a to b'), now: at(8) })).r.frame;
    const b1 = (await step(B, 'b', 'send', 'send', { text: txt('b to a'), now: at(8) })).r.frame;
    const atB = await step(B, 'b', 'a to b', 'receive', { frame: a1, now: at(9) });
    const atA = await step(A, 'a', 'b to a', 'receive', { frame: b1, now: at(9) });
    same([atB.r.verdict, atB.r.text, atA.r.verdict, atA.r.text], ['accept', txt('a to b'), 'accept', txt('b to a')], `${label}: a and b read each other`);
  } finally {
    C.close(); A.close(); B.close();
  }
  return log;
}
// Files in chunks (W18, W19): A announces a file to B and C and sends its chunks. A chunk counts only for an announcement of the same sender and
// generation in the current view, at an index it has not had, with the length its index requires; a refused chunk still uses up its record's
// index; a chunk at an index already in adds no bytes, and the content is delivered once. A wrong digest delivers nothing. Adopting a view drops
// the transfers in progress.
async function transfers(label, Creator, First, Second) {
  const log = [];
  const at = (dt) => ({ mono: dt, wall: 1000 + dt });
  const step = async (who, tag, name, op, args) => {
    const r = await who.call(op, args);
    const st = await who.call('state');
    log.push({ who: tag, name, out: digest(frames(r)), verdict: r.verdict, text: r.text, complete: r.complete ? digest(r.complete.data) : null, state: st });
    return { r, st };
  };
  const P = (f) => c5.hex(c5.encodePayload(f));
  const C = new Creator('creator', 'tfc');
  const invite = await C.call('invite');
  const A = new First('joiner', 'tfa', invite);
  const B = new Second('joiner', 'tfb', invite);
  const D = new Second('joiner', 'tfd', invite);
  try {
    const ja = (await step(A, 'a', 'join request', 'join_request', { now: at(0) })).r.frame;
    const jb = (await step(B, 'b', 'join request', 'join_request', { now: at(0) })).r.frame;
    const admA = (await step(C, 'c', 'admit a', 'admit', { join_request: ja, now: at(1) })).r;
    const toC = [];
    for (const f of [admA.approval, admA.view, admA.join, admA.announce, admA.key]) toC.push(...(await step(A, 'a', 'admission of a', 'receive', { frame: f, now: at(1) })).r.out);
    for (const f of toC) await step(C, 'c', 'keys of a', 'receive', { frame: f, now: at(1) });
    const admB = (await step(C, 'c', 'admit b', 'admit', { join_request: jb, now: at(2) })).r;
    const fromA = [];
    for (const f of [admB.view, admB.join]) fromA.push(...(await step(A, 'a', 'view 3 and b', 'receive', { frame: f, now: at(2) })).r.out);
    const fromB = [];
    for (const f of [admB.approval, admB.view, admB.join, admB.announce, admB.key, ...fromA]) fromB.push(...(await step(B, 'b', 'admission of b', 'receive', { frame: f, now: at(3) })).r.out);
    for (const f of [...fromA, ...fromB]) await step(C, 'c', 'keys', 'receive', { frame: f, now: at(3) });
    for (const f of fromB) await step(A, 'a', 'keys of b', 'receive', { frame: f, now: at(3) });

    const content = Uint8Array.from({ length: c5.CHUNK + 5 }, (_, i) => i % 251);
    const sha = c5.hex(await c5.sha256(content));
    const ann = (digestHex) => P({ kind: 'file', ttl: 0, flags: 0, size: content.length, count: 2, sha256: digestHex, mime: 'image/png', name: c5.hex(new TextEncoder().encode('a.png')) });
    const chunk = (g, n, index, data) => P({ kind: 'chunk', ann_g: g, ann_n: n, index, data: c5.hex(data) });
    const part0 = content.slice(0, c5.CHUNK), part1 = content.slice(c5.CHUNK);
    const sendA = async (name, payload, dt) => (await step(A, 'a', name, 'send', { text: payload, now: at(dt) })).r;
    const toB = (name, f, dt) => step(B, 'b', name, 'receive', { frame: f, now: at(dt) });

    const { g, n } = (await A.call('state')).send;
    const a0 = await sendA('announce', ann(sha), 4);
    const b0 = await toB('announcement', a0.frame, 4);
    same([b0.r.verdict, b0.r.payload?.kind, b0.st.transfers.map((t) => [t.g, t.n, t.got])], ['accept', 'file', [[g, n, 0]]], `${label}: b keeps the announced transfer`);
    await step(C, 'c', 'announcement', 'receive', { frame: a0.frame, now: at(4) });
    // Another sender naming A's announcement, at the same generation.
    const cg = (await C.call('state')).send.g;
    same(cg, g, `${label}: the creator writes at a's generation, so only the sender tells the two apart`);
    const other = (await step(C, 'c', 'chunk naming a', 'send', { text: chunk(g, n, 0, part0), now: at(5) })).r;
    const ob = await toB('chunk of another sender', other.frame, 5);
    same([ob.r.verdict, ob.st.transfers], ['refuse:chunk', b0.st.transfers], `${label}: a chunk of another sender does not count for a's transfer`);
    for (const [name, payload] of [['another generation', chunk(g + 1, n, 0, part0)], ['index past the count', chunk(g, n, 2, part1)],
      ['last chunk too long', chunk(g, n, 1, content.slice(c5.CHUNK - 1))], ['chunk too short', chunk(g, n, 0, part0.slice(1))]]) {
      const f = (await sendA(name, payload, 6)).frame;
      const x = await toB(name, f, 6);
      same([x.r.verdict, x.st.transfers], ['refuse:chunk', b0.st.transfers], `${label}: ${name} is refused and changes nothing`);
      same((await B.call('receive', { frame: f, now: at(6) })).verdict, 'duplicate', `${label}: ${name} used up its index`);
    }
    const last = await toB('last chunk', (await sendA('last chunk', chunk(g, n, 1, part1), 7)).frame, 7);
    same([last.r.verdict, last.r.complete ?? null, last.st.transfers.map((t) => [t.got, t.chunks])], ['accept', null, [[5, 1]]], `${label}: the last chunk, partial, counts`);
    const again = await toB('last chunk again', (await sendA('last chunk again', chunk(g, n, 1, part1), 7)).frame, 7);
    same([again.r.verdict, again.st.transfers], ['refuse:chunk', last.st.transfers], `${label}: a chunk at an index already in adds no bytes`);
    const first = await toB('first chunk', (await sendA('first chunk', chunk(g, n, 0, part0), 8)).frame, 8);
    same([first.r.verdict, first.r.complete?.data, first.r.complete?.n, first.st.transfers], ['accept', c5.hex(content), n, []], `${label}: the content is delivered once complete`);
    const twice = await toB('first chunk again', (await sendA('first chunk again', chunk(g, n, 0, part0), 8)).frame, 8);
    same([twice.r.verdict, twice.r.complete ?? null], ['refuse:chunk', null], `${label}: and never a second time`);
    // A digest that is not the content's.
    const wrong = (await A.call('state')).send.n;
    await toB('announce, wrong digest', (await sendA('announce, wrong digest', ann('00'.repeat(32)), 9)).frame, 9);
    await toB('first chunk', (await sendA('first chunk', chunk(g, wrong, 0, part0), 9)).frame, 9);
    const bad = await toB('last chunk', (await sendA('last chunk', chunk(g, wrong, 1, part1), 9)).frame, 9);
    same([bad.r.verdict, bad.r.complete ?? null, bad.st.transfers], ['refuse:digest', null, []], `${label}: a wrong digest delivers nothing and ends the transfer`);
    // The sender refuses to seal a payload that does not parse.
    const before = await A.call('state');
    same((await A.call('send', { text: P({ kind: 'pad' }) + '00', now: at(10) })).verdict, 'refuse:payload', `${label}: a bad payload is not sealed`);
    same(await A.call('state'), before, `${label}: and uses no index`);
    // Sealed all the same, it opens at the receiver and is refused there, after its index is used up.
    const badFrame = (await step(A, 'a', 'bad payload, sealed for the test', 'send_unchecked', { text: P({ kind: 'pad' }) + '00', now: at(10) })).r.frame;
    const rb = await toB('bad payload', badFrame, 10);
    same(rb.r.verdict, 'refuse:payload', `${label}: a payload that does not parse is refused by the receiver`);
    same((await B.call('receive', { frame: badFrame, now: at(10) })).verdict, 'duplicate', `${label}: and used up its index`);
    same((await toB('text after it', (await sendA('text after it', txt('still here'), 10)).frame, 10)).r.text, txt('still here'), `${label}: the next record is read`);
    // A view that adds D: the creator drops the transfer it had from a; A's next chunk, under the new view, counts for nothing.
    const pending = (await A.call('state')).send.n;
    const a3 = await sendA('announce, before the view', ann(sha), 11);
    const c3 = await step(C, 'c', 'announcement before the view', 'receive', { frame: a3.frame, now: at(11) });
    same(c3.st.transfers.map((t) => t.n), [n, pending], `${label}: the creator keeps a's transfers, the first one never completed`);
    const jd = (await step(D, 'd', 'join request', 'join_request', { now: at(12) })).r.frame;
    const admD = (await step(C, 'c', 'admit d', 'admit', { join_request: jd, now: at(12) })).r;
    same((await C.call('state')).transfers, [], `${label}: adopting a view drops the transfers`);
    await step(A, 'a', 'view 4', 'receive', { frame: admD.view, now: at(13) });
    const late = await step(C, 'c', 'chunk under the new view', 'receive', { frame: (await sendA('chunk under view 4', chunk(g, pending, 0, part0), 13)).frame, now: at(13) });
    same(late.r.verdict, 'refuse:chunk', `${label}: a chunk for a transfer of the earlier view is refused`);
  } finally {
    C.close(); A.close(); B.close(); D.close();
  }
  return log;
}
// The receiver's bounds on transfers (W19): five members send files to the creator. Two incomplete transfers per sender: the third announcement
// is refused (2/3); eight in all: the ninth is refused (8/9); either refusal keeps nothing and still uses up its record's index. A transfer is
// dropped once 60 s pass with no new chunk: at 59 s it holds, at exactly 60 s it is gone, and a chunk that arrives then is refused. A chunk
// that is refused or repeated does not move the timer. A dropped transfer frees its place.
async function transferBounds(label, Creator, Joiner) {
  const log = [];
  const at = (dt) => ({ mono: dt, wall: 1000 + dt });
  const step = async (who, tag, name, op, args) => {
    const r = await who.call(op, args);
    const st = await who.call('state');
    log.push({ who: tag, name, out: digest(frames(r)), verdict: r.verdict, text: r.text, state: st });
    return { r, st };
  };
  const P = (f) => c5.hex(c5.encodePayload(f));
  const C = new Creator('creator', 'tbc');
  const invite = await C.call('invite');
  const J = [];
  try {
    // Each newcomer is let in, the members already in adopt the new view and seal their chains to the creator again under it.
    for (let i = 0; i < 5; i++) {
      const j = new Joiner('joiner', `tb${i}`, invite);
      J.push(j);
      const jr = (await step(j, `j${i}`, 'join request', 'join_request', { now: at(1) })).r.frame;
      const adm = (await step(C, 'c', `admit j${i}`, 'admit', { join_request: jr, now: at(1) })).r;
      const toC = [];
      for (const f of [adm.approval, adm.view, adm.join, adm.announce, adm.key]) toC.push(...(await step(j, `j${i}`, 'admission', 'receive', { frame: f, now: at(1) })).r.out);
      for (let k = 0; k < i; k++) for (const f of [adm.view, adm.join]) toC.push(...(await step(J[k], `j${k}`, `view of j${i}`, 'receive', { frame: f, now: at(1) })).r.out);
      for (const f of toC) await step(C, 'c', 'keys', 'receive', { frame: f, now: at(1) });
    }
    const content = Uint8Array.from({ length: 2 * c5.CHUNK }, (_, i) => i % 13);
    const sha = c5.hex(await c5.sha256(content));
    const ann = P({ kind: 'file', ttl: 0, flags: 0, size: content.length, count: 2, sha256: sha, mime: 'image/png', name: c5.hex(new TextEncoder().encode('b.png')) });
    const chunk = (g, n, index) => P({ kind: 'chunk', ann_g: g, ann_n: n, index, data: c5.hex(index < 2 ? content.slice(index * c5.CHUNK, (index + 1) * c5.CHUNK) : content.slice(0, 1)) });
    // Sends a payload from joiner i at time t and gives it to the creator; -> the creator's step and the position (g, n) of the record.
    const fromJ = async (i, name, payload, t) => {
      const { g, n } = (await J[i].call('state')).send;
      const f = (await step(J[i], `j${i}`, name, 'send', { text: payload, now: at(t) })).r.frame;
      return { ...(await step(C, 'c', `${name} of j${i}`, 'receive', { frame: f, now: at(t) })), g, n, f };
    };
    const count = async () => (await C.call('state')).transfers.length;
    const a0 = await fromJ(0, 'announce', ann, 2);
    const a1 = await fromJ(0, 'announce', ann, 2);
    same([a0.r.verdict, a1.r.verdict, await count()], ['accept', 'accept', 2], `${label}: two transfers of one sender are kept`);
    const third = await fromJ(0, 'announce', ann, 2);
    same([third.r.verdict, third.st.transfers.length], ['refuse:busy', 2], `${label}: the third of one sender is refused and kept nowhere`);
    same((await C.call('receive', { frame: third.f, now: at(2) })).verdict, 'duplicate', `${label}: and used up its index`);
    for (const i of [1, 2, 3]) for (let k = 0; k < 2; k++) await fromJ(i, 'announce', ann, 2);
    same(await count(), 8, `${label}: eight transfers in all`);
    const ninth = await fromJ(4, 'announce', ann, 2);
    same([ninth.r.verdict, ninth.st.transfers.length], ['refuse:busy', 8], `${label}: the ninth is refused`);
    // The timer of j0's first transfer: a new chunk at 30 moves it; a repeated one at 50 and a refused one at 55 do not.
    const c0 = await fromJ(0, 'first chunk', chunk(a0.g, a0.n, 0), 30);
    same(c0.st.transfers.find((t) => t.n === a0.n).last, 30, `${label}: a new chunk moves the timer`);
    const rep = await fromJ(0, 'first chunk again', chunk(a0.g, a0.n, 0), 50);
    const bad = await fromJ(0, 'index past the count', chunk(a0.g, a0.n, 2), 55);
    same([rep.r.verdict, bad.r.verdict, bad.st.transfers.find((t) => t.n === a0.n).last], ['refuse:chunk', 'refuse:chunk', 30], `${label}: a repeated or refused chunk does not`);
    // The other seven, idle since 2: all there at 61, gone at 62; j0's first, moved to 30, holds until exactly 90.
    const t61 = await step(C, 'c', 'tick at 61', 'tick', { now: at(61) });
    same(t61.st.transfers.length, 8, `${label}: idle for 59 s a transfer stays`);
    const t62 = await step(C, 'c', 'tick at 62', 'tick', { now: at(62) });
    same(t62.st.transfers.map((t) => [t.n, t.last]), [[a0.n, 30]], `${label}: idle for 60 s it is gone`);
    const t89 = await step(C, 'c', 'tick at 89', 'tick', { now: at(89) });
    same(t89.st.transfers.length, 1, `${label}: 59 s after its last chunk the transfer holds`);
    const late = await fromJ(0, 'last chunk, at exactly 60 s', chunk(a0.g, a0.n, 1), 90);
    same([late.r.verdict, late.r.complete ?? null, late.st.transfers], ['refuse:chunk', null, []], `${label}: at exactly 60 s it is gone and the late chunk delivers nothing`);
    const freed = await fromJ(4, 'announce after the drop', ann, 91);
    same([freed.r.verdict, freed.st.transfers.length], ['accept', 1], `${label}: a dropped transfer frees its place`);
  } finally {
    C.close(); for (const j of J) j.close();
  }
  return log;
}
// The creator lets A in and then B before A's Keys reach it: A's Keys, sealed under view 2, arrive after the creator adopted view 3 and are
// `classify:earlier`. A adopts view 3, which only adds B, and seals its current chain again under view 3 to every member it holds keys for: the
// creator installs it and reads A. A member that already holds the chain refuses the second Keys as stale and stays as it was.
async function keysRace(label, Creator, First, Second) {
  const log = [];
  const at = (dt) => ({ mono: dt, wall: 1000 + dt });
  const step = async (who, tag, name, op, args) => {
    const r = await who.call(op, args);
    const st = await who.call('state');
    log.push({ who: tag, name, out: digest(frames(r)), verdict: r.verdict, text: r.text, state: st });
    return { r, st };
  };
  const C = new Creator('creator', 'krc');
  const invite = await C.call('invite');
  const A = new First('joiner', 'kra', invite);
  const B = new Second('joiner', 'krb', invite);
  try {
    const ja = (await step(A, 'a', 'join request', 'join_request', { now: at(0) })).r.frame;
    const jb = (await step(B, 'b', 'join request', 'join_request', { now: at(0) })).r.frame;
    const admA = (await step(C, 'c', 'admit a', 'admit', { join_request: ja, now: at(1) })).r;
    const keysA = [];
    for (const f of [admA.approval, admA.view, admA.join, admA.announce, admA.key]) keysA.push(...(await step(A, 'a', 'admission of a', 'receive', { frame: f, now: at(1) })).r.out);
    same(keysA.length, 1, `${label}: a seals its chain to the creator under view 2`);
    const admB = (await step(C, 'c', 'admit b before a\'s Keys', 'admit', { join_request: jb, now: at(2) })).r;
    const late = await step(C, 'c', 'a\'s Keys of view 2', 'receive', { frame: keysA[0], now: at(3) });
    same([late.r.verdict, late.st.chains[Object.keys(late.st.peers).find((k) => !(k in late.st.chains))] ?? null], ['classify:earlier', null], `${label}: the creator drops a's Keys of the earlier view`);
    const v3 = await step(A, 'a', 'view 3', 'receive', { frame: admB.view, now: at(3) });
    same([v3.r.verdict, v3.r.out.length], ['accept', 1], `${label}: a adopts view 3 and seals its chain again to the creator`);
    const again = await step(C, 'c', 'a\'s Keys of view 3', 'receive', { frame: v3.r.out[0], now: at(4) });
    same(again.r.verdict, 'accept', `${label}: the creator installs a's chain`);
    const rec = (await step(A, 'a', 'send', 'send', { text: txt('a after the race'), now: at(5) })).r.frame;
    const got = await step(C, 'c', 'record of a', 'receive', { frame: rec, now: at(5) });
    same([got.r.verdict, got.r.text], ['accept', txt('a after the race')], `${label}: the creator reads a`);
    const before = await C.call('state');
    same((await C.call('receive', { frame: v3.r.out[0], now: at(6) })).verdict, 'refuse:stale', `${label}: the same Keys again is stale`);
    same(await C.call('state'), before, `${label}: and leaves the creator as it was`);
  } finally {
    C.close(); A.close(); B.close();
  }
  return log;
}
const field4 = (f, from, len) => c5.hex(c5.unwrap(c5.unhex(f)).slice(from, from + len));
const need4 = (cond, msg) => ok(cond, msg);

// Close two views behind: a member at view 3 holds the Keys of view 4 and is asking for it when the creator, at view 5, sends Close. Forgeries change nothing;
// the real Close ends the session whatever the checkpoint, empties the queue and stops the view requests.
async function closeBehind(label, Creator, Member) {
  const log = [];
  const at = (dt) => ({ mono: dt, wall: 1000 + dt });
  const step = async (who, tag, name, op, args) => {
    const r = await who.call(op, args);
    const st = await who.call('state');
    log.push({ who: tag, name, out: digest(frames(r)), verdict: r.verdict, state: st });
    return { r, st };
  };
  const C = new Creator('creator', 'clbc');
  const invite = await C.call('invite');
  const A = new Member('joiner', 'clba', invite);
  const B = new JsParty('joiner', 'clbb', invite);
  const D = new JsParty('joiner', 'clbd', invite);
  try {
    const ja = (await step(A, 'a', 'join request', 'join_request', { now: at(0) })).r.frame;
    const admA = (await step(C, 'c', 'admit a', 'admit', { join_request: ja, now: at(0) })).r;
    await step(A, 'a', 'approval', 'receive', { frame: admA.approval, now: at(1) });
    const inA = await step(A, 'a', 'view 2', 'receive', { frame: admA.view, now: at(1) });
    await step(C, 'c', 'keys of a', 'receive', { frame: inA.r.out[0], now: at(2) });
    await step(A, 'a', 'keys of c', 'receive', { frame: admA.key, now: at(2) });
    const jb = await B.call('join_request', { now: at(3) });
    const admB = (await step(C, 'c', 'admit b', 'admit', { join_request: jb.frame, now: at(3) })).r;
    await step(A, 'a', 'view 3', 'receive', { frame: admB.view, now: at(4) });
    const rm = await step(C, 'c', 'remove b', 'remove', { identity: field4(jb.frame, 42, 32), now: at(10) });
    const held = await step(A, 'a', 'keys of view 4 at view 3', 'receive', { frame: rm.r.out[0], now: at(20) });
    same([held.r.verdict, held.st.view.seq, held.st.queue.length, held.st.asking], ['hold:unknown-signed', 3, 1, { seq: 4, count: 1 }], `${label}: a is behind and asking for view 4`);
    const jd = await D.call('join_request', { now: at(20) });
    const admD = await step(C, 'c', 'admit d', 'admit', { join_request: jd.frame, now: at(20) });
    same(admD.st.view.seq, 5, `${label}: the creator is two views ahead of a`);

    const cl = await step(C, 'c', 'close', 'close', { now: at(21) });
    same([cl.r.verdict, cl.r.out.length, cl.st.phase], ['accept', 1, 'terminal'], `${label}: the creator sends Close and ends`);
    await released(C, label);
    const close = cl.r.out[0];
    const raw = c5.unwrap(c5.unhex(close));
    const flipped = (() => { const b = raw.slice(); b[100] ^= 1; return c5.hex(c5.wrap(b)); })();
    const byMember = c5.hex(await c5.build('close', { room_id: invite.room_id, incarnation: invite.incarnation, authority_seed: c5.hex(seedsOf('clba').id) }));
    const otherInc = c5.hex(await c5.build('close', { room_id: invite.room_id, incarnation: '77'.repeat(8), authority_seed: c5.hex(seedsOf('clbc').authority) }));
    for (const [name, f, want] of [['a flipped signature', flipped, 'refuse:signature'], ['signed by a member', byMember, 'refuse:authority'],
      ['another incarnation', otherInc, 'refuse:context']]) {
      const r = await step(A, 'a', `close, ${name}`, 'receive', { frame: f, now: at(22) });
      same([r.r.verdict, r.r.out], [want, []], `${label}: Close with ${name}`);
      same(r.st, held.st, `${label}: Close with ${name} leaves the state`);
    }
    const end = await step(A, 'a', 'close', 'receive', { frame: close, now: at(23) });
    same([end.r.verdict, end.r.out], ['terminal:closed', []], `${label}: a at view 3 takes Close`);
    same([end.st.phase, end.st.view.seq, end.st.queue, end.st.asking, end.st.send, end.st.chains, end.st.peers, end.st.lease], ['terminal', 3, [], null, null, {}, {}, null],
      `${label}: the session ends, the queue and the keys are gone`);
    const tk = await step(A, 'a', 'tick after close', 'tick', { now: at(31) });
    same([tk.r.verdict, tk.r.out], ['refuse:terminal', []], `${label}: no view request after Close`);
    same((await step(A, 'a', 'close again', 'receive', { frame: close, now: at(32) })).r.verdict, 'refuse:terminal', `${label}: Close again`);
    same((await step(C, 'c', 'close again', 'close', { now: at(32) })).r.verdict, 'refuse:terminal', `${label}: the creator closes once`);
  } finally {
    C.close(); A.close(); B.close(); D.close();
  }
  return log;
}

// The authority key is gone once the creator has closed: the session holds no seed and no signer, and the JS seed buffer is all zero. The probe is
// outside the transcript, so no key material enters it.
const released = async (C, label) => {
  const a = await C.call('authority');
  same(a.held, false, `${label}: the creator no longer holds the authority key`);
  if (a.zeroed !== undefined) same(a.zeroed, true, `${label}: the seed buffer is zeroed`);
};

// Close before admission: the pending client holds the authority key from the invitation, so it verifies Close before any approval. Forgeries leave
// it pending; the real Close ends it, and the authentic approval, view and Keys of its admission, delivered afterwards, open nothing.
async function closePending(label, Creator, Joiner) {
  const log = [];
  const at = (dt) => ({ mono: dt, wall: 1000 + dt });
  const step = async (who, tag, name, op, args) => {
    const r = await who.call(op, args);
    const st = await who.call('state');
    log.push({ who: tag, name, out: digest(frames(r)), verdict: r.verdict, state: st });
    return { r, st };
  };
  const C = new Creator('creator', 'clpc');
  const invite = await C.call('invite');
  const J = new Joiner('joiner', 'clpj', invite);
  try {
    const jr = (await step(J, 'j', 'join request', 'join_request', { now: at(0) })).r.frame;
    const adm = (await step(C, 'c', 'admit j', 'admit', { join_request: jr, now: at(1) })).r;
    const cl = await step(C, 'c', 'close', 'close', { now: at(2) });
    same([cl.r.verdict, cl.r.out.length], ['accept', 1], `${label}: the creator closes after admitting j`);
    await released(C, label);
    const close = cl.r.out[0];
    const before = await J.call('state');
    same(before.phase, 'pending', `${label}: j is pending`);
    const flipped = (() => { const b = c5.unwrap(c5.unhex(close)).slice(); b[100] ^= 1; return c5.hex(c5.wrap(b)); })();
    const otherInc = c5.hex(await c5.build('close', { room_id: invite.room_id, incarnation: '77'.repeat(8), authority_seed: c5.hex(seedsOf('clpc').authority) }));
    const byOther = c5.hex(await c5.build('close', { room_id: invite.room_id, incarnation: invite.incarnation, authority_seed: c5.hex(seedsOf('clpj').id) }));
    for (const [name, f, want] of [['a flipped signature', flipped, 'refuse:signature'], ['another incarnation', otherInc, 'refuse:context'], ['another key', byOther, 'refuse:authority']]) {
      const r = await step(J, 'j', `close, ${name}`, 'receive', { frame: f, now: at(3) });
      same([r.r.verdict, r.r.out], [want, []], `${label}: pending Close with ${name}`);
      same(r.st, before, `${label}: Close with ${name} leaves j pending`);
    }
    const end = await step(J, 'j', 'close', 'receive', { frame: close, now: at(4) });
    same([end.r.verdict, end.r.out, end.st.phase, end.st.view, end.st.lease], ['terminal:closed', [], 'terminal', null, null], `${label}: the pending client takes Close and ends`);
    for (const [name, f] of [['approval', adm.approval], ['view', adm.view], ['keys', adm.key]]) {
      const r = await step(J, 'j', `${name} after close`, 'receive', { frame: f, now: at(5) });
      same([r.r.verdict, r.r.out], ['refuse:terminal', []], `${label}: the authentic ${name} after Close`);
      same(r.st, end.st, `${label}: the ${name} after Close reopens nothing`);
    }
    same((await step(J, 'j', 'join request after close', 'join_request', { now: at(6) })).r.verdict, 'refuse:terminal', `${label}: no join request after Close`);
  } finally {
    C.close(); J.close();
  }
  return log;
}

// MAX_TTL: the first event of the creator at 7 days, here a lease request, produces one signed Close and ends the creator; it answers and admits nothing
// after it. The Close is lost: members whose lease was renewed shortly before keep that deadline and end at it, while authentic records keep arriving.
async function maxTtl(label, Creator, First, Second) {
  const log = [];
  const T = MAX_TTL;
  const at = (dt) => ({ mono: T + dt, wall: 1000 + T + dt });
  const step = async (who, tag, name, op, args) => {
    const r = await who.call(op, args);
    const st = await who.call('state');
    log.push({ who: tag, name, out: digest(frames(r)), verdict: r.verdict, text: r.text, state: st });
    return { r, st };
  };
  const C = new Creator('creator', 'ttlc');
  const invite = await C.call('invite');
  const A = new First('joiner', 'ttla', invite);
  const B = new Second('joiner', 'ttlb', invite);
  const D = new JsParty('joiner', 'ttld', invite);
  const kind = (f) => c5.unwrap(c5.unhex(f))[0];
  try {
    const ja = (await step(A, 'a', 'join request', 'join_request', { now: at(-300) })).r.frame;
    const admA = (await step(C, 'c', 'admit a', 'admit', { join_request: ja, now: at(-300) })).r;
    await step(A, 'a', 'approval', 'receive', { frame: admA.approval, now: at(-299) });
    await step(A, 'a', 'view 2', 'receive', { frame: admA.view, now: at(-299) });
    await step(A, 'a', 'keys of c', 'receive', { frame: admA.key, now: at(-299) });
    const jb = (await step(B, 'b', 'join request', 'join_request', { now: at(-298) })).r.frame;
    const admB = (await step(C, 'c', 'admit b', 'admit', { join_request: jb, now: at(-298) })).r;
    await step(A, 'a', 'view 3', 'receive', { frame: admB.view, now: at(-297) });
    const jA = await step(A, 'a', 'join of b', 'receive', { frame: jb, now: at(-297) });
    await step(B, 'b', 'approval', 'receive', { frame: admB.approval, now: at(-296) });
    await step(B, 'b', 'view 3', 'receive', { frame: admB.view, now: at(-296) });
    const jB = await step(B, 'b', 'announcement of a', 'receive', { frame: jA.r.out[0], now: at(-296) });
    await step(A, 'a', 'keys of b', 'receive', { frame: jB.r.out[0], now: at(-295) });
    same((await step(B, 'b', 'keys of a', 'receive', { frame: jA.r.out[1], now: at(-295) })).r.verdict, 'accept', `${label}: a and b hold each other`);

    // One renewal each before the expiry: a's deadline becomes T + 60, b's T + 62.
    for (const [P, tag, t, want] of [[A, 'a', -240, 60], [B, 'b', -238, 62]]) {
      const q = await step(P, tag, 'lease request', 'tick', { now: at(t) });
      const ans = await step(C, 'c', `answer to ${tag}`, 'receive', { frame: q.r.out[0], now: at(t + 1) });
      same([ans.r.verdict, ans.r.out.map(kind)], ['accept', [c5.T.lease]], `${label}: the creator renews ${tag} before the expiry`);
      const got = await step(P, tag, 'renewal', 'receive', { frame: ans.r.out[0], now: at(t + 2) });
      same([got.r.verdict, got.st.lease.deadline], ['accept', T + want], `${label}: ${tag}'s deadline after its renewal`);
    }
    const before = await step(C, 'c', 'tick before the expiry', 'tick', { now: at(-1) });
    same([before.r.status, before.r.out, before.st.phase], ['authority', [], 'member'], `${label}: one second before, the creator is live`);
    same((await C.call('authority')).held, true, `${label}: the creator holds the authority key before the expiry`);
    const q2 = await step(A, 'a', 'second lease request', 'tick', { now: at(-180) });

    const ex = await step(C, 'c', 'lease request at the expiry', 'receive', { frame: q2.r.out[0], now: at(0) });
    same([ex.r.verdict, ex.r.out.map(kind), ex.st.phase], ['refuse:terminal', [c5.T.close], 'terminal'], `${label}: the first event at MAX_TTL gives one Close and no lease`);
    same(await c5.judge({ kind: 'close', inner: ex.r.out[0], rx: { room_id: invite.room_id, incarnation: invite.incarnation, authority: invite.authority } }), 'accept',
      `${label}: the automatic Close is signed by the authority key`);
    await released(C, label);
    // A second creator whose first event at MAX_TTL is a tick: the tick reports the end and carries the one Close.
    const C2 = new Creator('creator', 'ttlc2');
    try {
      const t2 = await step(C2, 'c2', 'tick at the expiry', 'tick', { now: at(0) });
      same([t2.r.status, t2.r.out.map(kind), t2.st.phase], ['terminal', [c5.T.close], 'terminal'], `${label}: a tick at MAX_TTL gives one Close and ends the creator`);
      await released(C2, label);
    } finally { C2.close(); }
    const jd = await D.call('join_request', { now: at(1) });
    for (const [name, op, args] of [['tick', 'tick', { now: at(1) }], ['the lease request again', 'receive', { frame: q2.r.out[0], now: at(1) }],
      ['an admission', 'admit', { join_request: jd.frame, now: at(1) }], ['an explicit close', 'close', { now: at(1) }]]) {
      const r = await step(C, 'c', `${name} after the expiry`, op, args);
      same([r.r.verdict, r.r.out ?? [], r.r.approval], ['refuse:terminal', [], undefined], `${label}: ${name} after MAX_TTL`);
    }

    for (const t of [10, 58]) {
      const m = await step(B, 'b', `record at ${t}`, 'send', { text: txt(`b ${t}`), now: at(t) });
      const r = await step(A, 'a', `record at ${t + 1}`, 'receive', { frame: m.r.frame, now: at(t + 1) });
      same([r.r.verdict, r.st.phase, r.st.lease.deadline], ['accept', 'member', T + 60], `${label}: a reads b at ${t + 1} after the creator's expiry`);
    }
    const last = await step(B, 'b', 'record at 59', 'send', { text: txt('b last'), now: at(59) });
    const end = await step(A, 'a', 'record at the deadline', 'receive', { frame: last.r.frame, now: at(60) });
    same([end.r.verdict, end.st.phase], ['refuse:terminal', 'terminal'], `${label}: a ends at the deadline it was granted`);
  } finally {
    C.close(); A.close(); B.close(); D.close();
  }
  return log;
}

// Close lost: two members never receive it. The closed creator answers no lease request, so each member's deadline stays where its last renewal put
// it; authentic records between the members keep arriving and move nothing, and the first frame read at the deadline ends the session.
async function closeLost(label, Creator, First, Second) {
  const log = [];
  const at = (dt) => ({ mono: dt, wall: 1000 + dt });
  const step = async (who, tag, name, op, args) => {
    const r = await who.call(op, args);
    const st = await who.call('state');
    log.push({ who: tag, name, out: digest(frames(r)), verdict: r.verdict, text: r.text, state: st });
    return { r, st };
  };
  const C = new Creator('creator', 'cllc');
  const invite = await C.call('invite');
  const A = new First('joiner', 'clla', invite);
  const B = new Second('joiner', 'cllb', invite);
  const kind = (f) => c5.unwrap(c5.unhex(f))[0];
  try {
    const ja = (await step(A, 'a', 'join request', 'join_request', { now: at(0) })).r.frame;
    const admA = (await step(C, 'c', 'admit a', 'admit', { join_request: ja, now: at(0) })).r;
    await step(A, 'a', 'approval', 'receive', { frame: admA.approval, now: at(1) });
    await step(A, 'a', 'view 2', 'receive', { frame: admA.view, now: at(1) });
    await step(A, 'a', 'keys of c', 'receive', { frame: admA.key, now: at(1) });
    const jb = (await step(B, 'b', 'join request', 'join_request', { now: at(3) })).r.frame;
    const admB = (await step(C, 'c', 'admit b', 'admit', { join_request: jb, now: at(3) })).r;
    await step(A, 'a', 'view 3', 'receive', { frame: admB.view, now: at(4) });
    const jA = await step(A, 'a', 'join of b', 'receive', { frame: jb, now: at(4) });
    await step(B, 'b', 'approval', 'receive', { frame: admB.approval, now: at(5) });
    await step(B, 'b', 'view 3', 'receive', { frame: admB.view, now: at(5) });
    const jB = await step(B, 'b', 'announcement of a', 'receive', { frame: jA.r.out[0], now: at(5) });
    same((await step(A, 'a', 'keys of b', 'receive', { frame: jB.r.out[0], now: at(6) })).r.verdict, 'accept', `${label}: a installs b`);
    same((await step(B, 'b', 'keys of a', 'receive', { frame: jA.r.out[1], now: at(6) })).r.verdict, 'accept', `${label}: b installs a`);

    const cl = await step(C, 'c', 'close', 'close', { now: at(10) });
    same([cl.r.verdict, cl.r.out.length], ['accept', 1], `${label}: the creator closes; the frame is lost`);
    const q1 = await step(A, 'a', 'lease request', 'tick', { now: at(60) });
    same([q1.r.status, q1.r.out.map(kind)], ['active', [c5.T.lreq]], `${label}: a asks for its lease`);
    const ans = await step(C, 'c', 'lease request after close', 'receive', { frame: q1.r.out[0], now: at(61) });
    same([ans.r.verdict, ans.r.out], ['refuse:terminal', []], `${label}: the closed creator answers nothing`);

    const deadline = PARAMS.window;
    for (const t of [100, 200, deadline - 2]) {
      const m = await step(B, 'b', `record at ${t}`, 'send', { text: txt(`b ${t}`), now: at(t) });
      const r = await step(A, 'a', `record at ${t + 1}`, 'receive', { frame: m.r.frame, now: at(t + 1) });
      same([r.r.verdict, r.r.text, r.st.phase, r.st.lease.deadline], ['accept', txt(`b ${t}`), 'member', deadline], `${label}: authentic record at ${t + 1} moves no deadline`);
    }
    const last = await step(B, 'b', 'record at the deadline', 'send', { text: txt('b last'), now: at(deadline - 1) });
    same(last.r.verdict, 'accept', `${label}: b still sends`);
    const ex = await step(A, 'a', 'record at the deadline', 'receive', { frame: last.r.frame, now: at(deadline) });
    same([ex.r.verdict, ex.st.phase, ex.st.send, ex.st.chains], ['refuse:terminal', 'terminal', null, {}], `${label}: a expires on the record read at the deadline`);
    same((await step(A, 'a', 'send after expiry', 'send', { text: txt('a late'), now: at(deadline + 1) })).r.verdict, 'refuse:terminal', `${label}: nothing is sent after expiry`);
  } finally {
    C.close(); A.close(); B.close();
  }
  return log;
}

const runs = {};
runs['js-js'] = await scenario('js-js', JsParty, JsParty, 'approval-first');
runs['js-js-view-first'] = await scenario('js-js-view-first', JsParty, JsParty, 'view-first');
if (!jsOnly) {
  for (const [name, Cr, Jn] of [['rust-js', RustParty, JsParty], ['js-rust', JsParty, RustParty], ['rust-rust', RustParty, RustParty]]) runs[name] = await scenario(name, Cr, Jn, 'approval-first');
  runs['js-rust-view-first'] = await scenario('js-rust-view-first', JsParty, RustParty, 'view-first');
  runs['rust-js-view-first'] = await scenario('rust-js-view-first', RustParty, JsParty, 'view-first');
  for (const name of ['rust-js', 'js-rust', 'rust-rust']) same(runs[name], runs['js-js'], `transcript of ${name} against js-js`);
  // The order of delivery changes only the steps in which it differs: the end state is the same.
  for (const name of ['js-rust-view-first', 'rust-js-view-first']) same(runs[name].at(-1), runs['js-js-view-first'].at(-1), `the last state of ${name}`);
}

const groups = {};
const kinds = jsOnly ? [['js', JsParty]] : [['js', JsParty], ['rust', RustParty]];
for (const [cn, Cr] of kinds) for (const [an, Ap] of kinds) for (const [bn, Bp] of kinds) {
  for (const order of ['view-first', 'join-first']) groups[`${cn}-${an}-${bn}-${order}`] = await group(`${cn}-${an}-${bn}-${order}`, Cr, Ap, Bp, order);
}
const counters = {};
for (const [cn, Cr] of kinds) for (const [an, Ap] of kinds) for (const [bn, Bp] of kinds) counters[`${cn}-${an}-${bn}`] = await counterAcrossViews(`counter ${cn}-${an}-${bn}`, Cr, Ap, Bp);
const recoveries = {};
for (const mode of ['answered', 'expired', 'bounds']) for (const [cn, Cr] of kinds) for (const [an, Ap] of kinds) recoveries[`${cn}-${an}-${mode}`] = await recovery(`recovery ${cn}-${an}-${mode}`, Cr, Ap, mode);
for (const [name, log] of Object.entries(recoveries)) same(log, recoveries[`js-js-${name.split('-').at(-1)}`], `transcript of the recovery run ${name}`);
const announces = {};
for (const [cn, Cr] of kinds) for (const [jn, Jn] of kinds) announces[`${cn}-${jn}`] = await announce(`announce ${cn}-${jn}`, Cr, Jn);
for (const [name, log] of Object.entries(announces)) same(log, announces['js-js'], `transcript of the announce run ${name}`);
const rotations = {};
for (const [cn, Cr] of kinds) for (const [an, Ap] of kinds) rotations[`${cn}-${an}`] = await rotation(`rotation ${cn}-${an}`, Cr, Ap);
for (const [name, log] of Object.entries(rotations)) same(log, rotations['js-js'], `transcript of the rotation run ${name}`);
const admits = {};
const admitOrders = ['announce-first', 'key-first', 'join-last'];
for (const order of admitOrders) for (const [cn, Cr] of kinds) for (const [an, Ap] of kinds) for (const [bn, Bp] of kinds) {
  admits[`${cn}-${an}-${bn}-${order}`] = await admitAfterRotation(`admit after rotation ${cn}-${an}-${bn}-${order}`, Cr, Ap, Bp, order);
}
for (const [name, log] of Object.entries(admits)) same(log, admits[`js-js-js-${admitOrders.find((o) => name.endsWith(o))}`], `transcript of the admission run ${name}`);
const closes = {};
for (const [cn, Cr] of kinds) for (const [an, Ap] of kinds) closes[`${cn}-${an}`] = await closeBehind(`close behind ${cn}-${an}`, Cr, Ap);
for (const [name, log] of Object.entries(closes)) same(log, closes['js-js'], `transcript of the close run ${name}`);
const pendings = {};
for (const [cn, Cr] of kinds) for (const [jn, Jn] of kinds) pendings[`${cn}-${jn}`] = await closePending(`close pending ${cn}-${jn}`, Cr, Jn);
for (const [name, log] of Object.entries(pendings)) same(log, pendings['js-js'], `transcript of the pending close run ${name}`);
const ttls = {};
for (const [cn, Cr] of kinds) for (const [an, Ap] of kinds) for (const [bn, Bp] of kinds) ttls[`${cn}-${an}-${bn}`] = await maxTtl(`max ttl ${cn}-${an}-${bn}`, Cr, Ap, Bp);
for (const [name, log] of Object.entries(ttls)) same(log, ttls['js-js-js'], `transcript of the MAX_TTL run ${name}`);
const losts = {};
for (const [cn, Cr] of kinds) for (const [an, Ap] of kinds) for (const [bn, Bp] of kinds) losts[`${cn}-${an}-${bn}`] = await closeLost(`close lost ${cn}-${an}-${bn}`, Cr, Ap, Bp);
for (const [name, log] of Object.entries(losts)) same(log, losts['js-js-js'], `transcript of the lost close run ${name}`);
const waits = {};
for (const [cn, Cr] of kinds) for (const [an, Ap] of kinds) waits[`${cn}-${an}`] = await waitingJoins(`waiting joins ${cn}-${an}`, Cr, Ap);
for (const [name, log] of Object.entries(waits)) same(log, waits['js-js'], `transcript of the waiting join run ${name}`);
const crossed = {};
for (const [cn, Cr] of kinds) for (const [an, Ap] of kinds) for (const [bn, Bp] of kinds) crossed[`${cn}-${an}-${bn}`] = await crossedJoins(`crossed joins ${cn}-${an}-${bn}`, Cr, Ap, Bp);
for (const [name, log] of Object.entries(crossed)) same(log, crossed['js-js-js'], `transcript of the crossed join run ${name}`);
const transferRuns = {};
for (const [cn, Cr] of kinds) for (const [an, Ap] of kinds) for (const [bn, Bp] of kinds) transferRuns[`${cn}-${an}-${bn}`] = await transfers(`transfers ${cn}-${an}-${bn}`, Cr, Ap, Bp);
for (const [name, log] of Object.entries(transferRuns)) same(log, transferRuns['js-js-js'], `transcript of the transfer run ${name}`);
const boundRuns = {};
for (const [cn, Cr] of kinds) for (const [jn, Jn] of kinds) boundRuns[`${cn}-${jn}`] = await transferBounds(`transfer bounds ${cn}-${jn}`, Cr, Jn);
for (const [name, log] of Object.entries(boundRuns)) same(log, boundRuns['js-js'], `transcript of the transfer bound run ${name}`);
const races = {};
for (const [cn, Cr] of kinds) for (const [an, Ap] of kinds) for (const [bn, Bp] of kinds) races[`${cn}-${an}-${bn}`] = await keysRace(`keys race ${cn}-${an}-${bn}`, Cr, Ap, Bp);
for (const [name, log] of Object.entries(races)) same(log, races['js-js-js'], `transcript of the keys race run ${name}`);
const budgets = {};
for (const [pn, Pp] of kinds) budgets[pn] = await joinBudget(`budget ${pn}`, Pp);
for (const [name, log] of Object.entries(budgets)) same(log, budgets.js, `transcript of the budget run ${name}`);
const limits = {};
for (const [cn, Cr] of kinds) for (const [jn, Jn] of kinds) limits[`${cn}-${jn}`] = await counterAtLimit(`limit ${cn}-${jn}`, Cr, Jn);
for (const [name, log] of Object.entries(limits)) same(log, limits['js-js'], `transcript of the limit run ${name}`);
for (const [name, log] of Object.entries(counters)) same(log, counters['js-js-js'], `transcript of the counter run ${name}`);
for (const [name, log] of Object.entries(groups)) {
  const ref = groups[`js-js-js-${name.endsWith('view-first') ? 'view-first' : 'join-first'}`];
  same(log, ref, `transcript of the group ${name}`);
}

console.log(`${failed ? 'FAILED' : 'ok'}: ${Object.keys(runs).length} runs, ${runs['js-js'].length} steps each, transcripts equal in every assignment of the roles; `
  + `${Object.keys(boundRuns).length} transfer bound runs, ${boundRuns['js-js'].length} steps each, equal to js-js; `
  + `${Object.keys(transferRuns).length} transfer runs, ${transferRuns['js-js-js'].length} steps each, equal to js-js-js; `
  + `${Object.keys(groups).length} group runs of three, ${groups['js-js-js-view-first'].length} steps each, equal to js-js-js; `
  + `${Object.keys(counters).length} counter runs across views, ${counters['js-js-js'].length} steps each, equal to js-js-js; `
  + `${Object.keys(limits).length} runs at the last counter, ${limits['js-js'].length} steps each, equal to js-js; `
  + `${Object.keys(recoveries).length} recovery runs, ${['answered', 'expired', 'bounds'].map((m) => recoveries[`js-js-${m}`].length).join('/')} steps, equal to js-js; `
  + `${Object.keys(announces).length} announce runs, ${announces['js-js'].length} steps each, equal to js-js; `
  + `${Object.keys(rotations).length} rotation runs, ${rotations['js-js'].length} steps each, equal to js-js; `
  + `${Object.keys(admits).length} admission runs after a rotation, ${admitOrders.map((o) => admits[`js-js-js-${o}`].length).join('/')} steps, equal to js-js-js; `
  + `${Object.keys(closes).length} close runs two views behind, ${closes['js-js'].length} steps each, equal to js-js; `
  + `${Object.keys(pendings).length} close runs before admission, ${pendings['js-js'].length} steps each, equal to js-js; `
  + `${Object.keys(ttls).length} MAX_TTL runs, ${ttls['js-js-js'].length} steps each, equal to js-js-js; `
  + `${Object.keys(losts).length} lost close runs, ${losts['js-js-js'].length} steps each, equal to js-js-js; `
  + `${Object.keys(waits).length} waiting join runs, ${waits['js-js'].length} steps each, equal to js-js; `
  + `${Object.keys(crossed).length} crossed join runs, ${crossed['js-js-js'].length} steps each, equal to js-js-js; `
  + `${Object.keys(races).length} keys race runs, ${races['js-js-js'].length} steps each, equal to js-js-js; `
  + `${Object.keys(budgets).length} join budget runs, ${budgets.js.length} steps each, equal to js`);
process.exit(failed);
