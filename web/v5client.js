// The web client's v5 member: one v5 session (v5session.js) behind the interface link.js drives (handle, tick, hello, pad, send, byeFrame, route,
// sendable, urgent), with the W15 invitation and the W12 outer encryption around it. Frames from the session are sealed before they reach the
// socket: room-class types under room_key, records under this member's frame key of its current generation. A received frame is tried under
// room_key, then under the frame key of each peer this member holds; one that opens under none is dropped. Every call into the session runs one
// at a time, in order of arrival.
// A text is sealed into a record only once this member holds the receive keys of every other member of its view: its Keys carry the position of
// its chain, so a record built before them would stay behind for those members. At most 64 texts wait, and after 15 s they go out in any case.
//
// A file or voice message goes out one record at a time: sendFile takes it whole, and the transport calls pull when its queue is empty, so at
// most one of its records waits sealed. A change of view or the end cuts it: its waiting record is not handed over (sendable) and no member
// gets part of it.
//
// Events for the page: msg {nick, fp, id, text, ttl, once}, filestart {nick, fp, name, size, voice}, file {nick, fp, id, name, mime, data, ttl,
// once, voice} (a file or voice message received whole, its digest checked; a read-once one comes without text or bytes, which reveal(id) gives
// once), expire {id} (the message reached its deadline: whatever shows it goes), sent {name} and notsent {name, why} (this member's transfer), join {id, nick, fp} (a member of the adopted view), leave {nick, fp} (a member the adopted view no
// longer names), knock {id, fp} (a join request at the creator), admitted, and end {reason}: 'closed' (the creator's Close), 'expired' (the lease
// or the incarnation ran out) or 'removed'. For diagnostics, times only, diag {what, deadline}: 'lease request' (one went out), 'lease renewed'
// (an answer was taken), 'held ready' or 'held timeout' (waiting texts went out because the keys of every member are held, or after 15 s); the
// deadline is the lease deadline in seconds of the monotonic reading. trace {what}: a record sent or held, and each frame received with its type
// and the session's verdict; no content and no key.
import * as c5 from './v5codec.js';
import { Session, Load } from './v5session.js';
import { ml_kem768 } from './mlkem.js';
import { fingerprint, SAS_EMOJI } from './boxcrypto.js';

const { hex, unhex, T } = c5;
// Lease values of the specification (S5, initial): window and slack of the deadline, renewal period, window of a fresh request (seconds).
export const PARAMS = { window: 300, slack: 5, period: 60, fresh_window: 15 };
const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
const KEM = { keygen: (seed) => ml_kem768.keygen(seed), encapsulate: (pk, m) => ml_kem768.encapsulate(pk, m), decapsulate: (ct, sk) => ml_kem768.decapsulate(ct, sk) };
const B32 = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const clock = () => ({ mono: Math.floor(performance.now() / 1000), wall: Math.floor(Date.now() / 1000) });
// The same readings in milliseconds, for the deadlines of shown messages: a message is never cut short by rounding.
const clockMs = () => ({ mono: performance.now(), wall: Date.now() });
const nickOf = (fp) => `member ${fp.slice(0, 4)}`;
const HELD = 64;
// Seconds a read-once message stays open after its reveal, or its ttl if shorter.
const OPEN_S = 20;
// Zeroes the content an event carries; a string cannot be overwritten in place, it is dropped.
const wipe = (e) => { if (e.data) e.data.fill(0); if (e.text) e.text = ''; };
const HOLD_S = 15;
// Encryptions under room_key in one session (L11) and under one frame key (L12), each counted before it is made.
const ROOM_BUDGET = 2 ** 16, FRAME_KEY_BUDGET = 2 ** 24;
const rd = (b) => b.reduce((v, x) => v * 256 + x, 0);
// A file name as it goes out: no control character or path separator, at most 255 bytes of UTF-8, 'file' if nothing is left.
const cleanName = (n) => {
  let out = '';
  for (const ch of String(n)) {
    if (/\p{Cc}/u.test(ch) || '/\\:'.includes(ch)) continue;
    if (new TextEncoder().encode(out + ch).length > 255) break;
    out += ch;
  }
  return out.trim() || 'file';
};
const annName = (a) => (a.kind === 'voice' ? 'voice message' : new TextDecoder().decode(unhex(a.name)));

export class V5 {
  // Each record sealed and not yet handed to the socket, by its frame: the view and the generation it was sealed under.
  #stamps = new WeakMap();
  #requests = new WeakSet(); // the sealed lease requests
  #seenView; // the view #members last compared
  #keys = new WeakMap(); // each sealed Keys frame -> the checkpoint (hex) of the view it was sealed under
  #purgedAt; // the view purge last ran for

  // A new incarnation on this client: fresh S, incarnation and authority seed. -> { client, fragment }.
  static async create(keyword) {
    const secret = rand(32), incarnation = rand(8), seed = rand(32);
    const authority = (await c5.signer(hex(seed))).pub;
    const kw = c5.keywordOf(keyword) !== '';
    const { roomId, roomKey } = await c5.deriveRoom(secret, incarnation, keyword);
    const fragment = c5.inviteFragment({ secret, incarnation, authority, keyword: kw });
    secret.fill(0);
    const room = { room_id: hex(roomId), incarnation: hex(incarnation), rules_hash: hex(await c5.rulesHash(kw)), authority_seed: hex(seed) };
    seed.fill(0);
    const s = await Session.creator({ rand, kem: KEM, params: PARAMS, now: clock(), room });
    return { client: await V5.#wrap(s, roomId, roomKey, true), fragment };
  }

  // A joiner from a parsed invitation (c5.parseInvite) and the keyword, if the link says one is needed.
  static async join(invite, keyword) {
    const { roomId, roomKey } = await c5.deriveRoom(invite.secret, invite.incarnation, invite.keyword ? keyword : '');
    invite.secret.fill(0);
    const inv = { room_id: hex(roomId), incarnation: hex(invite.incarnation), rules_hash: hex(await c5.rulesHash(invite.keyword)), authority: hex(invite.authority) };
    const s = await new Load().joiner({ rand, kem: KEM, params: PARAMS, invite: inv, clock });
    return V5.#wrap(s, roomId, roomKey, false);
  }

  static async #wrap(s, roomId, roomKey, creator) {
    const c = new V5();
    c.s = s; c.roomId = roomId; c.roomKey = roomKey; c.creator = creator;
    c.fp = await fingerprint(s.id);
    c.nick = creator ? 'creator' : nickOf(c.fp);
    c.peers = new Map(); // hex(id) -> {nick, fp}: the members of the adopted view
    c.knocks = new Map(); // hex(id) -> join request (hex inner), at the creator
    // Encryptions made under room_key in this session and under the current frame key (L11, L12); exhausted once room_key's ran out.
    c.roomUses = 0; c.frameUses = 0; c.frameKey = null; c.exhausted = false;
    // Outer decryptions tried on received frames, for diagnostics: room_key first, then each frame key held, until one opens.
    c.opens = 0;
    // The imported outer keys, by the raw key they came from: room_key and the frame keys of the chains the session holds, nothing else.
    c.outerKeys = new Map();
    // Senders and generations already reported lost: more of their records went missing than a receiver may skip.
    c.gaps = new Set();
    c.byeFrame = null; // the sealed Close, once the creator has closed
    c.over = false;
    c.outgoing = null; // the file or voice message going out, sealed one record at a time by pull
    c.transfers = 0; // ids of the transfers this member started
    c.cut = new Set(); // ids of the transfers cut before they were done: their queued records are not handed over
    // Messages shown with a deadline, and read-once messages not yet past theirs, by id: {start, window, sealed}; the read-once ids revealed.
    c.items = new Map();
    c.consumed = new Set();
    c.held = []; // texts waiting for the keys of every member
    c.heldSince = null;
    c.released = null; // why the waiting texts last went out, reported at the next event
    c.asked = false; // a lease request was sealed since the last event that said so
    c.traces = []; // traces of sends, reported at the next event
    c.q = Promise.resolve();
    return c;
  }

  route() { return hex(this.roomId); }

  #traceOut(innerHex) {
    try {
      const r = c5.parseRecord(c5.unwrap(unhex(innerHex)));
      this.traces.push(`out rec g=${rd(r.g)} n=${rd(r.n)} t=${clock().mono}`);
    } catch { /* not a record */ }
  }
  #traced(ev) { for (const what of this.traces.splice(0)) ev.push({ type: 'trace', what }); }

  #released(ev) { if (this.released) { ev.push({ type: 'diag', what: this.released, deadline: this.#deadline() }); this.released = null; } }

  #deadline() { return this.s.lease ? this.s.lease.accepted.mono + PARAMS.window : null; }

  // One call into the session at a time.
  #lock(fn) {
    const r = this.q.then(() => { if (this.disposed) throw new Error('the session is over'); return fn(); });
    this.q = r.then(() => {}, () => {});
    return r;
  }

  // One outer encryption, counted before it is made. Under the frame key: past 2^24 for that key nothing is encrypted (a new frame key
  // starts the count again). Under room_key: past 2^16 in the session nothing is encrypted and the session ends at the next event. null if
  // refused.
  async #seal(innerHex) {
    const inner = unhex(innerHex);
    let key;
    if (c5.classOf(inner) === 1) {
      key = this.s.tx.fk;
      if (key !== this.frameKey) { this.frameKey = key; this.frameUses = 0; }
      if (this.frameUses >= FRAME_KEY_BUDGET) { this.traces.push(`out refuse frame key budget t=${clock().mono}`); return null; }
      this.frameUses++;
    } else {
      if (this.roomUses >= ROOM_BUDGET) { this.exhausted = true; return null; }
      this.roomUses++;
      key = this.roomKey;
    }
    return c5.sealOuter(key, this.roomId, inner, rand(12));
  }
  // The end of a session whose room_key budget ran out (L11), reported with the events of the call that reached it. Every call that reads the
  // clock ends here, so a lease request it sealed is said here too, whichever call it left with.
  #budgetEnd(ev) {
    if (this.asked) { this.asked = false; ev.push({ type: 'diag', what: 'lease request', deadline: this.#deadline() }); }
    if (this.exhausted) this.#end(ev, 'exhausted');
    const o = this.outgoing;
    // A transfer does not outlive the view it was announced in, nor the session.
    if (o && (this.over || this.s.phase !== 'member' || this.s.view.seq !== o.seq)) this.#cutOut(ev, 'the room changed');
  }
  #cutOut(ev, why) {
    const o = this.outgoing;
    this.outgoing = null;
    this.cut.add(o.id);
    o.data.fill(0);
    ev.push({ type: 'notsent', name: o.name, why });
  }
  // A record of this member's chain, stamped with the view and the generation it is sealed under, for the check at the hand-over.
  async #sealRecord(innerHex, transfer = null) {
    const stamp = { seq: this.s.view.seq, g: this.s.tx.g, transfer };
    const f = await this.#seal(innerHex);
    if (f) this.#stamps.set(f, stamp);
    return f;
  }
  async #sealAll(list) {
    const out = [];
    for (const f of list ?? []) {
      const lreq = c5.unwrap(unhex(f))[0] === T.lreq;
      if (lreq) this.asked = true;
      const x = await this.#seal(f);
      if (!x) continue;
      out.push(x);
      if (lreq) this.#requests.add(x);
      if (c5.unwrap(unhex(f))[0] === T.key) this.#keys.set(x, hex(c5.parseKey(c5.unwrap(unhex(f))).chk));
    }
    return out;
  }

  // The records of the waiting texts, once the keys of every other member of the view are held or after HOLD_S seconds. A text the session
  // refuses then (its lease ran out) is dropped.
  #ready() {
    const me = hex(this.s.id);
    return this.s.view.members.every((m) => m === me || this.s.peers.has(m));
  }

  async #release() {
    if (!this.held.length || this.s.phase !== 'member') return [];
    const ready = this.#ready();
    if (!ready && clock().mono - this.heldSince < HOLD_S) return [];
    this.heldSince = null;
    this.released = ready ? 'held ready' : 'held timeout';
    const out = [];
    for (const t of this.held.splice(0)) {
      const r = await this.s.send(t, clock());
      if (r.verdict === 'accept') this.#traceOut(r.frame);
      out.push(...(await this.#sealAll(r.out)));
      const rec = r.verdict === 'accept' ? await this.#sealRecord(r.frame) : null;
      if (rec) out.push(rec);
    }
    return out;
  }

  // The keys are tried in the session's order; each is imported the first time it is tried and kept while the session holds it.
  async #open(frame) {
    const live = new Set([this.roomKey]);
    for (const ch of this.s.chains.values()) live.add(ch.fk);
    for (const raw of this.outerKeys.keys()) if (!live.has(raw)) this.outerKeys.delete(raw);
    const key = async (raw) => this.outerKeys.get(raw) ?? this.outerKeys.set(raw, await c5.openKey(raw)).get(raw);
    this.opens++;
    const inner = await c5.openOuter(await key(this.roomKey), this.roomId, 0, frame);
    if (inner) return inner;
    for (const ch of this.s.chains.values()) {
      this.opens++;
      const i = await c5.openOuter(await key(ch.fk), this.roomId, 1, frame);
      if (i) return i;
    }
    return null;
  }

  // Members of the adopted view other than this one; new ones are reported as joins, those the view no longer names as leaves. A view is
  // compared once: views are replaced, never changed in place.
  async #members(ev) {
    if (this.#seenView === this.s.view) return;
    this.#seenView = this.s.view;
    const members = this.s.view?.members ?? [];
    for (const [id, p] of this.peers) if (!members.includes(id)) { this.peers.delete(id); ev.push({ type: 'leave', ...p }); }
    const self = hex(this.s.id);
    for (const id of members) {
      if (id === self || this.peers.has(id)) continue;
      const fp = await fingerprint(unhex(id));
      const p = { nick: nickOf(fp), fp };
      this.peers.set(id, p);
      ev.push({ type: 'join', id, ...p });
    }
  }

  // An expiry is traced first with the clock readings that decided it.
  #end(ev, reason) {
    if (this.over) return;
    this.over = true;
    this.outerKeys.clear();
    for (const it of this.items.values()) if (it.sealed) wipe(it.sealed);
    this.items.clear();
    if (reason === 'expired' && this.s.lease) {
      const now = clock(), sent = this.s.lease.accepted;
      ev.push({ type: 'trace', what: `expired mono=${now.mono} wall=${now.wall} sent_mono=${sent.mono} sent_wall=${sent.wall} deadline=${this.#deadline()}` });
    }
    ev.push({ type: 'end', reason });
  }

  handle(buf, _now) {
    return this.#lock(async () => {
      const ev = [];
      this.#traced(ev);
      const inner = await this.#open(new Uint8Array(buf));
      if (!inner) ev.push({ type: 'trace', what: `in drop t=${clock().mono}` });
      if (!inner || this.over) return { out: [], ev };
      const cn = c5.unwrap(inner);
      if (this.creator && cn[0] === T.join) {
        ev.push({ type: 'trace', what: `in type=12 knock t=${clock().mono}` });
        const id = hex(cn.slice(42, 74));
        if (!this.s.view.members.includes(id) && !this.knocks.has(id)) {
          this.knocks.set(id, hex(inner));
          ev.push({ type: 'knock', id, fp: await fingerprint(unhex(id)) });
        }
        return { out: [], ev };
      }
      const r = await this.s.receive(hex(inner), clock());
      let rec = '';
      if (cn[0] === T.rec) try { const p = c5.parseRecord(cn); rec = ` from=${(await fingerprint(p.frm)).slice(0, 4)} g=${rd(p.g)} n=${rd(p.n)}`; } catch { /* malformed */ }
      // A pad is cover: accepted, it moves the chain and leaves no event, not even a trace.
      if (!(r.verdict === 'accept' && r.payload?.kind === 'pad')) ev.push({ type: 'trace', what: `in type=${cn[0]}${rec} ${r.verdict} t=${clock().mono}` });
      if (cn[0] === T.lease && (r.verdict === 'accept' || r.verdict === 'behind')) ev.push({ type: 'diag', what: 'lease renewed', deadline: this.#deadline() });
      if (r.verdict === 'admitted') ev.push({ type: 'admitted' });
      // Past the skip bound the rest of this sender's records in this generation cannot be read here: said once, so the member can rejoin.
      if (r.verdict === 'refuse:gap') {
        const p = c5.parseRecord(cn), fp = await fingerprint(p.frm), k = `${fp}/${rd(p.g)}`;
        if (!this.gaps.has(k)) { this.gaps.add(k); ev.push({ type: 'gap', nick: nickOf(fp), fp }); }
      }
      if (r.verdict === 'accept' && (r.payload?.kind === 'file' || r.payload?.kind === 'voice')) {
        const fp = await fingerprint(c5.parseRecord(cn).frm);
        ev.push({ type: 'filestart', nick: nickOf(fp), fp, name: annName(r.payload), size: r.payload.size, voice: r.payload.kind === 'voice' });
      }
      if (r.verdict === 'accept' && r.complete) {
        const fp = await fingerprint(c5.parseRecord(cn).frm);
        const a = r.complete.announcement;
        this.#present(ev, { type: 'file', nick: nickOf(fp), fp, id: `${fp}/${r.complete.g}/${r.complete.n}`, name: annName(a), mime: a.mime, data: unhex(r.complete.data), ttl: a.ttl, once: a.flags === 1, voice: a.kind === 'voice' });
      }
      if (r.verdict === 'accept' && r.payload?.kind === 'text') {
        const p = c5.parseRecord(cn);
        const fp = await fingerprint(p.frm);
        const text = new TextDecoder().decode(unhex(r.payload.text));
        this.#present(ev, { type: 'msg', nick: nickOf(fp), fp, id: `${fp}/${rd(p.g)}/${rd(p.n)}`, text, ttl: r.payload.ttl, once: r.payload.flags === 1 });
      }
      if (this.s.phase !== 'pending') await this.#members(ev);
      if (r.verdict === 'terminal:closed') this.#end(ev, 'closed');
      else if (r.verdict === 'removed') this.#end(ev, 'removed');
      else if (this.s.phase === 'terminal') this.#end(ev, 'expired');
      const out = [...(await this.#sealAll(r.out)), ...(await this.#release())];
      this.#released(ev);
      this.#budgetEnd(ev);
      return { out, ev };
    });
  }

  // Shows a message that arrived: an ordinary one at once, its deadline starting now if it has a ttl; a read-once one sealed, its content kept for
  // reveal. A message already shown or consumed shows nothing.
  #present(ev, e) {
    if (this.consumed.has(e.id) || this.items.has(e.id)) { wipe(e); return; }
    if (e.once) {
      this.items.set(e.id, { start: null, window: e.ttl > 0 ? Math.min(e.ttl, OPEN_S) : OPEN_S, sealed: e });
      ev.push({ ...e, ...(e.type === 'msg' ? { text: '' } : { data: new Uint8Array(0) }) });
      return;
    }
    if (e.ttl > 0) this.items.set(e.id, { start: clockMs(), window: e.ttl, sealed: null });
    ev.push(e);
  }

  // The content of read-once message id, once: its deadline starts now. Null for a message already revealed, unknown, or after the end.
  reveal(id) {
    if (this.over) return null;
    const it = this.items.get(id);
    if (!it?.sealed) return null;
    const e = it.sealed;
    it.sealed = null;
    it.start = clockMs();
    this.consumed.add(id);
    return e;
  }

  // The messages whose deadline has passed, each once.
  #expire(ev) {
    const now = clockMs();
    for (const [id, it] of [...this.items]) {
      if (it.start && Math.max(now.mono - it.start.mono, now.wall - it.start.wall) >= it.window * 1000) {
        this.items.delete(id);
        ev.push({ type: 'expire', id });
      }
    }
  }

  // Presents message id again, as a second delivery past the chain would. For tests only.
  presentAgainForTest(id) {
    const ev = [];
    this.#present(ev, { type: 'msg', nick: '', fp: '', id, text: 'again', ttl: 0, once: true });
    return ev;
  }

  tick(_now) {
    return this.#lock(async () => {
      const ev = [];
      if (this.over) return { out: [], ev };
      this.#traced(ev);
      this.#expire(ev);
      const r = await this.s.tick(clock());
      const out = [...(await this.#sealAll(r.out)), ...(await this.#release())];
      this.#released(ev);
      if (this.s.phase === 'terminal') this.#end(ev, 'expired');
      this.#budgetEnd(ev);
      return { out, ev };
    });
  }

  // The first frame on a connection: a joiner's join request (the same bytes each time, at most 8); nothing for the creator.
  hello() {
    return this.#lock(async () => {
      if (this.creator || this.s.phase !== 'pending') return null;
      const r = await this.s.joinRequest(clock());
      return r.frame ? this.#seal(r.frame) : null;
    });
  }

  // A pad record (W21) for a cover slot with nothing else to send: a record of this member's chain under its frame key, so it moves the chain,
  // counts against the frame key and the index bound, and is checked at the hand-over like any record. -> the frames (the session's own
  // frames first, if its clock produced any), nothing when no record can go out: pending, over, exhausted. -> {out, ev}.
  pad() {
    return this.#lock(async () => {
      const ev = [];
      if (this.over || this.exhausted || this.s.phase !== 'member') return { out: [], ev };
      const r = await this.s.send(hex(c5.encodePayload({ kind: 'pad' })), clock());
      const out = await this.#sealAll(r.out);
      if (r.verdict === 'accept') { const rec = await this.#sealRecord(r.frame); if (rec) out.push(rec); }
      this.#budgetEnd(ev);
      return { out, ev };
    });
  }

  // Whether `frame` is a lease request: the transport sends it at the next slot, ahead of what already waits. It depends on nothing queued
  // before it (the creator checks only the room, the member's place in its view and the request counter), and requests keep their order.
  urgent(frame) { return this.#requests.has(frame); }

  // Whether `frame` is a Keys frame sealed under a view this member has since left: its recipients drop it ('classify:earlier'), and the chain
  // it carries went out again under every view adopted after it. Read-only.
  stale(frame) {
    const k = this.#keys.get(frame);
    return k !== undefined && !!this.s.view && k !== hex(this.s.view.chk);
  }
  // Removes the stale Keys frames from the transport's queue (an Outbox) once per adopted view. -> how many were removed.
  purge(queue) {
    if (!this.s.view || this.#purgedAt === this.s.view) return 0;
    this.#purgedAt = this.s.view;
    const n = queue.drop((f) => this.stale(f));
    if (n) this.traces.push(`out drop keys n=${n} view=${this.s.view.seq} t=${clock().mono}`);
    return n;
  }

  // Whether `frame` may be handed to the socket now. Nothing may once the session is over or its lease deadline has passed on the clock (the
  // tick that ends it may not have run yet); a record sealed under a generation this member has since left (it adopted a removal) may not
  // either. A refusal is traced. Synchronous and read-only, so the check and the hand-over happen in one turn, never across an adoption.
  sendable(frame) {
    const st = this.#stamps.get(frame);
    this.#stamps.delete(frame);
    const now = clock(), acc = this.s.lease?.accepted;
    if (this.over || this.s.phase === 'terminal' || (acc && Math.max(now.mono - acc.mono, now.wall - acc.wall) >= PARAMS.window)) {
      this.traces.push(`out drop over t=${now.mono}`);
      return false;
    }
    if (this.stale(frame)) {
      this.traces.push(`out drop keys view=${this.s.view.seq} t=${now.mono}`);
      return false;
    }
    if (!st) return true;
    if (st.transfer !== null && this.cut.has(st.transfer)) {
      this.traces.push(`out drop chunk of a cut transfer t=${now.mono}`);
      return false;
    }
    if (this.s.tx && this.s.tx.g === st.g) return true;
    this.traces.push(`out drop rec g=${st.g} view=${st.seq} t=${clock().mono}`);
    return false;
  }

  // A text that each recipient shows for ttl seconds (0: no deadline), or read-once.
  send(text, ttl = 0, once = false) {
    return this.#lock(async () => {
      if (this.over || this.exhausted) throw new Error('not sent (the session is over)');
      const t = hex(c5.textPayload(new TextEncoder().encode(text), ttl, once));
      if (this.s.phase === 'member' && !this.held.length && this.#ready()) {
        const r = await this.s.send(t, clock());
        if (r.verdict !== 'accept') throw new Error(`not sent (${r.verdict})`);
        this.#traceOut(r.frame);
        const out = await this.#sealAll(r.out);
        const rec = await this.#sealRecord(r.frame);
        if (!rec) throw new Error('not sent (exhausted)');
        return [...out, rec];
      }
      if (this.s.phase !== 'member') throw new Error(this.s.phase === 'pending' ? 'not admitted yet' : 'not sent (refuse:terminal)');
      if (this.held.length >= HELD) throw new Error('not sent (waiting for the keys of a member)');
      this.held.push(t);
      this.heldSince ??= clock().mono;
      this.traces.push(`held texts=${this.held.length} t=${clock().mono}`);
      return this.#release();
    });
  }

  // A file, or a voice message (no name, an audio type), to go out one record at a time through pull. One at a time: another while one is going
  // out is refused. The type is kept if the clients show it, otherwise it goes as application/octet-stream; the name loses control characters
  // and path separators and is cut to 255 bytes. -> the number of records it takes.
  sendFile(name, mime, data, ttl = 0, once = false, voice = false) {
    return this.#lock(async () => {
      if (this.over || this.exhausted) throw new Error('not sent (the session is over)');
      if (this.s.phase !== 'member') throw new Error(this.s.phase === 'pending' ? 'not admitted yet' : 'not sent (refuse:terminal)');
      if (this.outgoing) throw new Error('a transfer is still going out. Send this one when it is done.');
      const max = voice ? c5.MAX_VOICE : c5.MAX_FILE;
      if (data.length < 1 || data.length > max) throw new Error(voice ? 'a voice message must be 1 byte to 512 KB' : 'files must be 1 byte to 5 MB');
      const type = String(mime).split(';')[0].trim().toLowerCase();
      if (voice && !c5.AUDIO_TYPES.includes(type)) throw new Error('this browser records voice in a type the other clients do not play');
      const shown = voice ? 'voice message' : cleanName(name);
      const count = Math.ceil(data.length / c5.CHUNK);
      const ann = c5.encodePayload({ kind: voice ? 'voice' : 'file', ttl, flags: once ? 1 : 0, size: data.length, count, sha256: hex(await c5.sha256(data)),
        mime: voice || c5.FILE_TYPES.includes(type) ? type : 'application/octet-stream', name: voice ? '' : hex(new TextEncoder().encode(shown)) });
      this.outgoing = { id: ++this.transfers, name: shown, ann: hex(ann), data: data.slice(), count, next: -1, g: null, n: null, seq: this.s.view.seq, since: clock().mono };
      return count + 1;
    });
  }

  // The next record of the transfer going out, sealed now: the announcement, then the chunks in order. Called by the transport only when its
  // queue is empty, so at most one sealed record of a transfer waits at a time and nothing of it outlives a change of view. Nothing while texts
  // wait, and nothing before this member holds the keys of every other member (or for HOLD_S seconds), as for a text. -> {out, ev}.
  pull() {
    return this.#lock(async () => {
      const ev = [], out = [];
      const o = this.outgoing;
      if (this.over || !o || this.s.phase !== 'member' || this.held.length) return { out, ev };
      if (!this.#ready() && clock().mono - o.since < HOLD_S) return { out, ev };
      const first = o.next < 0;
      const payload = first ? o.ann : hex(c5.encodePayload({ kind: 'chunk', ann_g: o.g, ann_n: o.n, index: o.next,
        data: hex(o.data.subarray(o.next * c5.CHUNK, (o.next + 1) * c5.CHUNK)) }));
      const at = { g: this.s.tx.g, n: this.s.tx.n };
      const r = await this.s.send(payload, clock());
      if (r.verdict !== 'accept') { this.#cutOut(ev, r.verdict); this.#budgetEnd(ev); return { out: await this.#sealAll(r.out), ev }; }
      this.#traceOut(r.frame);
      out.push(...(await this.#sealAll(r.out)));
      const rec = await this.#sealRecord(r.frame, o.id);
      if (rec) out.push(rec);
      if (first) { o.g = at.g; o.n = at.n; }
      o.next += 1;
      if (o.next === o.count) { this.outgoing = null; o.data.fill(0); ev.push({ type: 'sent', name: o.name }); }
      this.#budgetEnd(ev);
      return { out, ev };
    });
  }

  // The creator lets the knocking identity in: approval, view, the newcomer's own join request (forwarded right after the view, for the members that
  // could not keep it), the creator's current announcement and the Keys, sealed for the socket.
  admit(id) {
    return this.#lock(async () => {
      const jr = this.knocks.get(id);
      if (!jr) return { out: [], ev: [] };
      const r = await this.s.admit(jr, clock());
      const ev = [];
      if (!r.approval) { const out = await this.#sealAll(r.out); this.#budgetEnd(ev); return { out, ev }; }
      await this.#members(ev);
      const out = await this.#sealAll([r.approval, r.view, r.join, ...(r.announce ? [r.announce] : []), r.key, ...r.keys]);
      this.#budgetEnd(ev);
      return { out, ev };
    });
  }

  // The creator removes a member (hex identity): the new view and the Keys of the new generation for the others, sealed for the socket.
  remove(id) {
    return this.#lock(async () => {
      const r = await this.s.remove(id, clock());
      const ev = [];
      if (r.verdict !== 'accept') { const out = await this.#sealAll(r.out); this.#budgetEnd(ev); return { out, ev }; }
      await this.#members(ev);
      const out = await this.#sealAll([r.view, ...r.out]);
      this.#budgetEnd(ev);
      return { out, ev };
    });
  }

  // The creator ends the incarnation: the sealed Close becomes the frame link.js sends on leaving.
  close() {
    return this.#lock(async () => {
      const r = await this.s.close(clock());
      if (r.verdict === 'accept') this.byeFrame = await this.#seal(r.out[0]);
      this.over = true;
      return r.verdict;
    });
  }

  async #sas() {
    const ids = [this.s.id, ...[...this.peers.keys()].map(unhex)];
    return c5.sas(this.roomId, ids);
  }
  async safetyEmoji() { return [...(await this.#sas()).slice(0, 8)].map((b) => SAS_EMOJI[b]).join(''); }
  async safetyCode() {
    let v = 0n;
    for (const b of (await this.#sas()).slice(0, 10)) v = (v << 8n) | BigInt(b);
    const c = Array.from({ length: 16 }, (_, i) => B32[Number((v >> BigInt(75 - 5 * i)) & 31n)]).join('');
    return c.match(/.{4}/g).join('-');
  }

  dispose() {
    if (this.disposed) return;
    this.disposed = true;
    this.roomKey.fill(0);
    this.outerKeys.clear();
  }
}
