// The v5 session: the state of one member and the rules that decide when a frame from the codec changes it. The codec (v5codec.js) builds, reads and
// verifies frames; this module owns the admitted view, the chains, the counters and the lease, and updates them only after every check of a frame has passed.
// A frame that is rejected or repeated leaves the state as it was.
//
// Frames are the 4096-byte inner frames as hex strings. The outer encryption is not handled here: a member learns the receive keys of
// another member from that member's join request, accepted once the identity is in the view it holds. A view is adopted only when it follows the held one
// (seq + 1, pred). A Keys frame stamped with a checkpoint the member does not know, once its signature verifies, waits in a bounded queue (64 frames,
// 4 per sender, 30 s by the larger of the two clocks) while the member asks for the next view with a signed view request (at most 4 per missing view,
// one per 10 s, at most 4 views past the one held when the recovery began); after each adoption the queue is processed again in arrival order. Every
// member answers a view request with one of the last 4 views it adopted, at most once per 10 s per requester. Records, views and lease answers with
// an unknown checkpoint are not queued and start no request: they must be delivered again.
// Receive keys of a member start at epoch 1 from its join request, or at its first announcement seen for a member of the held view; a signed
// announcement of a later epoch replaces them, and never an earlier one.
// A member rotates its own receive keys only when the caller asks: the rotation draws new keys, announces them and keeps the 4 latest epochs, its
// current one included, so a Keys item sealed to any of them still opens; a rotation forced by a view does not change the epoch. Past the last
// epoch the session ends. The creator sends its current announcement with every admission, from epoch 1; every other member builds its announcement
// of epoch 1 when it is admitted and sends its current one to each newcomer before the Keys it seals on the join request. A join request of an
// identity the held view does not name waits (4 requests, 30 s) and is taken again after the next adoption. A Keys whose sender epoch is later than the one held waits in the same queue, asks for no view, and is
// processed again when that sender's announcement is accepted.
// The creator ends the incarnation with a Close signed by the authority key, which ends a session at any checkpoint, or still pending; a member that
// never receives it ends at the deadline of its last lease renewal, since a closed creator answers no request.
// At 7 days from the creator's start, by the larger of the two clocks, the creator's first event sends Close instead of its own effect.
// Close is built while the authority key is held; then the creator zeroes its authority seed and drops it.
// A joiner is created through a Load, one per load of the client: at most 4 identities, and at most 8 join requests per identity.
// Times are readings {mono, wall} in seconds, supplied by the caller. Randomness comes from `rand(n)` and is drawn in a fixed order, so a test
// that seeds it gets the same bytes from every implementation: identity seed (32), receive X25519 seed (32), ML-KEM seed (64); then, for a creator,
// authority seed (32), room (32), incarnation (8), rules (32); for a joiner, the join challenge (32); for a chain, ck (32) and fk (32); for a Keys
// frame, the encapsulation randomness (32) and the item nonce (12); for a record, its nonce (12); for a lease request, its nonce (16); for the rotation
// that follows a removal, ck (32) and fk (32), then one Keys frame per remaining peer in ascending order of identity; for a view that only adds
// members, one Keys frame per member whose keys are held, in ascending order of identity; for a rotation of the receive keys, X25519 seed (32),
// ML-KEM seed (64).
//
// kem = { keygen(seed64) -> {publicKey, secretKey}, encapsulate(publicKey, m32) -> {cipherText, sharedSecret}, decapsulate(cipherText, secretKey) -> secret }.
import * as c5 from './v5codec.js';

const { hex, unhex, cat, T } = c5;
const EPOCH = 1;
const EPOCHS = 4;
const SKIP = 64;
const MAX_N = 2 ** 24;
const QUEUE = 64;
const PER_SENDER = 4;
const HOLD = 30;
const ASKS = 4;
const GAP = 10;
const BEHIND = 4;
const MAX_TTL = 7 * 24 * 3600;
const KEPT = 4;
// Incomplete transfers a receiver keeps from one sender and in all, and the seconds one may go without a new chunk (W19).
const TRANSFERS_PER_SENDER = 2;
const TRANSFERS = 8;
const TRANSFER_IDLE = 60;
const JOIN_FRAMES = 8;
const IDENTITIES = 4;
const WAITING = 4;
const since = (a, now) => Math.max(now.mono - a.mono, now.wall - a.wall);
const ZERO32 = new Uint8Array(32);
const u32h = (n) => hex(c5.u32(n));
const u64h = (n) => hex(c5.u64(n));
const rd = (b) => b.reduce((v, x) => v * 256 + x, 0);
const enc = new TextEncoder();

const verdictOf = (e) => {
  if (typeof e.message === 'string' && /^((refuse|hold|classify|pending|terminal):|duplicate$)/.test(e.message)) return e.message;
  if (e instanceof RangeError || e instanceof TypeError) return 'refuse:malformed';
  throw e;
};

export class Session {
  #scopes = new WeakMap(); // the record scope of each view, computed at its first record

  static async #make(o) {
    const s = new Session();
    // clock (optional): read again where an asynchronous step may have crossed a deadline since the reading the call carried.
    Object.assign(s, { rand: o.rand, kem: o.kem, params: o.params, clock: o.clock ?? null, phase: 'pending', view: null, peers: new Map(), tx: null, chains: new Map(), transfers: new Map(),
      lease: null, reqs: new Map(), answered: {}, lreqC: 0n, seen: [], challenges: [], joining: null, authoritySigner: null,
      queue: [], asking: null, kept: [], served: {}, e: EPOCH, old: [], announced: null, waiting: [] });
    s.idSeed = o.rand(32);
    s.signer = await c5.signer(hex(s.idSeed));
    s.id = s.signer.pub;
    Object.assign(s, await s.#receiveKeys());
    return s;
  }

  async #receiveKeys() {
    const xSeed = this.rand(32);
    const kp = this.kem.keygen(this.rand(64));
    return { xSeed, mSk: kp.secretKey, keys: cat(await c5.x25519Public(xSeed), kp.publicKey) };
  }

  // A creator holds the authority key and a view of one member; its incarnation starts at the reading `o.now`. Room, incarnation, rules and authority
  // seed are drawn here, or taken from `o.room` ({room_id, incarnation, rules_hash, authority_seed}, hex) for a room the client derived from its link.
  static async creator(o) {
    const s = await Session.#make(o);
    let authoritySeed;
    if (o.room) {
      s.room = unhex(o.room.room_id); s.inc = unhex(o.room.incarnation); s.rules = unhex(o.room.rules_hash); authoritySeed = unhex(o.room.authority_seed);
    } else {
      authoritySeed = o.rand(32);
      s.room = o.rand(32); s.inc = o.rand(8); s.rules = o.rand(32);
    }
    s.announced = await s.#announcement(s.e, s.keys);
    s.authoritySigner = await c5.signer(hex(authoritySeed));
    s.authority = s.authoritySigner.pub;
    s.authoritySeed = authoritySeed;
    s.start = { mono: o.now.mono, wall: o.now.wall };
    s.seen.push(hex(s.id));
    const raw = c5.unwrap(await c5.build('view', { room_id: hex(s.room), incarnation: hex(s.inc), rules_hash: hex(s.rules), authority_seed: hex(authoritySeed),
      seq: u64h(1), pred: hex(ZERO32), members: [hex(s.id)] }));
    await s.#adopt(raw);
    s.phase = 'member';
    s.#newChain();
    return s;
  }

  // A joiner knows the invitation (room, incarnation, rules, authority key) and waits for an approval and a view. An invitation that names the
  // creator's identity and receive keys installs them; one from a link does not, and the creator's keys then come from its announcement in the admission.
  static async joiner(o) {
    const s = await Session.#make(o);
    const i = o.invite;
    s.room = unhex(i.room_id); s.inc = unhex(i.incarnation); s.rules = unhex(i.rules_hash); s.authority = unhex(i.authority);
    if (i.creator) s.#peer(unhex(i.creator.identity), unhex(i.creator.keys));
    s.joining = { challenge: o.rand(32), sent: null, sends: 0, approval: null, view: null };
    return s;
  }

  invite() {
    return { room_id: hex(this.room), incarnation: hex(this.inc), rules_hash: hex(this.rules), authority: hex(this.authority), creator: { identity: hex(this.id), keys: hex(this.keys) } };
  }

  // The join request frame, signed by the new identity. The first send starts the first lease deadline; a resend carries the same bytes.
  async joinRequest(now) {
    if (this.phase === 'terminal') return { verdict: 'refuse:terminal' };
    if (!this.joining) return { verdict: 'refuse:not-pending' };
    if (this.joining.sends >= JOIN_FRAMES) return { verdict: 'refuse:budget' };
    this.joining.sent ??= { mono: now.mono, wall: now.wall };
    this.joining.sends += 1;
    return { frame: hex(await c5.build('join', { room_id: hex(this.room), incarnation: hex(this.inc), from_seed: hex(this.idSeed), e: u32h(EPOCH), keys: hex(this.keys),
      challenge: hex(this.joining.challenge) })) };
  }

  // This member's signed announcement of the receive keys `keys` for epoch `e`.
  async #announcement(e, keys) {
    return hex(await c5.build('announce', { room_id: hex(this.room), incarnation: hex(this.inc), from_seed: hex(this.idSeed), e: u32h(e), keys: hex(keys) }));
  }

  #peer(id, keys) { this.peers.set(hex(id), peerOf(keys)); }

  #newChain() { this.tx = { g: 1, n: 0, ck: this.rand(32), fk: this.rand(32) }; }

  async #adopt(raw) {
    const v = c5.parseView(raw);
    const prev = this.view;
    this.view = { raw, seq: v.seq, chk: await c5.sha256(raw), members: v.members.map(hex), history: prev ? [...prev.history, prev.chk] : [] };
    this.kept = [...this.kept, { seq: v.seq, frame: hex(c5.wrap(raw)), members: this.view.members }].slice(-KEPT);
    this.transfers.clear();
  }

  #erase() {
    for (const ch of [this.tx, ...this.chains.values()]) if (ch) { ch.ck.fill(0); ch.fk.fill(0); }
    this.tx = null; this.chains.clear(); this.transfers.clear();
    for (const o of this.old) { o.xSeed.fill(0); o.mSk.fill(0); }
    this.old = [];
  }

  #end() {
    this.phase = 'terminal';
    this.#erase();
    this.peers.clear();
    this.lease = null;
    this.queue = [];
    this.asking = null;
    this.waiting = [];
  }

  // ------------------------------------------------------------ the creator admits a joiner and removes a member
  // A new view with the joiner, an approval bound to the request, the Keys frame of the current send chain for the joiner, and the same chain
  // sealed again under the new view to every other member whose keys are held (keys): Keys of an earlier view still waiting to be sent are
  // dropped, as every member's are when it adopts a view.
  async admit(frame, now) {
    try {
      const pre = await this.#authorityClock(now);
      if (pre) return pre;
      const verdict = await c5.judge({ kind: 'join', inner: frame, rx: { room_id: hex(this.room), incarnation: hex(this.inc), seen: this.seen, answered: this.challenges } });
      need(verdict === 'accept', verdict);
      const { identity, keys, challenge } = c5.parseJoin(c5.unwrap(unhex(frame)));
      need(this.view.members.length < c5.MAX_MEMBERS, 'refuse:full');
      const members = [...this.view.members, hex(identity)].sort();
      const seq = this.view.seq + 1;
      const base = { room_id: hex(this.room), incarnation: hex(this.inc), authority_seed: hex(this.authoritySeed) };
      const view = await c5.build('view', { ...base, rules_hash: hex(this.rules), seq: u64h(seq), pred: hex(this.view.chk), members });
      const raw = c5.unwrap(view);
      const approval = await c5.build('approval', { ...base, challenge: hex(challenge), binding: hex(await c5.sha256(cat(identity, keys))), seq: u64h(seq),
        digest: hex(await c5.sha256(raw)), nick: '' });
      // Everything is built before the state changes: keys the creator cannot seal to leave the view as it was.
      const peer = peerOf(keys);
      const chk = await c5.sha256(raw);
      const key = await this.#sealFor(hex(identity), peer, chk, this.tx);
      const again = [];
      for (const m of this.view.members) if (m !== hex(this.id) && this.peers.has(m)) again.push(hex(await this.#sealFor(m, this.peers.get(m), chk, this.tx)));
      await this.#adopt(raw);
      this.peers.set(hex(identity), peer);
      this.seen.push(hex(identity));
      this.challenges.push(hex(challenge));
      return { approval: hex(approval), view: hex(view), key: hex(key), keys: again, join: frame, ...(this.announced ? { announce: this.announced } : {}) };
    } catch (e) { return { verdict: verdictOf(e) }; }
  }

  // A new view without `identity`, adopted at once with the rotation it requires. The identity stays seen: it is never admitted again in this incarnation.
  async remove(identity, now) {
    try {
      const pre = await this.#authorityClock(now);
      if (pre) return pre;
      need(identity !== hex(this.id) && this.view.members.includes(identity), 'refuse:member');
      const view = await c5.build('view', { room_id: hex(this.room), incarnation: hex(this.inc), rules_hash: hex(this.rules), authority_seed: hex(this.authoritySeed),
        seq: u64h(this.view.seq + 1), pred: hex(this.view.chk), members: this.view.members.filter((m) => m !== identity) });
      const out = await this.#adoptView(c5.unwrap(view));
      return { verdict: 'accept', view: hex(view), out };
    } catch (e) { return { verdict: verdictOf(e) }; }
  }

  // Adopt the view `raw`, already verified. A view that removes members starts a fresh generation, sealed to every remaining peer, and drops what the
  // session held for the removed ones. Every Keys frame is built before the state changes; if one cannot be built the session ends rather than go on
  // sending with the generation the removed members hold. A view that only adds members changes no chain: it is sealed again under that view to every
  // member whose keys are held, and a newcomer gets it when its join request arrives.
  async #adoptView(raw) {
    const members = c5.parseView(raw).members.map(hex);
    const removed = this.view.members.filter((m) => !members.includes(m));
    if (!removed.length) {
      // Only additions: the chain stays, and is sealed again under the new view to every member whose keys are held, so a member that dropped
      // Keys of the earlier view as `earlier` gets it. Every frame is built before the state changes.
      need(this.tx, 'refuse:terminal');
      const chk = await c5.sha256(raw);
      const out = [];
      for (const m of members) if (m !== hex(this.id) && this.peers.has(m)) out.push(hex(await this.#sealFor(m, this.peers.get(m), chk, this.tx)));
      await this.#adopt(raw);
      return out;
    }
    need(this.tx, 'refuse:terminal');
    const tx = { g: this.tx.g + 1, n: 0, ck: this.rand(32), fk: this.rand(32) };
    const chk = await c5.sha256(raw);
    const out = [];
    for (const m of members) {
      if (m === hex(this.id) || !this.peers.has(m)) continue;
      try { out.push(hex(await this.#sealFor(m, this.peers.get(m), chk, tx))); } catch { this.#end(); throw new Error('terminal:rotation'); }
    }
    await this.#adopt(raw);
    this.tx.ck.fill(0); this.tx.fk.fill(0);
    this.tx = tx;
    for (const m of removed) {
      const ch = this.chains.get(m);
      if (ch) { ch.ck.fill(0); ch.fk.fill(0); }
      this.peers.delete(m); this.chains.delete(m); delete this.answered[m];
    }
    return out;
  }

  // One Keys frame, one item, for the recipient `to` (hex) with receive keys `peer`, carrying `tx` under the checkpoint `chk`.
  async #sealFor(to, peer, chk, tx) {
    const m = this.rand(32);
    const e = this.kem.encapsulate(peer.ek, m);
    const xSs = await c5.x25519Shared(this.xSeed, peer.x);
    const nonce = this.rand(12);
    return c5.build('key', { from_seed: hex(this.idSeed), room_id: hex(this.room), incarnation: hex(this.inc), rules_hash: hex(this.rules), chk: hex(chk),
      se: u32h(this.e), g: u32h(tx.g), n: u32h(tx.n), x_ss: hex(xSs), m_ss: hex(e.sharedSecret),
      items: [{ to, re: u32h(peer.e), kct: hex(e.cipherText), nonce: hex(nonce), pt: hex(cat(tx.ck, tx.fk)) }] });
  }

  // ------------------------------------------------------------ the clock and the lease
  // Every call that carries a reading reads the clock first. At MAX_TTL the creator sends Close and ends; past its lease deadline a member ends.
  // Either way the keys are erased.
  async #clock(now) {
    if (this.start && this.phase !== 'terminal' && Math.max(now.mono - this.start.mono, now.wall - this.start.wall) >= MAX_TTL) return { out: [await this.#shut()] };
    if (!this.lease) return { out: [] };
    const r = c5.leaseStep(this.lease, { ev: 'tick', mono: now.mono, wall: now.wall }, this.params);
    const out = [];
    for (const n of r.sent) out.push(hex(await this.#lreq(n)));
    if (r.status === 'terminal' && this.phase !== 'terminal') { this.phase = 'terminal'; this.#erase(); }
    return { out, r };
  }

  // The lease request `n` of the lease machine: the member's identity, its checkpoint and a fresh nonce, under its signature.
  // Its counter grows by one for every request of this identity over the incarnation, whatever the view; past the last value the session ends.
  async #lreq(n) {
    if (this.lreqC === 0xffffffffffffffffn) { this.#end(); throw new Error('terminal:exhausted'); }
    const c = this.lreqC + 1n;
    const frame = await c5.build('lreq', { room_id: hex(this.room), incarnation: hex(this.inc), from_seed: hex(this.idSeed), chk: hex(this.view.chk), c: hex(c5.u64(c)),
      nonce: hex(this.rand(16)) });
    this.reqs.set(n, await c5.sha256(c5.unwrap(frame)));
    this.lreqC = c;
    return frame;
  }

  // Once the session has ended, a tick is refused and sends nothing.
  async tick(now) {
    if (this.phase === 'terminal') return { verdict: 'refuse:terminal', out: [] };
    try {
      const { out, r } = await this.#clock(now);
      if (this.phase !== 'terminal') {
        this.#expire(now);
        if (this.#recovering()) out.push(...(await this.#ask(now)));
      }
      return r ? { status: r.status, deadline: r.deadline, pending: r.pending, out } : { status: this.phase === 'terminal' ? 'terminal' : 'authority', deadline: null, pending: null, out };
    } catch (e) { return { verdict: verdictOf(e) }; }
  }

  // The creator ends the incarnation: a Close signed by the authority key goes out and its own session ends.
  async close(now) {
    try {
      const pre = await this.#authorityClock(now);
      if (pre) return pre;
      return { verdict: 'accept', out: [await this.#shut()] };
    } catch (e) { return { verdict: verdictOf(e), out: [] }; }
  }

  // The creator's own operations read the clock first: at MAX_TTL that read sends the automatic Close, and the operation itself does nothing.
  async #authorityClock(now) {
    if (this.phase === 'terminal') return { verdict: 'refuse:terminal', out: [] };
    need(this.authoritySigner && this.phase === 'member', 'refuse:not-creator');
    const { out } = await this.#clock(now);
    return this.phase === 'terminal' ? { verdict: 'refuse:terminal', out } : null;
  }

  // Close is built while the authority key is still held; then the session ends, the seed buffer is zeroed and the signer released.
  async #shut() {
    const frame = await c5.build('close', { room_id: hex(this.room), incarnation: hex(this.inc), authority_seed: hex(this.authoritySeed) });
    this.#end();
    this.authoritySeed.fill(0);
    this.authoritySeed = null;
    this.authoritySigner = null;
    return hex(frame);
  }

  // A Close carries no checkpoint: once the authority's signature verifies it ends the session at any view, queue and recovery included, and before
  // admission, with the authority key of the invitation.
  async #onClose(frame) {
    const verdict = await c5.judge({ kind: 'close', inner: frame, rx: { room_id: hex(this.room), incarnation: hex(this.inc), authority: hex(this.authority) } });
    need(verdict === 'accept', verdict);
    this.#end();
    return { verdict: 'terminal:closed' };
  }

  // The creator answers a member's request with a lease frame signed by the authority key, only for a counter above the highest it answered for that
  // identity. The highest is moved only once the answer is built, so a request refused at any step leaves it as it was.
  async #onLreq(frame, cn) {
    need(this.authoritySigner, 'refuse:type');
    const verdict = await c5.judge({ kind: 'lreq', inner: frame, rx: { room_id: hex(this.room), incarnation: hex(this.inc), members: this.view.members, self: hex(this.id),
      answered: this.answered } });
    need(verdict === 'accept', verdict);
    const lease = await c5.build('lease', { authority_seed: hex(this.authoritySeed), room_id: hex(this.room), incarnation: hex(this.inc),
      req_hash: hex(await c5.sha256(cn)), seq: u64h(this.view.seq), chk_creator: hex(this.view.chk) });
    this.answered[hex(cn.slice(42, 74))] = hex(cn.slice(106, 114));
    return { verdict: 'accept', out: [hex(lease)] };
  }

  async #onLease(frame, now) {
    need(this.lease && this.lease.pending !== null, 'refuse:not-pending');
    const p = this.lease.pending;
    const sent = this.lease.sends[p];
    const verdict = await c5.judge({ kind: 'lease', inner: frame, rx: { room_id: hex(this.room), incarnation: hex(this.inc), authority: hex(this.authority),
      pending: hex(this.reqs.get(p)), elapsed: Math.max(now.mono - sent.mono, now.wall - sent.wall), deadline: this.params.window,
      chk: hex(this.view.chk), seq: this.view.seq, history: this.view.history.map(hex) } });
    if (verdict === 'accept' || verdict === 'behind') c5.leaseStep(this.lease, { ev: 'answer', for: p, chk: verdict === 'accept' ? 'same' : 'other', mono: now.mono, wall: now.wall }, this.params);
    return { verdict };
  }

  // ------------------------------------------------------------ views and join requests seen by a member
  // A view from the authority that follows the held one. One that leaves this member out ends the session (Removed, terminal).
  async #onView(frame, now) {
    const verdict = await c5.judge({ kind: 'view', inner: frame, rx: { room_id: hex(this.room), incarnation: hex(this.inc), rules_hash: hex(this.rules),
      authority: hex(this.authority), chk: hex(this.view.chk), seq: this.view.seq, self: hex(this.id) } });
    if (verdict === 'removed') { this.#end(); return { verdict }; }
    need(verdict === 'accept', verdict);
    const out = await this.#adoptView(c5.unwrap(unhex(frame)));
    const { drained, out: more } = await this.#drain(now);
    return { verdict, out: [...out, ...more, ...(await this.#joined(now))], drained };
  }

  // An announcement of another member's receive keys for a later epoch: they replace the held ones, and the queue is processed again for the Keys
  // that waited for them. For a member of the held view whose keys are not held yet it gives the first ones, and the current chain is sealed to it,
  // as for a join request; a join request of that member seen later is stale.
  async #onAnnounce(frame, now) {
    const peers = {};
    for (const [k, p] of this.peers) peers[k] = { e: p.e, keys: hex(cat(p.x, p.ek)) };
    const verdict = await c5.judge({ kind: 'announce', inner: frame, rx: { room_id: hex(this.room), incarnation: hex(this.inc), members: this.view.members,
      self: hex(this.id), peers } });
    need(verdict === 'accept', verdict);
    const cn = c5.unwrap(unhex(frame));
    const who = hex(cn.slice(42, 74));
    const peer = { ...peerOf(cn.slice(78, 78 + c5.JOIN_KEYS)), e: rd(cn.slice(74, 78)) };
    const first = this.peers.has(who) ? [] : [hex(await this.#sealFor(who, peer, this.view.chk, this.tx))];
    this.peers.set(who, peer);
    const d = await this.#drain(now);
    return { verdict, drained: d.drained, out: [...first, ...d.out] };
  }

  // ------------------------------------------------------------ the queue of frames from a view not yet held, and view requests
  // A Keys frame with a valid signature and an unknown checkpoint, or a sender epoch later than the one held. `at` is the time it was first queued,
  // when it is queued again. Only an unknown checkpoint asks for a view; a later sender epoch waits for the sender's announcement.
  async #hold(cn, frame, from, now, at, unknown) {
    const d = hex(await c5.sha256(cn));
    need(!this.queue.some((h) => h.d === d), 'duplicate');
    this.#expire(now);
    const mine = this.queue.filter((h) => h.from === from);
    if (mine.length >= PER_SENDER) this.queue.splice(this.queue.indexOf(mine[0]), 1);
    if (this.queue.length >= QUEUE) this.queue.shift();
    this.queue.push({ d, frame, from, unknown, at: at ?? { mono: now.mono, wall: now.wall } });
    return { verdict: unknown ? 'hold:unknown-signed' : 'hold:no-announce', out: at || !unknown ? [] : await this.#ask(now) };
  }

  #recovering() { return this.queue.some((h) => h.unknown); }

  #idle(now) { for (const [k, t] of this.transfers) if (since(t.last, now) >= TRANSFER_IDLE) this.transfers.delete(k); }
  #expire(now) {
    this.queue = this.queue.filter((h) => since(h.at, now) < HOLD);
    this.#idle(now);
    if (!this.#recovering()) this.asking = null;
  }

  // A request for the view after the held one, within the bounds on requests per view, their spacing and the distance from the start of the recovery.
  async #ask(now) {
    const seq = this.view.seq + 1;
    if (this.asking?.seq !== seq) this.asking = { seq, count: 0, last: null, base: this.asking?.base ?? this.view.seq };
    const a = this.asking;
    if (seq - a.base > BEHIND || a.count >= ASKS || (a.last && since(a.last, now) < GAP)) return [];
    a.count += 1;
    a.last = { mono: now.mono, wall: now.wall };
    return [hex(await c5.build('vreq', { room_id: hex(this.room), incarnation: hex(this.inc), from_seed: hex(this.idSeed), seq: u64h(seq) }))];
  }

  // After an adoption or an announcement: frames past the expiry are dropped, the others are processed in arrival order; those that still cannot be
  // opened wait with their first time.
  async #drain(now) {
    this.#expire(now);
    const held = this.queue;
    this.queue = [];
    const drained = [];
    for (const h of held) {
      try { drained.push((await this.#onKey(c5.unwrap(unhex(h.frame)), h.frame, now, h.at)).verdict); } catch (e) { drained.push(verdictOf(e)); }
    }
    if (!this.#recovering()) { this.asking = null; return { drained, out: [] }; }
    return { drained, out: await this.#ask(now) };
  }

  // A view request: answered with the signed view asked for, at most once per 10 s per requester.
  async #onVreq(frame, now) {
    const verdict = await c5.judge({ kind: 'vreq', inner: frame, rx: { room_id: hex(this.room), incarnation: hex(this.inc), self: hex(this.id),
      kept: this.kept.map((k) => ({ seq: k.seq, members: k.members })) } });
    need(verdict === 'accept', verdict);
    const cn = c5.unwrap(unhex(frame));
    const q = hex(cn.slice(42, 74));
    const last = this.served[q];
    need(!last || since(last, now) >= GAP, 'refuse:rate');
    this.served[q] = { mono: now.mono, wall: now.wall };
    const seq = rd(cn.slice(74, 82));
    return { verdict, out: [this.kept.find((k) => k.seq === seq).frame] };
  }

  // The join request of another member, forwarded by the relay: its receive keys, signed by its identity. Accepted only for an identity in the held
  // view; the first accepted keys stay, the same keys again are `duplicate`, other keys under the same identity are refused. On acceptance the member
  // seals its current chain to the newcomer, after its own current announcement. A verified request of an identity not in the held view waits
  // (4 requests, 30 s by the larger of the two clocks) and is taken again after the next adoption of a view.
  async #onJoin(frame, now) {
    const verdict = await c5.judge({ kind: 'join', inner: frame, rx: { room_id: hex(this.room), incarnation: hex(this.inc), seen: [], answered: [] } });
    need(verdict === 'accept', verdict);
    const cn = c5.unwrap(unhex(frame));
    const { identity, keys } = c5.parseJoin(cn);
    const who = hex(identity);
    if (!this.view.members.includes(who)) {
      const d = hex(await c5.sha256(cn));
      this.waiting = this.waiting.filter((h) => since(h.at, now) < HOLD);
      if (!this.waiting.some((h) => h.d === d)) {
        if (this.waiting.length >= WAITING) this.waiting.shift();
        this.waiting.push({ d, frame, from: who, at: { mono: now.mono, wall: now.wall } });
      }
      need(false, 'hold:not-member');
    }
    need(who !== hex(this.id), 'duplicate');
    const p = this.peers.get(who);
    if (p) { need(p.e === EPOCH, 'refuse:stale'); need(hex(cat(p.x, p.ek)) === hex(keys), 'refuse:equivocation'); need(false, 'duplicate'); }
    const peer = peerOf(keys);
    const key = await this.#sealFor(who, peer, this.view.chk, this.tx);
    this.peers.set(who, peer);
    return { verdict: 'accept', out: [...(this.announced ? [this.announced] : []), hex(key)] };
  }

  // After an adoption: the waiting join requests whose identity the view now names are taken in arrival order; the others wait until they expire.
  async #joined(now) {
    const out = [];
    const waiting = this.waiting.filter((h) => since(h.at, now) < HOLD);
    this.waiting = [];
    for (const h of waiting) {
      if (!this.view?.members.includes(h.from)) { this.waiting.push(h); continue; }
      try { out.push(...(await this.#onJoin(h.frame, now)).out); } catch (e) { verdictOf(e); }
    }
    return out;
  }

  // ------------------------------------------------------------ admission of a joiner
  async #onApproval(cn, frame, now) {
    const verdict = await c5.judge({ kind: 'approval', inner: frame, rx: { room_id: hex(this.room), incarnation: hex(this.inc), authority: hex(this.authority),
      challenge: hex(this.joining.challenge), binding: hex(await c5.sha256(cat(this.id, this.keys))) } });
    if (verdict !== 'approval-verified') return { verdict };
    this.joining.approval = frame;
    return this.joining.view ? this.#admission(now) : { verdict };
  }

  async #onViewPending(cn, frame, now) {
    const v = c5.parseView(cn);
    need(v.membersOk, 'refuse:canonical');
    need(v.ver === c5.VER, 'refuse:version');
    need(hex(v.room) === hex(this.room) && hex(v.inc) === hex(this.inc), 'refuse:context');
    need(hex(v.auth) === hex(this.authority), 'refuse:authority');
    need(await c5.verifySig(v.auth, v.sig, cat(c5.label('cw5view'), v.body.slice(1))), 'refuse:signature');
    need(v.members.some((m) => hex(m) === hex(this.id)), 'refuse:membership');
    this.joining.view = cn;
    if (!this.joining.approval) return { verdict: 'pending:approval' };
    return this.#admission(now);
  }

  // Approval and view together. The client leaves `pending` only when the judge of the codec says `admitted`, and only while its lease has
  // not run out.
  async #admission(now) {
    const { challenge, approval, view, sent } = this.joining;
    need(sent, 'hold:pending');
    const verdict = await c5.judge({ kind: 'admission', inner: approval, view: hex(view), rx: { room_id: hex(this.room), incarnation: hex(this.inc),
      authority: hex(this.authority), challenge: hex(challenge), identity: hex(this.id), keys: hex(this.keys) } });
    if (verdict !== 'admitted') { this.joining.view = null; return { verdict }; }
    // Only while the lease it would start (from the send of the join request) has not run out: checked after the judge's wait and again after
    // the view's, just before the client becomes a member. Past it the client ends as expired, with no frame.
    const lapsed = () => { const at = this.clock ? this.clock() : now; return Math.max(at.mono - sent.mono, at.wall - sent.wall) >= this.params.window; };
    if (lapsed()) { this.#end(); return { verdict: 'terminal:expired', out: [] }; }
    await this.#adopt(view);
    if (lapsed()) { this.#end(); return { verdict: 'terminal:expired', out: [] }; }
    this.phase = 'member';
    this.joining = null;
    this.lease = c5.leaseStart({ ...sent });
    this.#newChain();
    this.announced = await this.#announcement(this.e, this.keys);
    const out = [];
    for (const m of this.view.members) if (m !== hex(this.id) && this.peers.has(m)) out.push(hex(await this.#sealFor(m, this.peers.get(m), this.view.chk, this.tx)));
    return { verdict, out };
  }

  // ------------------------------------------------------------ keys and records
  // Order of checks for a Keys frame: version, sender, recipient, epochs, checkpoint, generation, signature, and only then the decapsulation.
  async #onKey(cn, frame, now, at = null) {
    const k = c5.parseKey(cn);
    need(k.ver === c5.VER, 'refuse:version');
    const from = hex(k.frm);
    need(from !== hex(this.id) && this.view.members.includes(from) && this.peers.has(from), 'refuse:sender');
    const it = k.items.find((i) => hex(i.to) === hex(this.id));
    need(it, 'refuse:recipient');
    const mine = rd(it.re) === this.e ? this : this.old.find((o) => o.e === rd(it.re));
    need(mine && rd(k.se) >= this.peers.get(from).e, 'refuse:epoch');
    const ahead = rd(k.se) > this.peers.get(from).e;
    const unknown = hex(k.chk) !== hex(this.view.chk);
    need(!(unknown && this.view.history.some((h) => hex(h) === hex(k.chk))), 'classify:earlier');
    need(unknown || rd(k.g) > (this.chains.get(from)?.g ?? 0), 'refuse:stale');
    const ctx = c5.ctxKey({ room_id: this.room, incarnation: this.inc, rules_hash: this.rules, chk: k.chk, frm: k.frm, to: it.to, se: k.se, re: it.re, g: k.g, n: k.n });
    need(await c5.verifySig(k.frm, it.sig, cat(ctx, it.kct, it.nonce, it.ct)), 'refuse:signature');
    if (unknown || ahead) return this.#hold(cn, frame, from, now, at, unknown);
    const peer = this.peers.get(from);
    const xSs = await c5.x25519Shared(mine.xSeed, peer.x);
    const mSs = this.kem.decapsulate(it.kct, mine.mSk);
    const pt = await c5.openKeyItem(ctx, it, xSs, mSs);
    need(pt !== null && pt.length === 64, 'refuse:aead');
    this.chains.set(from, { g: rd(k.g), n: rd(k.n), ck: pt.slice(0, 32), fk: pt.slice(32) });
    return { verdict: 'accept' };
  }

  // A record moves its chain only after sender, checkpoint, generation, signature, index and AEAD have all passed. A repeat or a record behind the
  // index is `duplicate`; skipping ahead by more than SKIP records is refused; the skipped records are lost.
  async #onRecord(cn, now) {
    const r = c5.parseRecord(cn);
    need(r.ver === c5.VER, 'refuse:version');
    const from = hex(r.frm);
    need(from !== hex(this.id) && this.view.members.includes(from), 'refuse:sender');
    if (hex(r.chk) !== hex(this.view.chk)) need(false, this.view.history.some((h) => hex(h) === hex(r.chk)) ? 'classify:earlier' : 'hold:unknown-no-signal');
    const ch = this.chains.get(from);
    need(ch && rd(r.g) >= ch.g, ch ? 'refuse:stale' : 'hold:no-chain');
    need(rd(r.g) === ch.g, 'hold:no-chain');
    let scope = this.#scopes.get(this.view);
    if (!scope) this.#scopes.set(this.view, (scope = await c5.scopeOf(this.view.members.map(unhex))));
    const ctx = c5.ctxRec({ room_id: this.room, incarnation: this.inc, rules_hash: this.rules, chk: r.chk, scope, frm: r.frm, g: r.g, n: r.n });
    need(await c5.verifySig(r.frm, r.sig, cat(ctx, r.nonce, r.ct)), 'refuse:signature');
    const idx = rd(r.n);
    need(idx >= ch.n, 'duplicate');
    need(idx - ch.n <= SKIP, 'refuse:gap');
    let ck = ch.ck;
    for (let i = ch.n; i < idx; i++) ck = await c5.hmac256(ck, 2);
    const body = await c5.openRecord(ck, r, ctx);
    need(body !== null, 'refuse:aead');
    ch.ck = await c5.hmac256(ck, 2);
    ch.n = idx + 1;
    // The chain has moved: a payload refused from here on still uses up its index.
    const p = c5.parsePayload(c5.recordPayload(body));
    const out = { verdict: 'accept', payload: p };
    this.#idle(now);
    if (p.kind === 'file' || p.kind === 'voice') {
      // The bounds are checked before anything is kept for the transfer.
      need(this.transfers.size < TRANSFERS && [...this.transfers.keys()].filter((k) => k.startsWith(`${from}/`)).length < TRANSFERS_PER_SENDER, 'refuse:busy');
      this.transfers.set(`${from}/${rd(r.g)}/${idx}`, { last: now, ann: p, size: p.size, count: p.count, sha: p.sha256, parts: new Map(), got: 0 });
    } else if (p.kind === 'chunk') {
      const data = this.#onChunk(from, rd(r.g), p, now);
      if (data) {
        need(hex(await c5.sha256(data.all)) === data.sha, 'refuse:digest');
        out.complete = { g: p.ann_g, n: p.ann_n, announcement: data.ann, data: hex(data.all) };
      }
    }
    return out;
  }

  // A chunk counts only for an announcement of the same sender and generation in the current view (the record has the view's checkpoint and a
  // transfer does not outlive its view), at an index it has not had, with the length its index requires. The content is returned once, when
  // the last chunk is in, and the transfer then ends; the caller checks its digest.
  #onChunk(from, g, p, now) {
    need(p.ann_g === g, 'refuse:chunk');
    const key = `${from}/${g}/${p.ann_n}`;
    const t = this.transfers.get(key);
    need(t, 'refuse:chunk');
    need(p.index < t.count && !t.parts.has(p.index), 'refuse:chunk');
    const want = p.index + 1 === t.count ? t.size - (t.count - 1) * c5.CHUNK : c5.CHUNK;
    const data = unhex(p.data);
    need(data.length === want, 'refuse:chunk');
    t.got += want;
    t.last = now;
    t.parts.set(p.index, data);
    if (t.parts.size < t.count) return null;
    this.transfers.delete(key);
    return { all: cat(...[...t.parts.keys()].sort((a, b) => a - b).map((i) => t.parts.get(i))), sha: t.sha, ann: t.ann };
  }

  // A record carrying `textHex` as its payload, which must parse unless `unchecked` (for tests: what a receiver does with a bad payload).
  async send(textHex, now, unchecked = false) {
    if (this.phase === 'pending') return { verdict: 'refuse:pending' };
    const clock = await this.#clock(now);
    if (this.phase === 'terminal') return { verdict: 'refuse:terminal', out: clock.out };
    if (clock.r && clock.r.status !== 'active') return { verdict: 'refuse:lease', out: clock.out };
    const text = unhex(textHex);
    if (text.length > c5.BODY - 2) return { verdict: 'refuse:length', out: clock.out };
    if (!unchecked) try { c5.parsePayload(text); } catch { return { verdict: 'refuse:payload', out: clock.out }; }
    if (this.tx.n >= MAX_N) return { verdict: 'refuse:exhausted', out: clock.out };
    const frame = await c5.build('record', { from_seed: hex(this.idSeed), room_id: hex(this.room), incarnation: hex(this.inc), rules_hash: hex(this.rules),
      chk: hex(this.view.chk), g: u32h(this.tx.g), n: u32h(this.tx.n), ck: hex(this.tx.ck), nonce: hex(this.rand(12)), members: this.view.members, payload: textHex });
    this.tx.ck = await c5.hmac256(this.tx.ck, 2);
    this.tx.n += 1;
    return { verdict: 'accept', frame: hex(frame), out: clock.out };
  }

  // New receive keys for the next epoch and their announcement, signed by the member. The keys of the 4 latest epochs stay, so Keys items sealed
  // to them before the announcement arrived still open.
  async rotate(now) {
    if (this.phase === 'pending') return { verdict: 'refuse:pending' };
    const out = [];
    try {
      out.push(...(await this.#clock(now)).out);
      need(this.phase !== 'terminal', 'refuse:terminal');
      if (this.e === 0xffffffff) { this.#end(); throw new Error('terminal:exhausted'); }
      const next = await this.#receiveKeys();
      const frame = await c5.build('announce', { room_id: hex(this.room), incarnation: hex(this.inc), from_seed: hex(this.idSeed), e: u32h(this.e + 1), keys: hex(next.keys) });
      this.old = [{ e: this.e, xSeed: this.xSeed, mSk: this.mSk }, ...this.old];
      for (const o of this.old.splice(EPOCHS - 1)) { o.xSeed.fill(0); o.mSk.fill(0); }
      Object.assign(this, next);
      this.e += 1;
      this.announced = hex(frame);
      out.push(this.announced);
      return { verdict: 'accept', out };
    } catch (e) { return { verdict: verdictOf(e), out }; }
  }

  async receive(frame, now) {
    const out = [];
    try {
      if (this.phase === 'pending') return await this.#receivePending(frame, now);
      out.push(...(await this.#clock(now)).out);
      if (this.phase === 'terminal') return { verdict: 'refuse:terminal', out };
      const cn = c5.unwrap(unhex(frame));
      const typ = cn[0];
      let r;
      if (typ === T.close) r = await this.#onClose(frame);
      else if (typ === T.key) r = await this.#onKey(cn, frame, now);
      else if (typ === T.rec) r = await this.#onRecord(cn, now);
      else if (typ === T.lreq) r = await this.#onLreq(frame, cn);
      else if (typ === T.lease) r = await this.#onLease(frame, now);
      else if (typ === T.view) r = await this.#onView(frame, now);
      else if (typ === T.vreq) r = await this.#onVreq(frame, now);
      else if (typ === T.announce) r = await this.#onAnnounce(frame, now);
      else if (typ === T.join) r = await this.#onJoin(frame, now);
      else r = { verdict: 'refuse:unsupported' };
      return { ...r, out: [...out, ...(r.out ?? [])] };
    } catch (e) { return { verdict: verdictOf(e), out }; }
  }

  async #receivePending(frame, now) {
    const cn = c5.unwrap(unhex(frame));
    let r;
    if (cn[0] === T.close) r = await this.#onClose(frame);
    else if (cn[0] === T.appr) r = await this.#onApproval(cn, frame, now);
    else if (cn[0] === T.view) r = await this.#onViewPending(cn, frame, now);
    else r = { verdict: 'hold:pending' };
    return { out: [], ...r };
  }

  async state() {
    const h = async (b) => hex(await c5.sha256(b));
    const chain = async (ch) => ({ g: ch.g, n: ch.n, ck: await h(ch.ck) });
    const chains = {};
    for (const [k, ch] of this.chains) chains[k] = await chain(ch);
    return { phase: this.phase, view: this.view ? { seq: this.view.seq, chk: hex(this.view.chk) } : null, members: this.view ? this.view.members.length : 0,
      send: this.tx ? await chain(this.tx) : null, chains,
      transfers: [...this.transfers].map(([k, t]) => { const [from, g, n] = k.split('/'); return { from, g: +g, n: +n, got: t.got, chunks: t.parts.size, last: t.last.mono }; })
        .sort((a, b) => (a.from !== b.from ? (a.from < b.from ? -1 : 1) : a.g - b.g || a.n - b.n)),
      lease: this.lease ? { status: this.lease.status, deadline: this.lease.accepted.mono + this.params.window, pending: this.lease.pending } : null,
      answered: { ...this.answered }, queue: this.queue.map((h) => h.d), waiting: this.waiting.map((h) => h.d),
      peers: Object.fromEntries(await Promise.all([...this.peers].sort(([a], [b]) => (a < b ? -1 : 1)).map(async ([k, p]) => [k, { e: p.e, keys: await h(cat(p.x, p.ek)) }]))),
      joins: this.joining ? this.joining.sends : null,
      held: this.joining ? { approval: !!this.joining.approval, view: this.joining.view ? c5.parseView(this.joining.view).seq : null } : null, epochs: [this.e, ...this.old.map((o) => o.e)], asking: this.asking ? { seq: this.asking.seq, count: this.asking.count } : null };
  }
}

function need(ok, verdict) { if (!ok) throw new Error(verdict); }
const peerOf = (keys) => ({ x: keys.slice(0, 32), ek: keys.slice(32), e: EPOCH });

// One load of the client: the joiners it may create. The count is not kept across a reload; the bound on loads is an operating premise.
export class Load {
  #identities = 0;

  async joiner(o) {
    need(this.#identities < IDENTITIES, 'refuse:budget');
    const s = await Session.joiner(o);
    this.#identities += 1;
    return s;
  }
}
