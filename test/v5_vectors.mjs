// The shared v5 vectors (test/vectors/v5/vectors.json) against the JS codec (web/v5codec.js): every verdict, the context bytes, the
// signature input and the derivation salt recomputed from the parsed fields, the canonical re-encoding, and the lease sequences.
// usage: node test/v5_vectors.mjs
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import * as c5 from '../web/v5codec.js';

const path = fileURLToPath(new URL('./vectors/v5/vectors.json', import.meta.url));
const doc = JSON.parse(readFileSync(path, 'utf8'));
let failed = 0;
const ok = (cond, msg) => { if (!cond) { failed = 1; console.log('FAIL  ', msg); } };
const same = (a, b, msg) => ok(JSON.stringify(a) === JSON.stringify(b), `${msg}: ${JSON.stringify(a)} != ${JSON.stringify(b)}`);

ok(doc.cases.length > 0 && doc.sequences.length > 0, 'the corpus is empty');

let verdicts = 0;
for (const cs of doc.cases) {
  same(await c5.judge(cs), cs.verdict, `verdict of ${cs.name}`);
  verdicts += 1;
}

// Bytes recomputed from the parsed frame, for the cases that record them.
let recomputed = 0;
for (const cs of doc.cases.filter((x) => x.ctx)) {
  const rx = cs.rx;
  const cn = c5.unwrap(c5.unhex(cs.inner));
  let ctx; let sigInput; let salt;
  if (cs.kind === 'key') {
    const k = c5.parseKey(cn);
    const it = k.items.find((i) => c5.hex(i.to) === rx.to);
    ctx = c5.ctxKey({ room_id: c5.unhex(rx.room_id), incarnation: c5.unhex(rx.incarnation), rules_hash: c5.unhex(rx.rules_hash), chk: k.chk, frm: k.frm, to: it.to, se: k.se, re: it.re, g: k.g, n: k.n });
    sigInput = c5.cat(ctx, it.kct, it.nonce, it.ct);
    salt = await c5.sha256(ctx);
    same(c5.hex(salt), cs.kdf_salt, `kdf salt of ${cs.name}`);
    same(c5.hex(c5.cat(it.to, it.re, it.kct, it.nonce, it.ct, it.sig)), cs.item, `item bytes of ${cs.name}`);
  } else {
    const r = c5.parseRecord(cn);
    ctx = c5.ctxRec({ room_id: c5.unhex(rx.room_id), incarnation: c5.unhex(rx.incarnation), rules_hash: c5.unhex(rx.rules_hash), chk: r.chk, scope: await c5.scopeOf(rx.members.map(c5.unhex)), frm: r.frm, g: r.g, n: r.n });
    sigInput = c5.cat(ctx, r.nonce, r.ct);
  }
  same(c5.hex(ctx), cs.ctx, `ctx of ${cs.name}`);
  same(c5.hex(ctx), cs.ad, `associated data of ${cs.name}`);
  same(c5.hex(sigInput), cs.sig_input, `signature input of ${cs.name}`);
  recomputed += 1;
}
ok(recomputed >= 2, 'no case carries recomputable bytes');

// A frame that parses encodes back to the same bytes.
let roundTrips = 0;
const encoders = { key: [c5.parseKey, c5.encodeKey], record: [c5.parseRecord, c5.encodeRecord], view: [c5.parseView, c5.encodeView] };
for (const cs of doc.cases) {
  const e = encoders[cs.kind];
  if (!e || !['accept', 'removed'].includes(cs.verdict) && !cs.verdict.startsWith('hold:')) continue;
  const cn = c5.unwrap(c5.unhex(cs.inner));
  same(c5.hex(e[1](e[0](cn))), c5.hex(cn), `round trip of ${cs.name}`);
  same(c5.hex(c5.wrap(cn)), cs.inner, `padding of ${cs.name}`);
  roundTrips += 1;
}
ok(roundTrips >= 4, 'too few round trips');

// Builders: the same inputs give the same bytes, the verifier accepts every output, and every input field matters.
const KINDS = ['key', 'record', 'view', 'approval', 'close', 'lease', 'outer', 'join', 'lreq', 'vreq', 'announce'];
ok(KINDS.every((k) => (doc.builds || []).some((b) => b.kind === k)), 'a frame kind has no build');
const paths = (x, p = []) => (typeof x === 'string' ? [p] : Array.isArray(x) ? x.flatMap((e, i) => paths(e, [...p, i])) : Object.entries(x).flatMap(([k, e]) => paths(e, [...p, k])));
const flipped = (inp, p) => {
  const o = JSON.parse(JSON.stringify(inp));
  let n = o;
  for (const k of p.slice(0, -1)) n = n[k];
  n[p.at(-1)] = ((parseInt(n[p.at(-1)].slice(0, 2), 16) ^ 1).toString(16).padStart(2, '0')) + n[p.at(-1)].slice(2);
  return o;
};
let builds = 0; let flips = 0;
for (const b of doc.builds || []) {
  const out = await c5.build(b.kind, b.in);
  same(c5.hex(out), b.out, `build ${b.name}`);
  const cs = b.kind === 'outer' ? { kind: 'outer', ...b.rx, frame: b.out } : { kind: b.kind, rx: b.rx, inner: b.out };
  same(await c5.judge(cs), b.verdict, `verdict of the output of ${b.name}`);
  for (const p of paths(b.in)) {
    let other = null;
    try { other = c5.hex(await c5.build(b.kind, flipped(b.in, p))); } catch { other = null; }
    ok(other !== b.out, `build ${b.name}: field ${p.join('.')} does not change the output`);
    flips += 1;
  }
  builds += 1;
}

for (const q of doc.sequences) same(c5.runSequence(q), q.steps.map((s) => s.expect), `sequence ${q.name}`);

// The invitation: fragments parsed or refused, the room derived from S, the incarnation and the keyword as typed, the rules hash, the safety hash.
const inv = doc.invites;
ok(inv.links.length && inv.rooms.length && inv.rules.length && inv.sas.length, 'the invitation vectors are empty');
const fields = (i) => i && { secret: c5.hex(i.secret), incarnation: c5.hex(i.incarnation), authority: c5.hex(i.authority), keyword: i.keyword };
for (const l of inv.links) {
  same(fields(c5.parseInvite(l.fragment)), l.invite, `link ${l.name}`);
  if (l.invite) same(c5.inviteFragment(c5.parseInvite(l.fragment)), l.fragment, `link ${l.name} encodes back`);
}
for (const r of inv.rooms) {
  const { roomId, roomKey } = await c5.deriveRoom(c5.unhex(r.secret), c5.unhex(r.incarnation), r.keyword);
  same([c5.hex(roomId), c5.hex(roomKey)], [r.room_id, r.room_key], `room ${r.name}`);
}
for (const r of inv.rules) same(c5.hex(await c5.rulesHash(r.keyword)), r.rules_hash, `rules hash with keyword ${r.keyword}`);
for (const x of inv.sas) same(c5.hex(await c5.sas(c5.unhex(x.room_id), x.ids.map(c5.unhex))), x.sas, `safety hash ${x.name}`);

// Record payloads: the verdict, the parsed fields, and the fields encoded back to the same bytes. Every kind is accepted at least once and
// refused at least once; a payload one byte past the body does not build into a record.
const pls = doc.payloads ?? [];
for (const pc of pls) {
  let got;
  try { got = c5.parsePayload(c5.unhex(pc.payload)); } catch (e) { got = e.message; }
  if (pc.verdict === 'accept') {
    same(got, pc.fields, `payload ${pc.name}`);
    same(c5.hex(c5.encodePayload(pc.fields)), pc.payload, `payload ${pc.name} encodes back`);
  } else same(got, pc.verdict, `payload ${pc.name}`);
}
ok(['text', 'file', 'voice', 'chunk', 'pad'].every((k) => pls.some((x) => x.fields?.kind === k)), 'a payload kind has no accepted vector');
ok(pls.filter((x) => x.verdict !== 'accept').length >= 30, 'too few refused payloads');
const full = doc.builds.find((b) => b.name === 'build/record-chunk-full');
// 2,816 data bytes leave one zero byte in the body; 2,817 fill it and build, and the verifier refuses the payload; 2,818 do not build.
const fills = await c5.build('record', { ...full.in, payload: full.in.payload + '00' });
same(await c5.judge({ kind: 'record', rx: full.rx, inner: c5.hex(fills) }), 'refuse:payload', 'a chunk of 2,817 data bytes fills the body and is refused');
ok(await c5.build('record', { ...full.in, payload: full.in.payload + '0000' }).then(() => false, () => true), 'a chunk of 2,818 data bytes must not build');
same(c5.hex(c5.textPayload(new TextEncoder().encode('ciao'), 30, true)), doc.builds.find((b) => b.name === 'build/record-text').in.payload, 'textPayload');

// hex and unhex against their plain definitions, on every byte, random lengths and the strings that are not clean lowercase hex.
const hexRef = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const unhexRef = (s) => Uint8Array.from(s.match(/../g) || [], (x) => parseInt(x, 16));
const all = Uint8Array.from({ length: 256 }, (_, i) => i);
same(c5.hex(all), hexRef(all), 'hex of every byte');
same(c5.hex([1, 300, -1]), hexRef([1, 300, -1]), 'hex of a plain array');
for (let i = 0; i < 200; i++) {
  const b = crypto.getRandomValues(new Uint8Array(i * 7));
  same(c5.hex(b), hexRef(b), `hex of ${b.length} random bytes`);
  same([...c5.unhex(hexRef(b))], [...b], `unhex of ${b.length} random bytes`);
}
for (const s of ['', '0', 'abc', 'AB', 'aB', '1g', 'g1', 'zz', '0\n', '\n00', '+1', '-1', ' 1', '0x', 'ff'.repeat(9) + 'g', '١٢'])
  same([...c5.unhex(s)], [...unhexRef(s)], `unhex of ${JSON.stringify(s)}`);

console.log(`${failed ? 'FAILED' : 'ok'}: ${pls.length} payloads, ${verdicts} verdicts, ${recomputed} recomputed contexts, ${roundTrips} round trips, ${doc.sequences.length} sequences, ${builds} builds, ${flips} input flips, ${inv.links.length + inv.rooms.length + inv.rules.length + inv.sas.length} invitation vectors`);
process.exit(failed);
