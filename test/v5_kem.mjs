// The hybrid key exchange between a Rust and a Node process: X25519 and ML-KEM-768 with fixed seeds, both directions. The two processes derive the same
// public keys from the same seeds, the same shared secrets from the same encapsulation, and each accepts a Keys frame whose item key the other derived.
// usage: node test/v5_kem.mjs <path to the v5_exchange binary>
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import * as c5 from '../web/v5codec.js';
import { ml_kem768 } from '../web/mlkem.js';

const bin = process.argv[2];
if (!bin) { console.log('FAIL   no path to the Rust process'); process.exit(2); }
const doc = JSON.parse(readFileSync(fileURLToPath(new URL('./vectors/v5/vectors.json', import.meta.url)), 'utf8'));
let failed = 0;
const ok = (cond, msg) => { if (!cond) { failed = 1; console.log('FAIL  ', msg); } };
const same = (a, b, msg) => ok(a === b, `${msg}: ${a} != ${b}`);
const rust = (mode, payload) => {
  const r = spawnSync(bin, [mode], { input: JSON.stringify(payload), maxBuffer: 1 << 26, encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`rust ${mode} exited ${r.status}: ${r.stderr}`);
  return JSON.parse(r.stdout);
};
const seedOf = (tag, n) => { let out = Buffer.alloc(0); for (let i = 0; out.length < n; i++) out = Buffer.concat([out, createHash('sha256').update(`v5-kem/${tag}/${i}`).digest()]); return new Uint8Array(out.subarray(0, n)); };

const xPub = c5.x25519Public;
const xShared = c5.x25519Shared;

const R = { x: seedOf('recipient-x', 32), kem: seedOf('recipient-kem', 64) };
const T = { x: seedOf('sender-x', 32) };
const m = seedOf('encaps-randomness', 32);
const rk = ml_kem768.keygen(R.kem);
const rPub = { x_pub: c5.hex(await xPub(R.x)), kem_ek: c5.hex(rk.publicKey) };
const tPub = c5.hex(await xPub(T.x));

// 1. Same seeds, same public keys.
const rustPub = rust('kem-public', [{ x_seed: c5.hex(R.x), kem_seed: c5.hex(R.kem) }])[0];
same(rustPub.x_pub, rPub.x_pub, 'X25519 public key from the same seed');
same(rustPub.kem_ek, rPub.kem_ek, 'ML-KEM-768 encapsulation key from the same seed');

// 2. Same encapsulation inputs, same ciphertext and shared secrets.
const enc = ml_kem768.encapsulate(rk.publicKey, m);
const jsSend = { kct: c5.hex(enc.cipherText), m_ss: c5.hex(enc.sharedSecret), x_ss: c5.hex(await xShared(T.x, await xPub(R.x))) };
const rustSend = rust('kem-encap', [{ peer_x_pub: rPub.x_pub, peer_ek: rPub.kem_ek, my_x_seed: c5.hex(T.x), m: c5.hex(m) }])[0];
same(rustSend.kct, jsSend.kct, 'ciphertext');
same(rustSend.m_ss, jsSend.m_ss, 'ML-KEM shared secret');
same(rustSend.x_ss, jsSend.x_ss, 'X25519 shared secret');

const base = doc.builds.find((b) => b.name === 'build/key-one-item');
const keyIn = (s) => ({ ...base.in, x_ss: s.x_ss, m_ss: s.m_ss, items: [{ ...base.in.items[0], kct: s.kct }] });
const judge = async (frame, s) => c5.judge({ kind: 'key', rx: { ...base.rx, x_ss: s.x_ss, m_ss: s.m_ss }, inner: frame });
const rustJudge = (frame, s) => rust('judge', [{ kind: 'key', rx: { ...base.rx, x_ss: s.x_ss, m_ss: s.m_ss }, inner: frame }])[0];

// 3. Node sends, Rust receives: Rust derives the secrets from the ciphertext and its own seeds, and accepts the frame Node built.
const frameJs = c5.hex(await c5.build('key', keyIn(jsSend)));
const rustRecv = rust('kem-decap', [{ x_seed: c5.hex(R.x), kem_seed: c5.hex(R.kem), peer_x_pub: tPub, kct: jsSend.kct }])[0];
same(rustRecv.x_ss, jsSend.x_ss, 'the Rust recipient derives the X25519 secret of the Node sender');
same(rustRecv.m_ss, jsSend.m_ss, 'the Rust recipient decapsulates the secret of the Node sender');
same(rustJudge(frameJs, rustRecv), 'accept', 'Rust accepts the Keys frame Node built, with its own secrets');

// 4. Rust sends, Node receives.
const frameRust = rust('build', [{ kind: 'key', in: keyIn(rustSend) }])[0].out;
const jsRecv = { kct: rustSend.kct, m_ss: c5.hex(ml_kem768.decapsulate(c5.unhex(rustSend.kct), rk.secretKey)), x_ss: c5.hex(await xShared(R.x, c5.unhex(tPub))) };
same(jsRecv.m_ss, rustSend.m_ss, 'the Node recipient decapsulates the secret of the Rust sender');
same(jsRecv.x_ss, rustSend.x_ss, 'the Node recipient derives the X25519 secret of the Rust sender');
same(await judge(frameRust, jsRecv), 'accept', 'Node accepts the Keys frame Rust built, with its own secrets');

// 5. Wrong secrets are refused by both: a ciphertext with a flipped byte decapsulates to another secret, and another recipient derives other ones.
const flipped = c5.unhex(jsSend.kct); flipped[0] ^= 1;
const wrongM = { ...jsSend, m_ss: c5.hex(ml_kem768.decapsulate(flipped, rk.secretKey)) };
const wrongX = { ...jsSend, x_ss: c5.hex(await xShared(seedOf('other', 32), await xPub(R.x))) };
for (const [name, s] of [['a flipped ciphertext', wrongM], ['another X25519 key', wrongX]]) {
  same(await judge(frameJs, s), 'refuse:aead', `Node refuses the frame with ${name}`);
  same(rustJudge(frameJs, s), 'refuse:aead', `Rust refuses the frame with ${name}`);
}

// 6. An all-zero X25519 output is refused by both processes, whatever the peer key that makes it: the zero point, the other low-order points and the encodings
// that reduce to them. The same peer keys with an honest seed must still work.
const LOW_ORDER = [
  '00'.repeat(32),
  '01' + '00'.repeat(31),
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800',
  '5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157',
];
for (const low of LOW_ORDER) {
  let refused = null;
  try { await xShared(T.x, c5.unhex(low)); } catch (e) { refused = e.message; }
  same(refused, 'refuse:x25519', `Node refuses the low-order peer key ${low.slice(0, 8)}`);
  const enc = rust('kem-encap', [{ peer_x_pub: low, peer_ek: rPub.kem_ek, my_x_seed: c5.hex(T.x), m: c5.hex(m) }])[0];
  same(enc.error, 'refuse:x25519', `Rust refuses to send to the low-order peer key ${low.slice(0, 8)}`);
  const dec = rust('kem-decap', [{ x_seed: c5.hex(R.x), kem_seed: c5.hex(R.kem), peer_x_pub: low, kct: jsSend.kct }])[0];
  same(dec.error, 'refuse:x25519', `Rust refuses to receive from the low-order peer key ${low.slice(0, 8)}`);
}

// The all-zero check itself, apart from what a runtime does with a low-order key before it gets there.
ok(!c5.contributory(new Uint8Array(32)) && c5.contributory(c5.unhex(jsSend.x_ss)), 'the all-zero X25519 output is not told apart from an honest one');

// 7. The ciphertext the recipient decapsulates is the one read from the frame. A sender signs an item whose ciphertext was altered after it derived the key:
// the signature holds, so the recipient reaches the decapsulation with the altered bytes, derives another secret, and the AEAD refuses. A recipient that
// decapsulated the original ciphertext, or any other source, would derive the same key as the sender and accept.
const alteredKct = c5.unhex(jsSend.kct); alteredKct[100] ^= 1;
const alteredFrame = c5.hex(await c5.build('key', { ...keyIn(jsSend), items: [{ ...base.in.items[0], kct: c5.hex(alteredKct) }] }));
const nodeReceive = async (frame) => {
  const it = c5.parseKey(c5.unwrap(c5.unhex(frame))).items.find((i) => c5.hex(i.to) === base.rx.to);
  const secrets = { m_ss: c5.hex(ml_kem768.decapsulate(it.kct, rk.secretKey)), x_ss: c5.hex(await xShared(R.x, c5.unhex(tPub))) };
  return { kct_used: c5.hex(it.kct), ...secrets, verdict: await judge(frame, secrets) };
};
const rustReceive = (frame) => rust('kem-receive', [{ frame, x_seed: c5.hex(R.x), kem_seed: c5.hex(R.kem), peer_x_pub: tPub, rx: base.rx }])[0];
const honest = [await nodeReceive(frameJs), rustReceive(frameJs)];
const altered = [await nodeReceive(alteredFrame), rustReceive(alteredFrame)];
for (const [i, who] of ['Node', 'Rust'].entries()) {
  same(honest[i].verdict, 'accept', `${who} accepts the honest frame through its own decapsulation`);
  same(honest[i].m_ss, jsSend.m_ss, `${who} decapsulates the honest ciphertext to the sender's secret`);
  same(altered[i].kct_used, c5.hex(alteredKct), `${who} decapsulates the ciphertext read from the frame`);
  ok(altered[i].m_ss !== jsSend.m_ss, `${who} derives another secret from the altered ciphertext`);
  same(altered[i].verdict, 'refuse:aead', `${who} refuses the frame with the altered ciphertext`);
}
same(altered[0].m_ss, altered[1].m_ss, 'the two processes derive the same secret from the altered ciphertext (implicit rejection)');
console.log(`${failed ? 'FAILED' : 'ok'}: X25519 and ML-KEM-768 agree in both directions; low-order peers and altered ciphertexts are refused`);
process.exit(failed);
