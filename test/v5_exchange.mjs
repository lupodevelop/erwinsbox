// Two processes exchange frames: the frames the Rust process builds are judged by this process and the other way round, and both must emit the
// same bytes and give the same verdict for every frame, including frames with one bit flipped at many positions.
// usage: node test/v5_exchange.mjs <path to the v5_exchange binary>
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import * as c5 from '../web/v5codec.js';

const bin = process.argv[2];
if (!bin) { console.log('FAIL   no path to the Rust process'); process.exit(2); }
const doc = JSON.parse(readFileSync(fileURLToPath(new URL('./vectors/v5/vectors.json', import.meta.url)), 'utf8'));
let failed = 0;
const ok = (cond, msg) => { if (!cond) { failed = 1; console.log('FAIL  ', msg); } };

// One request to the Rust process: JSON on stdin, JSON on stdout. A crash or a non-JSON answer is a failure.
const rust = (mode, payload) => {
  const r = spawnSync(bin, [mode], { input: JSON.stringify(payload), maxBuffer: 1 << 28, encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`rust ${mode} exited ${r.status}: ${r.stderr}`);
  return JSON.parse(r.stdout);
};

const asCase = (b, out) => (b.kind === 'outer' ? { kind: 'outer', ...b.rx, frame: out } : { kind: b.kind, rx: b.rx, inner: out });
ok(doc.builds.length >= 9, 'the corpus has too few builds');

// Both directions: Rust builds and JS judges; JS builds and Rust judges; the bytes must be equal.
const rustOut = rust('build', doc.builds.map((b) => ({ name: b.name, kind: b.kind, in: b.in })));
const jsOut = [];
for (const b of doc.builds) jsOut.push({ name: b.name, out: c5.hex(await c5.build(b.kind, b.in)) });
const rustJudges = rust('judge', doc.builds.map((b, i) => asCase(b, jsOut[i].out)));
for (let i = 0; i < doc.builds.length; i++) {
  const b = doc.builds[i];
  ok(rustOut[i].out === jsOut[i].out, `${b.name}: the two processes build different bytes`);
  ok(rustOut[i].out === b.out, `${b.name}: the Rust bytes differ from the corpus`);
  ok(await c5.judge(asCase(b, rustOut[i].out)) === b.verdict, `${b.name}: JS refuses the frame Rust built`);
  ok(rustJudges[i] === b.verdict, `${b.name}: Rust refuses the frame JS built`);
}

// One bit flipped in a built frame: both processes must reach the same verdict. The frame layout puts the header and the signature inside the first bytes
// and the padding after, so every byte of the head is tried and the rest at a stride.
const positions = (len) => [...Array.from({ length: 200 }, (_, i) => i), ...Array.from({ length: Math.floor((len - 200) / 61) }, (_, i) => 200 + i * 61), len - 1];
const flipBit = (hexs, pos) => { const b = c5.unhex(hexs); b[pos] ^= 1; return c5.hex(b); };
const cases = [];
for (const b of doc.builds) {
  const len = b.out.length / 2;
  for (const p of positions(len)) cases.push(asCase(b, flipBit(b.out, p)));
}
const rustVerdicts = rust('judge', cases);
let same = 0; let refused = 0; const seen = new Set();
for (let i = 0; i < cases.length; i++) {
  const js = await c5.judge(cases[i]);
  if (js !== rustVerdicts[i]) ok(false, `${cases[i].kind} flip #${i}: JS says ${js}, Rust says ${rustVerdicts[i]}`);
  else same += 1;
  if (js !== 'accept' && js !== 'approval-verified' && js !== 'admitted' && js !== 'alive') refused += 1;
  seen.add(js);
}
ok(refused > cases.length / 2, 'too few perturbed frames were refused: the flips do not reach the checks');
ok(seen.size >= 4, `only ${seen.size} distinct verdicts among the perturbed frames`);
console.log(`${failed ? 'FAILED' : 'ok'}: ${doc.builds.length} builds both ways, ${same} perturbed frames with equal verdicts, ${seen.size} distinct verdicts`);
process.exit(failed);
