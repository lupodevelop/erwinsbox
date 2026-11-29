// Checks the portable artifact web/dist/erwins-box.html against the sources it claims to bundle:
// 1. regenerating it (scripts/build-portable.mjs) gives the same bytes: it is up to date and the
//    build is reproducible here;
// 2. the bundled code itself passes the checks of the sources: test/app_glue.mjs on the bundled
//    app section, test/link.mjs and a short exploration (test/link_explore.mjs) on the bundled
//    link section (with the bundled ML-KEM, boxcrypto and v5 modules before it). The v4 session
//    of boxcrypto is no longer in the bundle: the page runs v5 only.
// Extracted files go to target/portable-check/ (ignored by git) and are removed by exact path.
// usage: node test/portable.mjs
import { readFileSync, writeFileSync, mkdirSync, rmSync, rmdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const dist = `${root}web/dist/erwins-box.html`;
let failed = 0;
const ok = (c, m) => { console.log(c ? 'ok    ' : 'FAIL  ', m); if (!c) failed = 1; };
const sha = (b) => createHash('sha256').update(b).digest('hex');

const before = readFileSync(dist);
const build = spawnSync('node', [`${root}scripts/build-portable.mjs`], { cwd: root, encoding: 'utf8', timeout: 300000 });
const after = readFileSync(dist);
ok(build.status === 0 && sha(before) === sha(after),
  `the artifact is what the sources build to (sha256 ${sha(after).slice(0, 16)}…, ${build.status === 0 ? 'rebuilt' : `build failed: ${build.stderr.trim().split('\n').pop()}`}${sha(before) === sha(after) ? '' : ', it was stale'})`);

const scripts = [...after.toString('utf8').matchAll(/<script type="module">([\s\S]*?)<\/script>/g)].map((m) => m[1]);
const js = scripts[0] ?? '';
const at = (name) => js.indexOf(`// web/${name}\n`);
const parts = ['mlkem.js', 'boxcrypto.js', 'v5codec.js', 'v5session.js', 'v5client.js', 'link.js', 'qrcode.js', 'app.js'].map(at);
ok(scripts.length === 1 && parts.every((p, i) => p >= 0 && (i === 0 || p > parts[i - 1])), `one bundled script, with its modules in order (${parts.join(', ')})`);

const dir = `${root}target/portable-check`;
mkdirSync(dir, { recursive: true });
const appFile = `${dir}/bundle.js`, linkFile = `${dir}/link.mjs`;
writeFileSync(appFile, js);
writeFileSync(linkFile, `${js.slice(0, at('qrcode.js'))}\nexport { link, PACE_MS, MAX_INBOX, MAX_SENDS, MAX_BUFFERED, Busy, COVER_MEAN_MS, COVER_GAP_MS, unit, coverClock };\n`);
const run = (args, env) => spawnSync('node', args, { cwd: root, env: { ...process.env, ...env }, encoding: 'utf8', timeout: 900000 });
const summary = (r, marker) => {
  const lines = (r.stdout ?? '').split('\n');
  return `${lines.filter((l) => l.startsWith('ok')).length} ok, ${lines.filter((l) => l.startsWith(marker)).length} ${marker}, exit ${r.status}`;
};
const glue = run([`${root}test/app_glue.mjs`], { APP_JS: appFile });
ok(glue.status === 0, `bundled app.js passes test/app_glue.mjs (${summary(glue, 'FAIL')})`);
const tests = run([`${root}test/link.mjs`], { LINK_MODULE: pathToFileURL(linkFile).href });
ok(tests.status === 0, `bundled link.js passes test/link.mjs (${summary(tests, 'FAIL')})`);
const explore = run([`${root}test/link_explore.mjs`, '3', '200', linkFile], {});
ok(explore.status === 0, `bundled link.js passes test/link_explore.mjs 3 200 (${(explore.stdout ?? '').trim().split('\n').pop()})`);
rmSync(appFile);
rmSync(linkFile);
rmdirSync(dir);
process.exit(failed);
