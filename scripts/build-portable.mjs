// Builds web/dist/erwins-box.html: the whole web client in one file that runs from disk.
// No server serves it afterwards, so no server can change it. Inline code is pinned by CSP hashes.
// usage: node scripts/build-portable.mjs   (then rebuild the CLI: `erwinsbox export-web` embeds it)
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
// The bundler comes from scripts/portable/package-lock.json alone: npm ci installs exactly those packages and refuses any whose sha512
// integrity differs; install scripts do not run, and the build runs the platform binary it installed.
const tools = `${root}target/portable-esbuild`;
rmSync(tools, { recursive: true, force: true });
mkdirSync(tools, { recursive: true });
for (const f of ['package.json', 'package-lock.json']) copyFileSync(`${root}scripts/portable/${f}`, `${tools}/${f}`);
execFileSync('npm', ['ci', '--ignore-scripts', '--no-audit', '--no-fund'], { cwd: tools, stdio: ['ignore', 'ignore', 'inherit'] });
const esbuild = `${tools}/node_modules/@esbuild/${process.platform}-${process.arch}/bin/esbuild`;
const js = execFileSync(esbuild, ['web/app.js', '--bundle', '--format=esm', '--target=es2022', '--legal-comments=inline'], {
  cwd: root,
  encoding: 'utf8',
  maxBuffer: 1 << 26,
});
const css = readFileSync(`${root}web/style.css`, 'utf8');
if (/<\/script/i.test(js) || /<\/style/i.test(css)) throw new Error('inline code would close its own tag');
const b64sha = (s) => createHash('sha256').update(s).digest('base64');
const csp = [
  "default-src 'none'",
  `script-src 'sha256-${b64sha(js)}'`,
  `style-src 'sha256-${b64sha(css)}'`,
  'img-src data: blob:',
  'media-src blob:',
  'connect-src ws: wss:',
  "base-uri 'none'",
  "form-action 'none'",
].join('; ');
let html = readFileSync(`${root}web/index.html`, 'utf8');
const swap = (from, to) => {
  if (!html.includes(from)) throw new Error(`missing ${from}`);
  html = html.replace(from, () => to); // function: no `$` patterns in the bundled code get expanded
};
swap('<link rel="stylesheet" href="/style.css">', `<meta http-equiv="Content-Security-Policy" content="${csp}">\n  <style>${css}</style>`);
swap('<script type="module" src="/app.js"></script>', `<script type="module">${js}</script>`);
mkdirSync(`${root}web/dist`, { recursive: true });
writeFileSync(`${root}web/dist/erwins-box.html`, html);
console.log(`web/dist/erwins-box.html ${html.length} bytes sha256 ${createHash('sha256').update(html).digest('hex')}`);
