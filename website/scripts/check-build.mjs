import { readFileSync, readdirSync, existsSync, statSync } from 'node:fs';
import { resolve, join } from 'node:path';
const root = resolve(new URL('../dist/', import.meta.url).pathname);
const base = `/${(process.env.SITE_BASE ?? '/').replace(/^\/+|\/+$/g, '')}`.replace(/\/$/, '') + '/';
const pages = [];
function walk(dir) { for (const f of readdirSync(dir, { withFileTypes: true })) { const p = join(dir, f.name); if (f.isDirectory()) walk(p); else if (f.name.endsWith('.html')) pages.push(p); } }
walk(root);
for (const page of pages) {
  const html = readFileSync(page, 'utf8');
  if ([...html.matchAll(/<h1(?:\s|>)/g)].length !== 1) throw new Error(`Expected one h1: ${page}`);
  if (!html.includes('lang="en"')) throw new Error(`Missing document language: ${page}`);
  for (const [, link] of html.matchAll(/(?:href|src)="([^\"]+)"/g)) {
    if (/^(https?:|mailto:|data:|#)/.test(link)) continue;
    if (!link.startsWith(base)) throw new Error(`Link outside base ${base}: ${link} in ${page}`);
    const local = resolve(root, decodeURIComponent(link.slice(base.length).split(/[?#]/)[0]));
    if (!local.startsWith(root) || !existsSync(local) || (statSync(local).isDirectory() && !existsSync(join(local, 'index.html')))) throw new Error(`Missing target: ${link} in ${page}`);
  }
}
if (pages.length < 6) throw new Error('Expected the six initial pages');
console.log(`${pages.length} pages: one h1, document language and internal links valid for ${base}`);

const evidenceDir = join(root, 'evidence');
const summary = readFileSync(join(evidenceDir, 'v5.json'), 'utf8');
const evidence = JSON.parse(summary);
const localPath = /\/(?:Users|home|private\/(?:tmp|var\/folders)|var\/folders)\//i;
if (localPath.test(summary)) throw new Error('Local path in public verification summary');
const sums = evidence.artifacts.map(({ sha256, file }) => `${sha256}  ${file}\n`).join('');
if (readFileSync(join(evidenceDir, 'SHA256SUMS'), 'utf8') !== sums) throw new Error('Public checksum lists disagree');
console.log('Verification summary and artifact checksums agree');
