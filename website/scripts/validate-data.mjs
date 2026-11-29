import { readFileSync } from 'node:fs';
import { validateCatalog } from '../src/lib/catalog.mjs';
const data = validateCatalog(JSON.parse(readFileSync(new URL('../src/data/catalog.json', import.meta.url), 'utf8')));
console.log(`Catalogo valido: ${data.releases.length} release, ${data.reports.length} report pubblicati`);
