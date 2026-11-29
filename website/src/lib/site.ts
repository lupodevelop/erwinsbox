import raw from '../data/catalog.json';
import { validateCatalog } from './catalog.mjs';

export interface Report { id: string; title: string; commit: string; status: 'accepted' | 'failed' | 'inconclusive' | 'not_run'; scope: string; url: string }
export interface Release { version: string; commit: string; channel: 'verified' | 'development'; reportIds: string[]; assets: { name: string; target: string; url: string; sha256: string; bytes: number }[]; contributors: { name: string; role: string }[] }
export const catalog = validateCatalog(raw) as { repository: string | null; releases: Release[]; reports: Report[] };
export const path = (value = '') => `${import.meta.env.BASE_URL.replace(/\/$/, '')}/${value.replace(/^\//, '')}`;
export const repositoryUrl = catalog.repository ? `https://github.com/${catalog.repository}` : null;
