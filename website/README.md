# Website

The Astro site presents the protocol, beta verification summary and release catalogue.

```sh
npm ci
npm test
npm run dev
```

Use `npm run build` to generate `dist/`. For a site served from a subpath, use the same base for the build and link check:

```sh
SITE_BASE=/erwinsbox npm run build
SITE_BASE=/erwinsbox node scripts/check-build.mjs
```

The downloadable verification summary and checksums are generated from `src/data/verification.json`.
