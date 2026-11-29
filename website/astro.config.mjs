import { defineConfig } from 'astro/config';

const repository = process.env.GITHUB_REPOSITORY?.split('/');
const site = process.env.SITE_URL || (repository ? `https://${repository[0]}.github.io` : undefined);
const base = process.env.SITE_BASE || (process.env.GITHUB_ACTIONS === 'true' && repository ? `/${repository[1]}` : '/');

export default defineConfig({
  site,
  base,
  output: 'static',
  trailingSlash: 'always',
  devToolbar: { enabled: false },
  vite: { server: { watch: { usePolling: true, interval: 300 } } },
});
