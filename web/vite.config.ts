/// <reference types="vitest/config" />
import { readFileSync } from 'node:fs';
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Dev proxy target for the ILIOS management server. The server uses a
// certificate from its internal CA, so certificate verification is disabled
// for the *dev proxy only* (`secure: false`). Production builds are served by
// the Rust server from the same origin and use relative `/api` URLs.
const apiTarget = process.env.ILIOS_API_URL ?? 'https://localhost:8443';

// The UI shows its version and a link to its source (AGPL-3.0 §13); both come from package.json.
const pkg = JSON.parse(readFileSync(new URL('./package.json', import.meta.url), 'utf8')) as { version: string; homepage?: string };

export default defineConfig({
  plugins: [react()],
  define: {
    __ILIOS_VERSION__: JSON.stringify(pkg.version),
    __ILIOS_SOURCE_URL__: JSON.stringify(pkg.homepage ?? ''),
  },
  server: {
    port: Number(process.env.ILIOS_WEB_PORT ?? 5173),
    strictPort: false,
    proxy: {
      '/api': {
        target: apiTarget,
        changeOrigin: true,
        secure: false,
        ws: true,
      },
    },
  },
  preview: {
    proxy: {
      '/api': { target: apiTarget, changeOrigin: true, secure: false, ws: true },
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
    chunkSizeWarningLimit: 900,
  },
  test: {
    environment: 'jsdom',
    setupFiles: ['./src/test/setup.ts'],
    css: false,
    testTimeout: 30_000,
    include: ['src/**/*.test.{ts,tsx}'],
  },
});
