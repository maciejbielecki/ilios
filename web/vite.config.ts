/// <reference types="vitest/config" />
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Dev proxy target for the ILIOS management server. The server uses a
// certificate from its internal CA, so certificate verification is disabled
// for the *dev proxy only* (`secure: false`). Production builds are served by
// the Rust server from the same origin and use relative `/api` URLs.
const apiTarget = process.env.ILIOS_API_URL ?? 'https://localhost:8443';

export default defineConfig({
  plugins: [react()],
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
    include: ['src/**/*.test.{ts,tsx}'],
  },
});
