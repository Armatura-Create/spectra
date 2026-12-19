/// <reference types="vitest/config" />
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

// Times are shown in the player's time zone; tests pin one so that they pass on
// any machine and in CI (the test workers inherit it).
process.env.TZ = 'UTC';

// Everything is bundled into the exe and served from the app's own origin: the
// CSP allows 'self' only (DESIGN §4), so no inlined data: assets either.
export default defineConfig({
  plugins: [react()],
  base: './',
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    assetsInlineLimit: 0,
    target: 'chrome120',
    sourcemap: false,
  },
  test: {
    environment: 'jsdom',
    include: ['src/**/*.test.tsx', 'src/**/*.test.ts'],
  },
});
