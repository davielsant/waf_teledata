import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// The build must stay compatible with the API's CSP (script-src 'self', no inline code).
export default defineConfig({
  plugins: [react()],
  build: { outDir: 'dist', sourcemap: false, modulePreload: { polyfill: false } },
});
