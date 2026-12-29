import { sveltekit } from '@sveltejs/kit/vite';
import { defineConfig } from 'vite';

export default defineConfig({
  plugins: [sveltekit()],
  clearScreen: false,
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      '/api': {
        target: process.env.QUANTACENTER_URL || 'http://localhost:8443',
        changeOrigin: true,
        secure: false,  // accept QuantaCenter's self-signed cert
        ws: true,       // proxy WebSocket connections (needed for VNC console)
      },
    },
  },
  envPrefix: ['VITE_', 'TAURI_ENV_'],
  build: {
    // noVNC uses BigInt, which Safari has since version 14.
    target: process.env.TAURI_ENV_PLATFORM == 'windows' ? 'chrome105' : 'safari14',
    minify: !process.env.TAURI_ENV_DEBUG ? 'esbuild' : false,
    sourcemap: !!process.env.TAURI_ENV_DEBUG,
  },
});
