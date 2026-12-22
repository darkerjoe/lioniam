import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { securityHeaders } from '../security-headers';

const backendURL = process.env.LIONIAM_BACKEND_URL ?? 'http://127.0.0.1:8080';
const proxy = {
  '/oauth2': { target: backendURL, changeOrigin: false },
  '/.well-known': { target: backendURL, changeOrigin: false },
  '/v1': { target: backendURL, changeOrigin: false },
};

export default defineConfig({
  base: '/auth/',
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    port: 5182,
    strictPort: true,
    proxy,
  },
  preview: {
    host: '127.0.0.1',
    headers: securityHeaders,
    proxy,
  },
  build: {
    target: 'es2022',
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (
            /node_modules[\\/](react|react-dom|react-router|react-router-dom|scheduler|@remix-run[\\/]router)[\\/]/.test(
              id,
            )
          ) {
            return 'react-vendor';
          }
          return undefined;
        },
      },
    },
  },
  optimizeDeps: {
    esbuildOptions: {
      target: 'es2022',
    },
  },
});
