import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { securityHeaders } from '../security-headers';

const here = dirname(fileURLToPath(import.meta.url));
const presetSource = resolve(here, '../../packages/lionui-react/src');
// In the LionUI monorepo, develop against the package source. In an exported
// standalone project this path does not exist and the installed package is used.
const hasWorkspacePreset = existsSync(resolve(presetSource, 'index.ts'));
const backendURL = process.env.LIONIAM_BACKEND_URL ?? 'http://127.0.0.1:8080';
const proxy = {
  '/oauth2': { target: backendURL, changeOrigin: false },
  '/.well-known': { target: backendURL, changeOrigin: false },
  '/v1': { target: backendURL, changeOrigin: false },
};

export default defineConfig({
  base: '/admin/',
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    port: 5180,
    strictPort: true,
    proxy,
  },
  preview: {
    host: '127.0.0.1',
    headers: securityHeaders,
    proxy,
  },
  build: {
    // Admin SPA: modern browsers only. Also avoids esbuild lowering
    // destructuring for Safari 14, which current esbuild versions reject.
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
    // Keep dev pre-bundling on the same target as the production build.
    esbuildOptions: {
      target: 'es2022',
    },
  },
  resolve: {
    alias: hasWorkspacePreset
      ? [
          {
            find: '@togoker/lionui-react/styles.css',
            replacement: resolve(presetSource, 'styles/lionui.css'),
          },
          {
            find: /^@dmt\/lionui-react$/,
            replacement: resolve(presetSource, 'index.ts'),
          },
        ]
      : [],
  },
});
