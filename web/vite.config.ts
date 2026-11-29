/// <reference types="vitest/config" />
import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig, loadEnv } from 'vite';

// In `npm run dev`, the browser origin is http://localhost:5173 while the Rust API defaults
// to APP_ORIGIN=http://localhost:3000. Either run the API with APP_ORIGIN=http://localhost:5173
// or rely on the dev proxy below, which aligns the forwarded Origin header to APP_ORIGIN for
// loopback Vite dev requests.
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, '.', '');
  const devApiOrigin = env.APP_ORIGIN || 'http://localhost:3000';

  const target = env.DEV_API_TARGET || 'http://127.0.0.1:3000';

  return {
    plugins: [
      tailwindcss(),
      sveltekit({
        adapter: adapter({
          pages: 'build',
          assets: 'build',
          fallback: 'index.html',
          precompress: false,
          strict: false
        })
      })
    ],
    server: {
      port: 5173,
      proxy: {
        '/api': {
          target,
          configure: (proxy) => {
            proxy.on('proxyReq', (proxyReq, req) => {
              const origin = req.headers.origin;
              if (origin === 'http://localhost:5173' || origin === 'http://127.0.0.1:5173') {
                proxyReq.setHeader('origin', devApiOrigin);
              }
            });
          }
        },
        '/healthz': target,
        '/readyz': target
      }
    },
    test: {
      environment: 'node',
      include: ['src/**/*.test.ts']
    }
  };
});
