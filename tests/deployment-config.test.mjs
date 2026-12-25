import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DEFAULT_PRODUCTION_BACKEND_ORIGIN,
  DEFAULT_PRODUCTION_FRONTEND_ORIGIN,
  isLoopbackOrigin,
  normalizeHttpOrigin,
  normalizeHttpUrl,
  resolveAllowedOrigins,
  resolveBackendOrigin,
  resolveFrontendOrigin,
} from '../deployment-config.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const serverRoot = path.resolve(__dirname, '..');
const indexSource = fs.readFileSync(path.join(serverRoot, 'index.js'), 'utf8');

test('normalizeHttpUrl/origin validate http(s) URLs and strip trailing slashes', () => {
  assert.equal(normalizeHttpUrl(' https://example.com/ '), 'https://example.com');
  assert.equal(normalizeHttpUrl('https://example.com/api/v1///'), 'https://example.com/api/v1');
  assert.equal(normalizeHttpUrl('ftp://example.com'), null);
  assert.equal(normalizeHttpUrl('https://user:pass@example.com'), null);
  assert.equal(
    normalizeHttpOrigin('https://cater-pro-indol.vercel.app/api/auth/'),
    'https://cater-pro-indol.vercel.app'
  );
  assert.equal(isLoopbackOrigin('http://localhost:3000'), true);
  assert.equal(isLoopbackOrigin('https://cater-pro-indol.vercel.app'), false);
});

test('resolveAllowedOrigins normalizes and deduplicates configured origins', () => {
  assert.deepEqual(
    resolveAllowedOrigins({
      CORS_ORIGINS: ' https://cater-pro-indol.vercel.app/ , http://localhost:3000,https://cater-pro-indol.vercel.app ',
    }),
    ['https://cater-pro-indol.vercel.app', 'http://localhost:3000']
  );
  assert.deepEqual(
    resolveAllowedOrigins({ FRONTEND_URL: 'https://cater-pro-indol.vercel.app/' }),
    ['https://cater-pro-indol.vercel.app']
  );
  assert.deepEqual(resolveAllowedOrigins({}), ['http://localhost:3000', 'http://127.0.0.1:3000']);
  assert.deepEqual(resolveAllowedOrigins({ CORS_ORIGINS: '*' }), ['http://localhost:3000', 'http://127.0.0.1:3000']);
});

test('resolveFrontendOrigin matches Better Auth origin and ignores stale localhost on Vercel', () => {
  assert.equal(
    resolveFrontendOrigin({ FRONTEND_URL: 'https://cater-pro-indol.vercel.app/', NODE_ENV: 'production' }),
    'https://cater-pro-indol.vercel.app'
  );
  assert.equal(
    resolveFrontendOrigin({
      VERCEL_ENV: 'production',
      VERCEL_PROJECT_PRODUCTION_URL: 'cater-pro-server-ten.vercel.app',
      FRONTEND_URL: 'http://localhost:3000',
      CORS_ORIGINS: 'http://localhost:3000,https://cater-pro-indol.vercel.app',
    }),
    'https://cater-pro-indol.vercel.app'
  );
  assert.equal(
    resolveFrontendOrigin({
      VERCEL_ENV: 'production',
      FRONTEND_URL: 'http://localhost:3000',
    }),
    DEFAULT_PRODUCTION_FRONTEND_ORIGIN
  );
  assert.equal(resolveFrontendOrigin({ NODE_ENV: 'development' }), 'http://localhost:3000');
});

test('resolveBackendOrigin ignores stale localhost on Vercel', () => {
  assert.equal(
    resolveBackendOrigin({ BACKEND_URL: 'https://cater-pro-server-ten.vercel.app/' }),
    'https://cater-pro-server-ten.vercel.app'
  );
  assert.equal(
    resolveBackendOrigin({
      VERCEL_ENV: 'production',
      VERCEL_PROJECT_PRODUCTION_URL: 'cater-pro-server-ten.vercel.app',
      BACKEND_URL: 'http://localhost:5000',
    }),
    'https://cater-pro-server-ten.vercel.app'
  );
  assert.equal(
    resolveBackendOrigin({
      VERCEL_ENV: 'production',
      BACKEND_URL: 'http://localhost:5000',
    }),
    DEFAULT_PRODUCTION_BACKEND_ORIGIN
  );
  assert.equal(resolveBackendOrigin({ NODE_ENV: 'development' }), 'http://localhost:5000');
});

test('index.js uses deployment config helpers and no localhost URL concatenation', () => {
  assert.equal(indexSource.includes('resolveAllowedOrigins(process.env)'), true);
  assert.equal(indexSource.includes('resolveFrontendOrigin(process.env)'), true);
  assert.equal(indexSource.includes('resolveBackendOrigin(process.env)'), true);
  assert.equal(indexSource.includes("process.env.FRONTEND_URL || 'http://localhost:3000'"), false);
  assert.equal(indexSource.includes('toPublicUrl'), false);
  assert.equal(indexSource.includes("process.env.BACKEND_URL, 'http://localhost:5000'"), false);
});
