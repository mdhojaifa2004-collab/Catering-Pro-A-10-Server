import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { resolveMongoConfig } from '../mongo-config.js';
import {
  MAX_PACKAGE_PAGE,
  MAX_PACKAGE_PAGE_SIZE,
  MAX_PACKAGE_SEARCH_LENGTH,
  escapeRegex,
  isBookingOwnedByManager,
  parsePackageListParams,
} from '../security-utils.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const serverRoot = path.resolve(__dirname, '..');
const indexSource = fs.readFileSync(path.join(serverRoot, 'index.js'), 'utf8');

const REMOVED_SENSITIVE_FILES = [
  'dump-sessions.mjs',
  'get-token.js',
  'get-token.mjs',
  'debug-chat.log',
  'server.log',
  'server.out',
  'dbcheck.txt',
];

test('no source file contains a hardcoded credentialed MongoDB URI', () => {
  const credentialedUri = /mongodb(?:\+srv)?:\/\/(?!\$\{)[^\s'"`]*@/;
  const files = execFileSync('git', ['ls-files', '--cached', '--others', '--exclude-standard'], {
    cwd: serverRoot,
    encoding: 'utf8',
  })
    .split(/\r?\n/)
    .filter(Boolean);

  const offenders = [];
  for (const relative of files) {
    if (relative === 'package-lock.json') continue;
    if (/\.(png|jpg|jpeg|webp|gif|ico|woff2?|ttf|pdf|lock)$/i.test(relative)) continue;
    const absolute = path.join(serverRoot, relative);
    if (!fs.existsSync(absolute)) continue;
    const content = fs.readFileSync(absolute, 'utf8');
    if (credentialedUri.test(content)) offenders.push(relative);
  }
  assert.deepEqual(offenders, []);
});

test('tracked session/token dump scripts and sensitive logs are removed', () => {
  for (const relative of REMOVED_SENSITIVE_FILES) {
    assert.equal(fs.existsSync(path.join(serverRoot, relative)), false, `${relative} should not exist`);
  }
  assert.equal(indexSource.includes('debug-chat.log'), false);
});

test('resolveMongoConfig reads credentials from environment variables only', () => {
  assert.throws(() => resolveMongoConfig({}), /MongoDB connection is not configured/);
  assert.throws(
    () => resolveMongoConfig({ DB_USER: 'user', DB_PASS: 'pass' }),
    /MongoDB connection is not configured/
  );

  const direct = resolveMongoConfig({
    MONGODB_URI: 'mongodb://localhost:27017/test',
    MONGODB_DB_NAME: 'custom-db',
  });
  assert.equal(direct.uri, 'mongodb://localhost:27017/test');
  assert.equal(direct.dbName, 'custom-db');

  const built = resolveMongoConfig({
    DB_USER: 'user name',
    DB_PASS: 'p@ss:word',
    MONGODB_HOST: 'cluster.example.test',
  });
  assert.equal(
    built.uri,
    `mongodb+srv://${encodeURIComponent('user name')}:${encodeURIComponent('p@ss:word')}@cluster.example.test/?retryWrites=true&w=majority`
  );
  assert.equal(built.dbName, 'catering-pro');
  assert.equal(built.uri.includes('user name'), false);
  assert.equal(built.uri.includes('p@ss:word'), false);
});

test('escapeRegex turns regex metacharacters into literal characters', () => {
  for (const input of ['.*', '(a+)+$', '^[a-z]{2,}$', 'foo|bar', 'a\\b']) {
    const pattern = new RegExp(`^${escapeRegex(input)}$`);
    assert.equal(pattern.test(input), true, `escaped pattern should match literal input: ${input}`);
    assert.equal(pattern.test(`${input}-other`), false, `escaped pattern should stay literal: ${input}`);
  }
  assert.equal(new RegExp(escapeRegex('.*')).test('anything'), false);
});

test('parsePackageListParams enforces bounded pagination and safe search input', () => {
  assert.deepEqual(parsePackageListParams({}), { page: 1, limit: 10, search: '' });
  assert.deepEqual(parsePackageListParams({ page: '3', limit: '25', search: '  wedding  ' }), {
    page: 3,
    limit: 25,
    search: 'wedding',
  });

  const huge = parsePackageListParams({
    page: '999999999',
    limit: '1000000',
    search: 'x'.repeat(MAX_PACKAGE_SEARCH_LENGTH + 50),
  });
  assert.equal(huge.page, MAX_PACKAGE_PAGE);
  assert.equal(huge.limit, MAX_PACKAGE_PAGE_SIZE);
  assert.equal(huge.search.length, MAX_PACKAGE_SEARCH_LENGTH);

  assert.equal(parsePackageListParams({ page: '-2', limit: '-5' }).page, 1);
  assert.equal(parsePackageListParams({ page: '-2', limit: '-5' }).limit, 1);
  assert.equal(parsePackageListParams({ page: 'abc', limit: 'abc' }).page, 1);
  assert.equal(parsePackageListParams({ page: 'abc', limit: 'abc' }).limit, 10);
  assert.equal(parsePackageListParams({ search: { $ne: '' } }).search, '');
  assert.equal(parsePackageListParams({ limit: ['50', '999'] }).limit, 10);
});

test('booking ownership is strict and rejects unassigned bookings', () => {
  assert.equal(isBookingOwnedByManager({ managerId: 'manager-1' }, 'manager-1'), true);
  assert.equal(isBookingOwnedByManager({ managerId: 'manager-2' }, 'manager-1'), false);
  assert.equal(isBookingOwnedByManager({ managerId: null }, 'manager-1'), false);
  assert.equal(isBookingOwnedByManager({ managerId: '' }, 'manager-1'), false);
  assert.equal(isBookingOwnedByManager({}, 'manager-1'), false);
  assert.equal(isBookingOwnedByManager({ managerId: 'manager-1' }, ''), false);
  assert.equal(isBookingOwnedByManager(null, 'manager-1'), false);
});

test('package search escapes regex and booking status updates are conditional', () => {
  assert.equal(indexSource.includes('$regex: escapeRegex(search)'), true);
  assert.equal(/\$regex:\s*search\b/.test(indexSource), false);
  assert.equal(indexSource.includes('parsePackageListParams(req.query)'), true);

  // Decision and advance updates must include managerId + previous status in the filter.
  const managerUpdateFilters = indexSource.match(/managerId: booking\.managerId,\s*status: booking\.status,/g) || [];
  assert.equal(managerUpdateFilters.length, 2);

  // Decision, advance, and customer cancel all condition on the previous status.
  assert.equal((indexSource.match(/status: booking\.status/g) || []).length >= 3, true);
  assert.equal(indexSource.includes('isBookingOwnedByManager(booking, managerId)'), true);
  assert.equal((indexSource.match(/isBookingOwnedByManager\(booking, managerId\)/g) || []).length >= 3, true);
});
