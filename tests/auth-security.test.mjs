import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ObjectId } from 'mongodb';
import jwt from 'jsonwebtoken';
import { SignJWT, exportJWK, generateKeyPair } from 'jose';
import {
  ALLOWED_JWT_ALGORITHMS,
  createAuthMiddleware,
  createJwksLookup,
  createResolveAuth,
  extractRequestTokenCandidates,
  getJwkAlgorithm,
  isSessionActive,
  parseBearerToken,
  parseCookies,
  readSessionCookie,
  resolveJwtVerificationConfig,
  verifyBetterAuthJwt,
} from '../auth-security.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const serverRoot = path.resolve(__dirname, '..');
const indexSource = fs.readFileSync(path.join(serverRoot, 'index.js'), 'utf8');

const ISSUER = 'https://cater-pro-indol.vercel.app';
const signingKey = await generateKeyPair('EdDSA', { crv: 'Ed25519' });
const otherSigningKey = await generateKeyPair('EdDSA', { crv: 'Ed25519' });
const publicJwk = await exportJWK(signingKey.publicKey);
const jwkId = new ObjectId();
const jwkDoc = {
  _id: jwkId,
  publicKey: JSON.stringify(publicJwk),
  alg: 'EdDSA',
  crv: 'Ed25519',
};

const toObjectId = (id) => {
  try {
    if (!id || !ObjectId.isValid(id)) return null;
    return new ObjectId(id);
  } catch {
    return null;
  }
};

const sameFieldValue = (actual, expected) => {
  if (actual instanceof ObjectId || expected instanceof ObjectId) {
    return (
      actual instanceof ObjectId &&
      expected instanceof ObjectId &&
      actual.equals(expected)
    );
  }
  return actual === expected;
};

const findOneMock = (docs) => async (query) =>
  docs.find((doc) =>
    Object.entries(query || {}).every(([key, value]) => sameFieldValue(doc[key], value))
  ) || null;

async function signBetterAuthJwt({
  sub,
  issuer = ISSUER,
  audience = ISSUER,
  includeExpiration = true,
  expiration = '5m',
  kid = jwkId.toHexString(),
  claims = {},
  key = signingKey.privateKey,
} = {}) {
  const token = new SignJWT({
    email: 'admin@example.test',
    role: 'admin',
    ...claims,
  })
    .setProtectedHeader({ alg: 'EdDSA', kid })
    .setSubject(sub)
    .setIssuer(issuer)
    .setAudience(audience)
    .setIssuedAt();

  if (includeExpiration) token.setExpirationTime(expiration);
  return token.sign(key);
}

async function buildAuthFixture() {
  const customerAuthId = new ObjectId();
  const adminAuthId = new ObjectId();
  const pendingAuthId = new ObjectId();
  const customerAppId = new ObjectId();
  const activeSessionToken = 'session-active-token';

  const authUsers = [
    {
      _id: customerAuthId,
      email: 'customer@example.test',
      name: 'Customer User',
      role: 'customer',
      status: 'active',
    },
    {
      _id: adminAuthId,
      email: 'admin@example.test',
      name: 'Admin User',
      role: 'admin',
      status: 'active',
    },
    {
      _id: pendingAuthId,
      email: 'pending@example.test',
      name: 'Pending Manager',
      role: 'manager',
      status: 'pending',
    },
  ];
  const appUsers = [
    {
      _id: customerAppId,
      email: 'Customer@Example.test',
      name: 'Customer App Profile',
      role: 'customer',
      status: 'active',
    },
  ];
  const sessions = [
    {
      token: activeSessionToken,
      userId: customerAuthId,
      expiresAt: new Date(Date.now() + 60 * 60 * 1000),
    },
    {
      token: 'session-expired',
      userId: customerAuthId,
      expiresAt: new Date(Date.now() - 1000),
    },
    {
      token: 'session-no-expiry',
      userId: customerAuthId,
    },
    {
      token: 'session-invalid-expiry',
      userId: customerAuthId,
      expiresAt: 'not-a-date',
    },
    {
      token: 'session-admin',
      userId: adminAuthId,
      expiresAt: new Date(Date.now() + 60 * 60 * 1000),
    },
    {
      token: 'session-pending',
      userId: pendingAuthId,
      expiresAt: new Date(Date.now() + 60 * 60 * 1000),
    },
  ];

  const findAppUserByEmail = async (email) => {
    const wanted = String(email || '').toLowerCase();
    return appUsers.find((user) => String(user.email || '').toLowerCase() === wanted) || null;
  };

  const resolveAuth = createResolveAuth({
    authSessionsCollection: { findOne: findOneMock(sessions) },
    authUsersCollection: { findOne: findOneMock(authUsers) },
    jwksCollection: { findOne: findOneMock([jwkDoc]) },
    findAppUserByEmail,
    toObjectId,
    getJwtVerificationConfig: () => ({ issuer: ISSUER, audience: ISSUER }),
    now: () => new Date(),
  });

  return {
    resolveAuth,
    customerAuthId,
    adminAuthId,
    pendingAuthId,
    customerAppId,
    activeSessionToken,
  };
}

test('request token parsing rejects malformed Authorization headers without cookie fallback', () => {
  assert.equal(parseBearerToken(undefined), null);
  assert.equal(parseBearerToken('   '), null);
  assert.equal(parseBearerToken('Bearer token-123'), 'token-123');
  assert.equal(parseBearerToken('bearer\ttoken-123'), 'token-123');
  assert.equal(parseBearerToken('Token token-123'), null);
  assert.equal(parseBearerToken('Bearer token with spaces'), null);

  assert.deepEqual(extractRequestTokenCandidates(undefined, undefined), {
    tokens: [],
    source: null,
    error: null,
  });

  const malformed = extractRequestTokenCandidates(
    'Token not-bearer',
    'better-auth.session_token=session-active-token'
  );
  assert.equal(malformed.tokens.length, 0);
  assert.equal(malformed.source, null);
  assert.equal(malformed.error.status, 401);
  assert.equal(malformed.error.message, 'Unauthorized access');

  assert.deepEqual(
    extractRequestTokenCandidates(
      'Bearer header-token',
      'better-auth.session_token=session-active-token'
    ),
    { tokens: ['header-token'], source: 'bearer', error: null }
  );

  assert.deepEqual(
    extractRequestTokenCandidates(
      undefined,
      '__Secure-better-auth.session_token=raw-token.signature; theme=dark'
    ),
    { tokens: ['raw-token.signature', 'raw-token'], source: 'cookie', error: null }
  );

  assert.deepEqual(parseCookies('bad=%E0%A4%A; theme=dark; theme=light'), {
    theme: 'dark',
  });
  assert.equal(readSessionCookie('better-auth.session_token=cookie-token'), 'cookie-token');
  assert.equal(readSessionCookie('theme=dark'), null);
});

test('stored sessions must have a valid future expiration timestamp', () => {
  const now = new Date('2026-01-01T00:00:00.000Z');
  assert.equal(isSessionActive({ expiresAt: new Date('2026-01-01T00:01:00.000Z') }, now), true);
  assert.equal(isSessionActive({ expiresAt: new Date('2025-12-31T23:59:59.000Z') }, now), false);
  assert.equal(isSessionActive({ expiresAt: now }, now), false);
  assert.equal(isSessionActive({ expiresAt: '2026-01-01T00:01:00.000Z' }, now), true);
  assert.equal(isSessionActive({ expiresAt: 'not-a-date' }, now), false);
  assert.equal(isSessionActive({}, now), false);
  assert.equal(isSessionActive(null, now), false);
});

test('JWKS key lookup supports Better Auth ObjectId keys and algorithm allowlisting', async () => {
  const collection = {
    queries: [],
    async findOne(query) {
      this.queries.push(query);
      return query && query._id instanceof ObjectId && query._id.equals(jwkId) ? jwkDoc : null;
    },
  };
  const lookupByObjectId = createJwksLookup(collection, toObjectId);
  const found = await lookupByObjectId(jwkId.toHexString());
  assert.equal(found, jwkDoc);
  assert.equal(collection.queries.length, 1);
  assert.equal(collection.queries[0]._id instanceof ObjectId, true);

  const rawCollection = {
    async findOne(query) {
      return query && query._id === 'manual-kid' ? { _id: 'manual-kid' } : null;
    },
  };
  const lookupRaw = createJwksLookup(rawCollection, () => null);
  assert.deepEqual(await lookupRaw('manual-kid'), { _id: 'manual-kid' });
  assert.equal(await lookupRaw(''), null);

  assert.deepEqual([...ALLOWED_JWT_ALGORITHMS], ['EdDSA', 'ES256', 'ES512', 'RS256', 'PS256']);
  assert.equal(getJwkAlgorithm(jwkDoc), 'EdDSA');
  assert.equal(getJwkAlgorithm({ publicKey: JSON.stringify(publicJwk) }), 'EdDSA');
  assert.equal(
    getJwkAlgorithm({ alg: 'ES256', publicKey: JSON.stringify({ kty: 'EC', crv: 'P-256' }) }),
    'ES256'
  );
  assert.equal(
    getJwkAlgorithm({ alg: 'ES512', publicKey: JSON.stringify({ kty: 'EC', crv: 'P-521' }) }),
    'ES512'
  );
  assert.equal(
    getJwkAlgorithm({ alg: 'RS256', publicKey: JSON.stringify({ kty: 'RSA' }) }),
    'RS256'
  );
  assert.equal(getJwkAlgorithm({ ...jwkDoc, alg: 'none' }), null);
  assert.equal(getJwkAlgorithm({ ...jwkDoc, alg: 'HS256' }), null);
  assert.equal(
    getJwkAlgorithm({ alg: 'ES256', publicKey: JSON.stringify({ kty: 'EC', crv: 'P-521' }) }),
    null
  );
  assert.equal(
    getJwkAlgorithm({ alg: 'RS256', publicKey: JSON.stringify({ kty: 'EC', crv: 'P-256' }) }),
    null
  );
  assert.equal(getJwkAlgorithm({ alg: 'EdDSA', publicKey: 'not-json' }), null);
  assert.equal(getJwkAlgorithm(null), null);
});

test('Better Auth JWT verification enforces signature, claims, expiry and issuer/audience', async () => {
  const findJwk = createJwksLookup({ findOne: findOneMock([jwkDoc]) }, toObjectId);
  const subject = new ObjectId().toHexString();
  const verify = (token, override = {}) =>
    verifyBetterAuthJwt(token, {
      findJwk,
      issuer: ISSUER,
      audience: ISSUER,
      ...override,
    });

  const valid = await signBetterAuthJwt({ sub: subject });
  const payload = await verify(valid);
  assert.equal(payload.sub, subject);
  assert.equal(payload.role, 'admin');

  assert.equal(await verify(valid, { issuer: 'https://other-frontend.example' }), null);
  assert.equal(await verify(valid, { audience: 'https://other-frontend.example' }), null);
  assert.equal(await verify(valid, { issuer: '' }), null);
  assert.equal(await verify(valid, { audience: '' }), null);

  const expired = await signBetterAuthJwt({
    sub: subject,
    expiration: Math.floor(Date.now() / 1000) - 60,
  });
  assert.equal(await verify(expired), null);

  const missingExp = await signBetterAuthJwt({ sub: subject, includeExpiration: false });
  assert.equal(await verify(missingExp), null);

  const wrongKid = await signBetterAuthJwt({ sub: subject, kid: new ObjectId().toHexString() });
  assert.equal(await verify(wrongKid), null);

  const wrongKey = await signBetterAuthJwt({ sub: subject, key: otherSigningKey.privateKey });
  assert.equal(await verify(wrongKey), null);

  const unsupportedKey = { ...jwkDoc, alg: 'HS256' };
  assert.equal(
    await verifyBetterAuthJwt(valid, {
      findJwk: async () => unsupportedKey,
      issuer: ISSUER,
      audience: ISSUER,
    }),
    null
  );

  assert.equal(await verify('not-a-jwt'), null);
  assert.equal(await verify('a.b.c'), null);
  assert.equal(await verifyBetterAuthJwt(valid, { findJwk, issuer: ISSUER, audience: null }), null);
});

test('JWT verification config requires production https non-loopback frontend origin', () => {
  assert.deepEqual(
    resolveJwtVerificationConfig({
      NODE_ENV: 'production',
      FRONTEND_URL: 'https://cater-pro-indol.vercel.app/',
    }),
    { issuer: ISSUER, audience: ISSUER }
  );
  assert.deepEqual(
    resolveJwtVerificationConfig({
      NODE_ENV: 'production',
      VERCEL_ENV: 'production',
      FRONTEND_URL: 'http://localhost:3000',
    }),
    { issuer: ISSUER, audience: ISSUER }
  );
  assert.equal(
    resolveJwtVerificationConfig({ NODE_ENV: 'production', FRONTEND_URL: 'http://localhost:3000' }),
    null
  );
  assert.equal(resolveJwtVerificationConfig({ NODE_ENV: 'production' }), null);
  assert.equal(
    resolveJwtVerificationConfig({ NODE_ENV: 'production', FRONTEND_URL: 'http://example.com' }),
    null
  );
  assert.equal(
    resolveJwtVerificationConfig({ NODE_ENV: 'production', FRONTEND_URL: 'https://127.0.0.1' }),
    null
  );
  assert.deepEqual(
    resolveJwtVerificationConfig({ NODE_ENV: 'development' }),
    { issuer: 'http://localhost:3000', audience: 'http://localhost:3000' }
  );
});

test('resolveAuth accepts active DB sessions and rejects expired, invalid and pending sessions', async () => {
  const { resolveAuth, customerAuthId, customerAppId } = await buildAuthFixture();

  const missing = await resolveAuth({ headers: {} });
  assert.equal(missing.error.status, 401);
  assert.equal(missing.error.message, 'Unauthorized access');

  const malformedHeader = await resolveAuth({
    headers: {
      authorization: 'Token something',
      cookie: 'better-auth.session_token=session-active-token',
    },
  });
  assert.equal(malformedHeader.error.status, 401);
  assert.equal(malformedHeader.error.message, 'Unauthorized access');

  const valid = await resolveAuth({
    headers: { authorization: 'Bearer session-active-token' },
  });
  assert.equal(valid.error, undefined);
  assert.equal(valid.user.id, customerAuthId.toString());
  assert.equal(valid.user.email, 'customer@example.test');
  assert.equal(valid.user.role, 'customer');
  assert.equal(valid.user.status, 'active');
  assert.equal(valid.user.appUserId, customerAppId.toString());
  assert.equal(valid.session.token, 'session-active-token');

  const signedCookie = await resolveAuth({
    headers: { cookie: 'better-auth.session_token=session-active-token.signature' },
  });
  assert.equal(signedCookie.error, undefined);
  assert.equal(signedCookie.user.id, customerAuthId.toString());

  for (const token of ['session-expired', 'session-no-expiry', 'session-invalid-expiry']) {
    const expired = await resolveAuth({ headers: { authorization: `Bearer ${token}` } });
    assert.equal(expired.error.status, 401, `${token} should be rejected`);
    assert.match(expired.error.message, /expired/i);
  }

  const pending = await resolveAuth({
    headers: { authorization: 'Bearer session-pending' },
  });
  assert.equal(pending.error.status, 403);
  assert.match(pending.error.message, /pending admin approval/i);
});

test('resolveAuth verifies Better Auth JWTs via JWKS and uses database roles only', async () => {
  const { resolveAuth, customerAuthId, pendingAuthId } = await buildAuthFixture();

  const validJwt = await signBetterAuthJwt({
    sub: customerAuthId.toHexString(),
    claims: { role: 'admin', email: 'admin@example.test' },
  });
  const valid = await resolveAuth({
    headers: { authorization: `Bearer ${validJwt}` },
  });
  assert.equal(valid.error, undefined);
  assert.equal(valid.session, null);
  assert.equal(valid.user.id, customerAuthId.toString());
  assert.equal(valid.user.email, 'customer@example.test');
  assert.equal(valid.user.role, 'customer');
  assert.equal(valid.user.authRole, 'customer');

  const expiredJwt = await signBetterAuthJwt({
    sub: customerAuthId.toHexString(),
    expiration: Math.floor(Date.now() / 1000) - 60,
  });
  assert.equal(
    (await resolveAuth({ headers: { authorization: `Bearer ${expiredJwt}` } })).error.status,
    401
  );

  const wrongIssuerJwt = await signBetterAuthJwt({
    sub: customerAuthId.toHexString(),
    issuer: 'https://evil.example',
  });
  assert.equal(
    (await resolveAuth({ headers: { authorization: `Bearer ${wrongIssuerJwt}` } })).error.status,
    401
  );

  const wrongAudienceJwt = await signBetterAuthJwt({
    sub: customerAuthId.toHexString(),
    audience: 'https://evil.example',
  });
  assert.equal(
    (await resolveAuth({ headers: { authorization: `Bearer ${wrongAudienceJwt}` } })).error.status,
    401
  );

  const unknownUserJwt = await signBetterAuthJwt({
    sub: new ObjectId().toHexString(),
  });
  assert.equal(
    (await resolveAuth({ headers: { authorization: `Bearer ${unknownUserJwt}` } })).error.status,
    401
  );

  const pendingJwt = await signBetterAuthJwt({ sub: pendingAuthId.toHexString() });
  assert.equal(
    (await resolveAuth({ headers: { authorization: `Bearer ${pendingJwt}` } })).error.status,
    403
  );
});

test('resolveAuth rejects legacy shared-secret JWTs even when the secret matches', async () => {
  const { resolveAuth, adminAuthId } = await buildAuthFixture();
  const legacySecret = 'unit-test-legacy-secret';
  const previousSecret = process.env.BETTER_AUTH_SECRET;
  process.env.BETTER_AUTH_SECRET = legacySecret;
  try {
    const forgedLegacyToken = jwt.sign(
      {
        id: adminAuthId.toHexString(),
        email: 'admin@example.test',
        role: 'admin',
        name: 'Forged Admin',
      },
      legacySecret,
      { expiresIn: '1h' }
    );
    const result = await resolveAuth({
      headers: { authorization: `Bearer ${forgedLegacyToken}` },
    });
    assert.equal(result.error.status, 401);
    assert.equal(result.user, undefined);
  } finally {
    if (previousSecret === undefined) delete process.env.BETTER_AUTH_SECRET;
    else process.env.BETTER_AUTH_SECRET = previousSecret;
  }
});

test('auth middleware enforces 401/403 and optionalAuth ignores invalid credentials', async () => {
  const { verifyToken, optionalAuth, verifyRole } = createAuthMiddleware({
    resolveAuth: async (req) => {
      if (req.headers.authorization === 'Bearer customer-token') {
        return {
          session: null,
          user: { id: 'customer-1', email: 'customer@example.test', role: 'customer' },
        };
      }
      if (req.headers.authorization === 'Bearer admin-token') {
        return {
          session: null,
          user: { id: 'admin-1', email: 'admin@example.test', role: 'admin' },
        };
      }
      return { error: { status: 401, message: 'Unauthorized access' } };
    },
  });

  const makeResponse = () => ({
    statusCode: null,
    body: null,
    status(code) {
      this.statusCode = code;
      return this;
    },
    send(body) {
      this.body = body;
      return this;
    },
  });

  let nextCalled = false;
  let res = makeResponse();
  await verifyToken(
    { headers: {} },
    res,
    () => {
      nextCalled = true;
    }
  );
  assert.equal(nextCalled, false);
  assert.equal(res.statusCode, 401);

  nextCalled = false;
  res = makeResponse();
  const customerReq = { headers: { authorization: 'Bearer customer-token' } };
  await verifyToken(customerReq, res, () => {
    nextCalled = true;
  });
  assert.equal(nextCalled, true);
  assert.equal(customerReq.user.role, 'customer');

  nextCalled = false;
  res = makeResponse();
  verifyRole(['admin'])(customerReq, res, () => {
    nextCalled = true;
  });
  assert.equal(nextCalled, false);
  assert.equal(res.statusCode, 403);

  nextCalled = false;
  res = makeResponse();
  verifyRole(['customer'])(customerReq, res, () => {
    nextCalled = true;
  });
  assert.equal(nextCalled, true);

  const anonymousReq = { headers: { authorization: 'Bearer invalid' } };
  nextCalled = false;
  await optionalAuth(anonymousReq, makeResponse(), () => {
    nextCalled = true;
  });
  assert.equal(nextCalled, true);
  assert.equal(anonymousReq.user, undefined);
});

test('index.js uses auth-security helpers and protects all admin/manager routes', () => {
  assert.equal(indexSource.includes('jwt.verify'), false);
  assert.equal(indexSource.includes('BETTER_AUTH_SECRET'), false);
  assert.equal(indexSource.includes('verifyBetterAuthJWT'), false);
  assert.equal(indexSource.includes('createResolveAuth'), true);
  assert.equal(indexSource.includes('createAuthMiddleware'), true);

  const routes = [...indexSource.matchAll(/app\.(get|post|patch|put|delete)\('([^']+)',\s*([^\n]*)/g)]
    .map((match) => ({ method: match[1], route: match[2], rest: match[3] }));

  assert.ok(routes.length > 20);
  for (const route of routes) {
    if (route.route.startsWith('/api/admin/')) {
      assert.match(
        route.rest,
        /^verifyToken,\s*verifyRole\(\['admin'\]\)/,
        `${route.method.toUpperCase()} ${route.route} must require an admin`
      );
    }
    if (route.route.startsWith('/api/manager/')) {
      assert.match(
        route.rest,
        /^verifyToken,\s*verifyRole\(\['manager'\]\)/,
        `${route.method.toUpperCase()} ${route.route} must require a manager`
      );
    }
  }

  for (const [method, route] of [
    ['post', '/api/bookings'],
    ['patch', '/api/bookings/:id/cancel'],
    ['post', '/api/bookings/:id/pay'],
    ['get', '/api/customer/overview'],
  ]) {
    const matched = routes.find((item) => item.method === method && item.route === route);
    assert.ok(matched, `${method.toUpperCase()} ${route} should exist`);
    assert.match(matched.rest, /^verifyToken,\s*verifyRole\(\['customer'\]\)/);
  }

  for (const [method, route] of [
    ['get', '/api/bookings'],
    ['get', '/api/bookings/:id'],
    ['get', '/api/transactions'],
    ['patch', '/api/profile'],
    ['post', '/api/upload'],
  ]) {
    const matched = routes.find((item) => item.method === method && item.route === route);
    assert.ok(matched, `${method.toUpperCase()} ${route} should exist`);
    assert.match(matched.rest, /^verifyToken\b/);
  }
});
