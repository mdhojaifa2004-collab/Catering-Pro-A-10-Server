import { importJWK, jwtVerify } from 'jose';
import { isLoopbackOrigin, resolveFrontendOrigin } from './deployment-config.js';

export const ROLE_VALUES = Object.freeze(['customer', 'manager', 'admin']);

export const UNAUTHORIZED_ERROR = Object.freeze({ status: 401, message: 'Unauthorized access' });
export const EXPIRED_SESSION_ERROR = Object.freeze({
  status: 401,
  message: 'Session expired. Please sign in again.',
});
export const INVALID_SESSION_ERROR = Object.freeze({
  status: 401,
  message: 'Session expired or invalid. Please sign in again.',
});
export const PENDING_MANAGER_ERROR = Object.freeze({
  status: 403,
  message: 'Your manager account is pending admin approval',
});
export const DEACTIVATED_ACCOUNT_ERROR = Object.freeze({
  status: 403,
  message: 'Your account has been deactivated. Please contact support.',
});
export const INACTIVE_ACCOUNT_ERROR = Object.freeze({
  status: 403,
  message: 'Account is pending approval or deactivated',
});

export const ALLOWED_JWT_ALGORITHMS = Object.freeze(['EdDSA', 'ES256', 'ES512', 'RS256', 'PS256']);
const EC_CURVE_ALGORITHMS = Object.freeze({ 'P-256': 'ES256', 'P-521': 'ES512' });
const ALGORITHM_KEY_TYPES = Object.freeze({
  EdDSA: 'OKP',
  ES256: 'EC',
  ES512: 'EC',
  RS256: 'RSA',
  PS256: 'RSA',
});
const REQUIRED_JWT_CLAIMS = Object.freeze(['sub', 'exp', 'iss', 'aud']);

const SESSION_COOKIE_NAMES = Object.freeze([
  '__Secure-better-auth.session_token',
  'better-auth.session_token',
]);

export const normalizeAccountRole = (value) =>
  (ROLE_VALUES.includes(value) ? value : 'customer');

export const resolveRoleForAccount = (authUser, appUser) => {
  const authRole = ROLE_VALUES.includes(authUser?.role) ? authUser.role : null;
  const appRole = ROLE_VALUES.includes(appUser?.role) ? appUser.role : null;
  if (authRole && appRole && authRole !== appRole) {
    console.warn(
      `[auth] Role mismatch for ${authUser?.email || appUser?.email}: user.role=${authRole}, users.role=${appRole}`
    );
  }
  return authRole || appRole || 'customer';
};

export const resolveStatusForAccount = (authUser, appUser) => {
  const authStatus = authUser?.status;
  const appStatus = appUser?.status;
  if (['pending', 'inactive'].includes(authStatus)) return authStatus;
  if (['pending', 'inactive'].includes(appStatus)) return appStatus;
  return 'active';
};

export function parseBearerToken(value) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  const match = /^Bearer[ \t]+(\S+)$/i.exec(trimmed);
  return match ? match[1] : null;
}

export function parseCookies(cookieHeader) {
  if (typeof cookieHeader !== 'string' || !cookieHeader) return {};
  const cookies = {};
  for (const part of cookieHeader.split(';')) {
    const index = part.indexOf('=');
    if (index <= 0) continue;
    const name = part.slice(0, index).trim();
    if (!name || name in cookies) continue;
    const rawValue = part.slice(index + 1).trim();
    try {
      cookies[name] = decodeURIComponent(rawValue);
    } catch {
      // Ignore malformed percent-encoding instead of throwing during auth.
    }
  }
  return cookies;
}

export function readSessionCookie(cookieHeader) {
  const cookies = parseCookies(cookieHeader);
  for (const name of SESSION_COOKIE_NAMES) {
    const value = cookies[name];
    if (typeof value === 'string' && value.trim()) return value.trim();
  }
  return null;
}

/**
 * Resolves token candidates from headers. A malformed Authorization header is
 * rejected outright instead of silently falling back to a cookie.
 */
export function extractRequestTokenCandidates(authorizationHeader, cookieHeader) {
  const hasAuthorizationHeader =
    typeof authorizationHeader === 'string' && authorizationHeader.trim().length > 0;

  if (hasAuthorizationHeader) {
    const token = parseBearerToken(authorizationHeader);
    if (!token) return { tokens: [], source: null, error: UNAUTHORIZED_ERROR };
    return { tokens: [token], source: 'bearer', error: null };
  }

  const cookieToken = readSessionCookie(cookieHeader);
  if (!cookieToken) return { tokens: [], source: null, error: null };

  const candidates = [cookieToken];
  const signatureSeparator = cookieToken.indexOf('.');
  if (signatureSeparator > 0) {
    const unsignedToken = cookieToken.slice(0, signatureSeparator);
    if (unsignedToken && !candidates.includes(unsignedToken)) candidates.push(unsignedToken);
  }
  return { tokens: candidates, source: 'cookie', error: null };
}

export function isSessionActive(session, now = new Date()) {
  if (!session || !session.expiresAt) return false;
  const expiresAt = session.expiresAt instanceof Date
    ? session.expiresAt
    : new Date(session.expiresAt);
  const nowDate = now instanceof Date ? now : new Date(now);
  if (Number.isNaN(expiresAt.getTime()) || Number.isNaN(nowDate.getTime())) return false;
  return expiresAt.getTime() > nowDate.getTime();
}

function parsePublicJwk(key) {
  if (!key || typeof key.publicKey !== 'string') return null;
  try {
    const jwk = JSON.parse(key.publicKey);
    return jwk && typeof jwk === 'object' && !Array.isArray(jwk) ? jwk : null;
  } catch {
    return null;
  }
}

export function getJwkAlgorithm(key) {
  const jwk = parsePublicJwk(key);
  if (!jwk) return null;

  let alg = typeof key.alg === 'string' && key.alg.trim() ? key.alg.trim() : null;
  if (!alg) {
    if (jwk.kty === 'RSA') alg = 'RS256';
    else if (jwk.kty === 'EC') alg = EC_CURVE_ALGORITHMS[jwk.crv] || null;
    else if (jwk.kty === 'OKP' && jwk.crv === 'Ed25519') alg = 'EdDSA';
  }

  if (!alg || !ALLOWED_JWT_ALGORITHMS.includes(alg)) return null;
  if (ALGORITHM_KEY_TYPES[alg] !== jwk.kty) return null;
  if (alg === 'ES256' && jwk.crv !== 'P-256') return null;
  if (alg === 'ES512' && jwk.crv !== 'P-521') return null;
  if (alg === 'EdDSA' && jwk.crv !== 'Ed25519') return null;
  return alg;
}

export function createJwksLookup(jwksCollection, toObjectId) {
  return async (kid) => {
    if (typeof kid !== 'string' || !kid) return null;
    const objectId = typeof toObjectId === 'function' ? toObjectId(kid) : null;
    if (objectId) {
      const keyByObjectId = await jwksCollection.findOne({ _id: objectId });
      if (keyByObjectId) return keyByObjectId;
    }
    return jwksCollection.findOne({ _id: kid });
  };
}

export async function verifyBetterAuthJwt(token, { findJwk, issuer, audience }) {
  try {
    if (typeof token !== 'string' || !issuer || !audience) return null;
    const parts = token.split('.');
    if (parts.length !== 3) return null;

    let header;
    try {
      header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    } catch {
      return null;
    }
    if (
      !header ||
      typeof header !== 'object' ||
      Array.isArray(header) ||
      typeof header.kid !== 'string' ||
      !header.kid
    ) {
      return null;
    }

    const key = await findJwk(header.kid);
    if (!key) return null;

    const publicKey = parsePublicJwk(key);
    const alg = getJwkAlgorithm(key);
    if (!publicKey || !alg) return null;

    const cryptoKey = await importJWK(publicKey, alg);
    const { payload } = await jwtVerify(token, cryptoKey, {
      issuer,
      audience,
      algorithms: [alg],
      requiredClaims: REQUIRED_JWT_CLAIMS,
    });
    if (typeof payload.sub !== 'string' || !payload.sub) return null;
    return payload;
  } catch {
    return null;
  }
}

/**
 * Production verification requires an exact https, non-loopback frontend
 * origin so issuer/audience checks cannot silently fall back to localhost.
 */
export function resolveJwtVerificationConfig(env = process.env, resolveOrigin = resolveFrontendOrigin) {
  let origin;
  try {
    origin = resolveOrigin(env);
  } catch {
    return null;
  }
  if (!origin) return null;

  if (env?.NODE_ENV === 'production') {
    try {
      if (new URL(origin).protocol !== 'https:' || isLoopbackOrigin(origin)) return null;
    } catch {
      return null;
    }
  }

  return { issuer: origin, audience: origin };
}

function accountStatusError(status, generic = false) {
  if (generic) return INACTIVE_ACCOUNT_ERROR;
  if (status === 'pending') return PENDING_MANAGER_ERROR;
  return DEACTIVATED_ACCOUNT_ERROR;
}

function serializeResolvedUser({ authUser, appUser, id, role, status }) {
  const resolvedId = id ?? authUser?._id ?? appUser?._id;
  return {
    id: resolvedId ? String(resolvedId) : '',
    email: authUser?.email || appUser?.email || '',
    name: authUser?.name || appUser?.name || authUser?.email || appUser?.email || '',
    role,
    status,
    authRole: authUser?.role || null,
    appRole: appUser?.role || null,
    appUserId: appUser?._id?.toString() || null,
    businessName: authUser?.businessName || appUser?.businessName || '',
    phone: authUser?.phone || appUser?.phone || '',
    image: authUser?.image || appUser?.image || '',
  };
}

export function createResolveAuth({
  authSessionsCollection,
  authUsersCollection,
  jwksCollection,
  findAppUserByEmail,
  toObjectId,
  getJwtVerificationConfig = () => resolveJwtVerificationConfig(process.env),
  now = () => new Date(),
}) {
  const findJwk = createJwksLookup(jwksCollection, toObjectId);

  return async function resolveAuth(req) {
    const headers = req?.headers || {};
    const tokenInfo = extractRequestTokenCandidates(headers.authorization, headers.cookie);
    if (tokenInfo.error) return { error: tokenInfo.error };
    if (tokenInfo.tokens.length === 0) return { error: UNAUTHORIZED_ERROR };

    // 1) Verify a real Better Auth session stored in MongoDB.
    let session = null;
    for (const candidate of tokenInfo.tokens) {
      session = await authSessionsCollection.findOne({ token: candidate });
      if (session) break;
    }

    if (session) {
      if (!isSessionActive(session, now())) {
        return { error: EXPIRED_SESSION_ERROR };
      }
      const authUser = await authUsersCollection.findOne({ _id: session.userId });
      if (!authUser) return { error: UNAUTHORIZED_ERROR };
      const appUser = await findAppUserByEmail(authUser.email);
      const role = resolveRoleForAccount(authUser, appUser);
      const status = resolveStatusForAccount(authUser, appUser);
      if (status !== 'active') return { error: accountStatusError(status) };
      return {
        session,
        user: serializeResolvedUser({ authUser, appUser, id: session.userId, role, status }),
      };
    }

    // 2) Verify a Better Auth JWT via JWKS. There is intentionally no
    // shared-secret fallback; stateless tokens must be issuer/audience checked.
    const primaryToken = tokenInfo.tokens[0];
    if (primaryToken.split('.').length === 3) {
      const config = getJwtVerificationConfig();
      if (config) {
        const payload = await verifyBetterAuthJwt(primaryToken, {
          findJwk,
          issuer: config.issuer,
          audience: config.audience,
        });
        if (payload) {
          const authUserObjectId = typeof toObjectId === 'function'
            ? toObjectId(payload.sub)
            : null;
          const authUser = authUserObjectId
            ? await authUsersCollection.findOne({ _id: authUserObjectId })
            : null;
          if (!authUser) return { error: INVALID_SESSION_ERROR };
          const appUser = await findAppUserByEmail(authUser.email);
          const role = resolveRoleForAccount(authUser, appUser);
          const status = resolveStatusForAccount(authUser, appUser);
          if (status !== 'active') return { error: accountStatusError(status, true) };
          return {
            session: null,
            user: serializeResolvedUser({
              authUser,
              appUser,
              id: authUser._id.toString(),
              role,
              status,
            }),
          };
        }
      }
    }

    return { error: INVALID_SESSION_ERROR };
  };
}

export function createAuthMiddleware({
  resolveAuth,
  onVerifyError = (error) => console.error('verifyToken error:', error),
  onOptionalAuthError = (error) =>
    console.warn('optionalAuth skipped invalid session:', error?.message || error),
}) {
  const verifyToken = async (req, res, next) => {
    try {
      const result = await resolveAuth(req);
      if (result.error) {
        return res.status(result.error.status).send({ message: result.error.message });
      }
      req.user = result.user;
      req.authSession = result.session;
      return next();
    } catch (error) {
      onVerifyError(error);
      return res.status(401).send({ message: 'Unauthorized access' });
    }
  };

  const optionalAuth = async (req, res, next) => {
    try {
      const result = await resolveAuth(req);
      if (!result.error) {
        req.user = result.user;
        req.authSession = result.session;
      }
    } catch (error) {
      onOptionalAuthError(error);
    }
    return next();
  };

  const verifyRole = (roles) => {
    return (req, res, next) => {
      if (!Array.isArray(roles) || !req.user || !roles.includes(req.user.role)) {
        return res.status(403).send({ message: 'Forbidden: You do not have permission' });
      }
      return next();
    };
  };

  return { verifyToken, optionalAuth, verifyRole };
}
