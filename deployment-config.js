const LOCAL_HOSTNAMES = new Set(['localhost', '127.0.0.1', '::1', '[::1]', '0.0.0.0']);
const LOCAL_FRONTEND_ORIGIN = 'http://localhost:3000';
const LOCAL_BACKEND_ORIGIN = 'http://localhost:5000';

// Public, non-secret production defaults. Explicit environment variables and
// Vercel system variables take precedence; these prevent a deployed backend
// from silently advertising localhost when configuration is missing or stale.
export const DEFAULT_PRODUCTION_FRONTEND_ORIGIN = 'https://cater-pro-indol.vercel.app';
export const DEFAULT_PRODUCTION_BACKEND_ORIGIN = 'https://cater-pro-server-ten.vercel.app';

/** Validates an http(s) URL and strips trailing slashes from its path. */
export function normalizeHttpUrl(value) {
  const raw = typeof value === 'string' ? value.trim() : '';
  if (!raw) return null;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    if (parsed.username || parsed.password) return null;
    const pathname = parsed.pathname.replace(/\/+$/, '');
    return `${parsed.origin}${pathname === '/' ? '' : pathname}`;
  } catch {
    return null;
  }
}

/** Returns the canonical scheme + host + port origin for an http(s) URL. */
export function normalizeHttpOrigin(value) {
  const normalized = normalizeHttpUrl(value);
  if (!normalized) return null;
  return new URL(normalized).origin;
}

export function isLoopbackOrigin(value) {
  const origin = normalizeHttpOrigin(value);
  if (!origin) return false;
  const hostname = new URL(origin).hostname.toLowerCase();
  return LOCAL_HOSTNAMES.has(hostname);
}

function toHttpsOrigin(hostOrUrl) {
  const raw = typeof hostOrUrl === 'string' ? hostOrUrl.trim() : '';
  if (!raw) return null;
  const candidate = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
  const origin = normalizeHttpOrigin(candidate);
  return origin && origin.startsWith('https://') ? origin : null;
}

function isVercelDeployment(env) {
  return Boolean(env.VERCEL || env.VERCEL_ENV || env.VERCEL_URL || env.VERCEL_PROJECT_PRODUCTION_URL);
}

function parseOriginList(value) {
  if (!value) return [];
  return String(value)
    .split(',')
    .map((origin) => normalizeHttpOrigin(origin))
    .filter(Boolean);
}

/** Exact origins allowed to call this API with credentials (never a wildcard). */
export function resolveAllowedOrigins(env = process.env) {
  const configured = parseOriginList(env.CORS_ORIGINS);
  if (configured.length > 0) return [...new Set(configured)];

  const frontend = normalizeHttpOrigin(env.FRONTEND_URL);
  if (frontend) return [frontend];

  return ['http://localhost:3000', 'http://127.0.0.1:3000'];
}

/**
 * Canonical frontend origin used for Better Auth JWT issuer/audience checks and
 * payment redirects. Strips paths/trailing slashes so it matches Better Auth's
 * configured baseURL origin.
 */
export function resolveFrontendOrigin(env = process.env) {
  const configured = normalizeHttpOrigin(env.FRONTEND_URL);
  const onVercel = isVercelDeployment(env);

  if (configured && !(onVercel && isLoopbackOrigin(configured))) return configured;

  if (onVercel) {
    const fromCors = parseOriginList(env.CORS_ORIGINS).find((origin) => !isLoopbackOrigin(origin));
    if (fromCors) return fromCors;
    if (env.VERCEL_ENV === 'production') return DEFAULT_PRODUCTION_FRONTEND_ORIGIN;
  }

  if (configured) return configured;
  return LOCAL_FRONTEND_ORIGIN;
}

/**
 * Public origin for SSLCommerz callbacks. A stale localhost value on Vercel is
 * replaced by the deployment's https origin.
 */
export function resolveBackendOrigin(env = process.env) {
  const configured = normalizeHttpUrl(env.BACKEND_URL);
  const onVercel = isVercelDeployment(env);

  if (configured && !(onVercel && isLoopbackOrigin(configured))) return configured;

  if (onVercel) {
    const host =
      env.VERCEL_ENV === 'production'
        ? env.VERCEL_PROJECT_PRODUCTION_URL || env.VERCEL_URL
        : env.VERCEL_URL || env.VERCEL_BRANCH_URL || env.VERCEL_PROJECT_PRODUCTION_URL;
    const derived = toHttpsOrigin(host);
    if (derived) return derived;
    if (env.VERCEL_ENV === 'production') return DEFAULT_PRODUCTION_BACKEND_ORIGIN;
  }

  if (configured) return configured;
  return LOCAL_BACKEND_ORIGIN;
}
