import dns from "node:dns";
dns.setServers(["8.8.8.8", "8.8.4.4"]);

import dotenv from "dotenv";
dotenv.config();

const trimTrailingSlash = (value) => String(value || "").replace(/\/+$/, "");
const toOrigin = (value) => {
  try {
    return new URL(value).origin;
  } catch {
    throw new Error(`Invalid URL configured for API test: ${value}`);
  }
};

// Defaults stay local so the script never targets production accidentally.
const API_BASE = trimTrailingSlash(process.env.API_TEST_API_URL || "http://localhost:5000");
const AUTH_BASE = trimTrailingSlash(process.env.API_TEST_AUTH_URL || "http://localhost:3000");
// Better Auth validates the Origin header against its baseURL/trustedOrigins.
const FRONTEND_ORIGIN = toOrigin(
  process.env.API_TEST_FRONTEND_ORIGIN || process.env.FRONTEND_URL || AUTH_BASE
);

const CREDENTIALS = {
  customer: {
    email: process.env.API_TEST_CUSTOMER_EMAIL || "customer@caterpro.test",
    password: process.env.API_TEST_CUSTOMER_PASSWORD || "",
  },
  manager: {
    email: process.env.API_TEST_MANAGER_EMAIL || "manager@caterpro.test",
    password: process.env.API_TEST_MANAGER_PASSWORD || "",
  },
  admin: {
    email: process.env.API_TEST_ADMIN_EMAIL || "admin@caterpro.test",
    password: process.env.API_TEST_ADMIN_PASSWORD || "",
  },
};

const missingCredentials = Object.entries(CREDENTIALS)
  .filter(([, credentials]) => !credentials.email || !credentials.password)
  .map(([role]) => role);

if (missingCredentials.length > 0) {
  console.error(
    `Missing Better Auth test credentials for: ${missingCredentials.join(", ")}. ` +
      "Set API_TEST_CUSTOMER_PASSWORD, API_TEST_MANAGER_PASSWORD and API_TEST_ADMIN_PASSWORD " +
      "(optionally API_TEST_*_EMAIL) in the environment."
  );
  process.exit(1);
}

function getSetCookies(headers) {
  if (typeof headers.getSetCookie === "function") return headers.getSetCookie();
  const single = headers.get("set-cookie");
  return single ? [single] : [];
}

function parseCookiePairs(cookieHeader) {
  const cookies = new Map();
  for (const part of String(cookieHeader || "").split(";")) {
    const index = part.indexOf("=");
    if (index <= 0) continue;
    cookies.set(part.slice(0, index).trim(), part.slice(index + 1).trim());
  }
  return cookies;
}

function mergeResponseCookies(cookieHeader, headers) {
  const cookies = parseCookiePairs(cookieHeader);
  for (const rawCookie of getSetCookies(headers)) {
    const pair = rawCookie.split(";")[0];
    const index = pair.indexOf("=");
    if (index <= 0) continue;
    cookies.set(pair.slice(0, index).trim(), pair.slice(index + 1).trim());
  }
  return [...cookies].map(([name, value]) => `${name}=${value}`).join("; ");
}

async function betterAuthSignIn(role) {
  const { email, password } = CREDENTIALS[role];
  const signInRes = await fetch(`${AUTH_BASE}/api/auth/sign-in/email`, {
    method: "POST",
    headers: {
      accept: "application/json",
      "content-type": "application/json",
      origin: FRONTEND_ORIGIN,
    },
    body: JSON.stringify({ email, password, rememberMe: true }),
  });
  const signInData = await signInRes.json().catch(() => null);
  if (!signInRes.ok || !signInData?.token) {
    throw new Error(`Better Auth sign-in failed for ${role} (HTTP ${signInRes.status})`);
  }

  let cookie = mergeResponseCookies("", signInRes.headers);
  if (!cookie) {
    throw new Error(`Better Auth sign-in returned no session cookie for ${role}`);
  }

  const sessionRes = await fetch(`${AUTH_BASE}/api/auth/get-session`, {
    headers: { accept: "application/json", cookie, origin: FRONTEND_ORIGIN },
  });
  const sessionData = await sessionRes.json().catch(() => null);
  if (!sessionRes.ok || !sessionData?.session || !sessionData?.user) {
    throw new Error(`Better Auth get-session failed for ${role} (HTTP ${sessionRes.status})`);
  }
  cookie = mergeResponseCookies(cookie, sessionRes.headers);

  let jwt = sessionRes.headers.get("set-auth-jwt");
  if (!jwt) {
    const tokenRes = await fetch(`${AUTH_BASE}/api/auth/token`, {
      headers: { accept: "application/json", cookie, origin: FRONTEND_ORIGIN },
    });
    const tokenData = await tokenRes.json().catch(() => null);
    if (!tokenRes.ok || !tokenData?.token) {
      throw new Error(`Better Auth token endpoint failed for ${role} (HTTP ${tokenRes.status})`);
    }
    jwt = tokenData.token;
  }
  if (typeof jwt !== "string" || jwt.split(".").length !== 3) {
    throw new Error(`Better Auth did not provide a JWT for ${role}`);
  }

  // Keep credentials out of logs: only return reusable auth material in memory.
  return { role, sessionToken: signInData.token, cookie, jwt };
}

const results = [];
let failures = 0;

async function fetchWithRateLimitRetry(name, path, options) {
  const maxAttempts = 3;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    const res = await fetch(API_BASE + path, options);
    if (res.status !== 429 || attempt === maxAttempts) return res;
    await res.text().catch(() => "");
    const retryAfter = Number(res.headers.get("retry-after"));
    const waitMs = Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter * 1000 : 61000;
    console.warn(
      `Rate limited on ${name}; waiting ${Math.ceil(waitMs / 1000)}s before retry ${attempt + 1}/${maxAttempts}.`
    );
    await new Promise((resolve) => setTimeout(resolve, waitMs));
  }
}

/**
 * mode: "session" (Better Auth session token as Bearer), "jwt" (Better Auth JWT
 * as Bearer), or "cookie" (Better Auth signed session cookie).
 */
async function call(name, method, path, auth, body, mode = "session", expectedStatus = null) {
  const headers = { "content-type": "application/json", origin: FRONTEND_ORIGIN };
  if (auth) {
    if (mode === "cookie") {
      headers.cookie = auth.cookie;
    } else {
      headers.authorization = `Bearer ${mode === "jwt" ? auth.jwt : auth.sessionToken}`;
    }
  }

  const res = await fetchWithRateLimitRetry(name, path, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  let data;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  const passed = expectedStatus === null ? null : res.status === expectedStatus;
  if (passed === false) failures += 1;
  const summary = JSON.stringify(data)?.slice(0, 200) ?? "(non-JSON)";
  results.push({ name, status: res.status, expected: expectedStatus, passed, summary });
  return data;
}

console.log("=== 0. Better Auth sign-in ===");
const CT = await betterAuthSignIn("customer");
const MT = await betterAuthSignIn("manager");
const AT = await betterAuthSignIn("admin");
console.log("Signed in via Better Auth for customer, manager and admin (Bearer session, Bearer JWT, cookie ready).");

console.log("\n=== 1. Public package listing ===");
const packagesResponse = await call(
  "GET /api/packages (no auth)",
  "GET",
  "/api/packages",
  null,
  undefined,
  "session",
  200
);
const pkg =
  process.env.API_TEST_PACKAGE_ID ||
  packagesResponse?.packages?.find((item) => item.status === "published")?.id;
const bookingGuestCount = 5;

console.log("\n=== 2. Admin overview and role denial ===");
await call("GET /api/admin/overview (admin Bearer JWT)", "GET", "/api/admin/overview", AT, undefined, "jwt", 200);
await call("GET /api/admin/overview (customer cookie -> expect 403)", "GET", "/api/admin/overview", CT, undefined, "cookie", 403);

console.log("\n=== 3. Customer overview auth modes and unauthenticated denial ===");
await call("GET /api/customer/overview (customer cookie)", "GET", "/api/customer/overview", CT, undefined, "cookie", 200);
await call("GET /api/customer/overview (customer Bearer session)", "GET", "/api/customer/overview", CT, undefined, "session", 200);
await call("GET /api/customer/overview (customer Bearer JWT)", "GET", "/api/customer/overview", CT, undefined, "jwt", 200);
await call("GET /api/customer/overview (no token -> expect 401)", "GET", "/api/customer/overview", null, undefined, "session", 401);

console.log("\n=== 4. Manager overview and role denial ===");
const managerOverview = await call(
  "GET /api/manager/overview (manager Bearer session)",
  "GET",
  "/api/manager/overview",
  MT,
  undefined,
  "session",
  200
);
await call("GET /api/manager/overview (customer Bearer JWT -> expect 403)", "GET", "/api/manager/overview", CT, undefined, "jwt", 403);

console.log("\n=== 5. Create booking ===");
const bookingResponse = pkg
  ? await call(
      "POST /api/bookings (customer Bearer session)",
      "POST",
      "/api/bookings",
      CT,
      { packageId: pkg, guestCount: bookingGuestCount },
      "session",
      201
    )
  : (console.warn("No published package found; skipping booking creation."), null);
const booking = bookingResponse?.booking ?? bookingResponse;
const bookingId = booking?._id ?? booking?.id ?? bookingResponse?._id ?? bookingResponse?.insertedId;
console.log("BOOKING ID:", bookingId ?? "none");
console.log("Response keys:", bookingResponse ? Object.keys(bookingResponse).join(",") : "none");

if (bookingId) {
  const managerId = managerOverview?.currentManager?.id || "";
  const assignedManagerId = String(booking?.managerId || bookingResponse?.managerId || "");
  const managerOwnsBooking = Boolean(managerId && assignedManagerId && managerId === assignedManagerId);
  console.log("Manager owns temporary booking:", managerOwnsBooking);

  console.log("\n=== 6. Booking reads ===");
  await call(
    "GET /api/bookings/" + bookingId + " (customer)",
    "GET",
    "/api/bookings/" + bookingId,
    CT,
    undefined,
    "session",
    200
  );
  await call(
    "GET /api/bookings/" + bookingId + " (manager " + (managerOwnsBooking ? "owner" : "not owner") + ")",
    "GET",
    "/api/bookings/" + bookingId,
    MT,
    undefined,
    "session",
    managerOwnsBooking ? 200 : 403
  );

  console.log("\n=== 7. Manager decision (valid confirm) ===");
  await call(
    "POST decision=confirmed (manager)",
    "POST",
    "/api/manager/bookings/" + bookingId + "/decision",
    MT,
    { decision: "confirmed" },
    "session",
    managerOwnsBooking ? 200 : 403
  );
  await call(
    "POST decision=confirmed again (idempotency check)",
    "POST",
    "/api/manager/bookings/" + bookingId + "/decision",
    MT,
    { decision: "confirmed" },
    "session",
    managerOwnsBooking ? 400 : 403
  );

  console.log("\n=== 8. Invalid decision (should reject 400) ===");
  await call(
    "POST decision=banana (manager)",
    "POST",
    "/api/manager/bookings/" + bookingId + "/decision",
    MT,
    { decision: "banana" },
    "session",
    400
  );
  await call(
    "POST decision=banana (customer -> expect 403)",
    "POST",
    "/api/manager/bookings/" + bookingId + "/decision",
    CT,
    { decision: "confirmed" },
    "session",
    403
  );
}

console.log("\n=== 9. Malformed ObjectId (expect 400 not 500) ===");
await call(
  "POST /api/bookings bad id",
  "POST",
  "/api/bookings",
  CT,
  { packageId: "not-an-objectid", guestCount: 5 },
  "session",
  400
);
await call(
  "POST decision bad id",
  "POST",
  "/api/manager/bookings/invalidid/decision",
  MT,
  { decision: "confirmed" },
  "session",
  400
);

console.log("\n=== 10. No auth (expect 401) ===");
await call(
  "POST /api/bookings no token",
  "POST",
  "/api/bookings",
  null,
  { packageId: pkg, guestCount: 5 },
  "session",
  401
);

console.log("\n\n================ RESULTS ================");
for (const r of results) {
  const expected = r.expected === null ? "" : ` expected=${r.expected} ${r.passed ? "PASS" : "FAIL"}`;
  console.log(`[${r.status}]${expected} ${r.name}`);
  console.log(`        ${r.summary}\n`);
}

if (failures > 0) {
  console.error(`${failures} API test expectation(s) failed.`);
  process.exit(1);
}
console.log(`All ${results.length} API test expectations passed.`);
