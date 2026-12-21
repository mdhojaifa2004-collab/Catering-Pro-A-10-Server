import dns from "node:dns";
dns.setServers(["8.8.8.8", "8.8.4.4"]);

const B = "http://localhost:5000";
const jwt = (await import("jsonwebtoken")).default;
process.env.BETTER_AUTH_SECRET;
const dotenv = (await import("dotenv")).default; dotenv.config(); const SECRET = process.env.BETTER_AUTH_SECRET;
const sign = (email, id) => jwt.sign({ email, id }, SECRET, { expiresIn: "1h" });

const CT = sign("customer@caterpro.test", "testcust1");
const MT = sign("manager@caterpro.test", "testmgr1");
const AT = sign("admin@caterpro.test", "testadmin1");
const pkg = "6b27d189c05a2ffd16e2c30d";
const results = [];

async function call(name, method, path, token, body) {
  const headers = { "content-type": "application/json", origin: "http://localhost:5000" };
  if (token) headers.authorization = `Bearer ${token}`;
  const res = await fetch(B + path, { method, headers, body: body ? JSON.stringify(body) : undefined });
  let data;
  try { data = await res.json(); } catch { data = null; }
  const summary = JSON.stringify(data)?.slice(0, 200) ?? "(non-JSON)";
  results.push({ name, status: res.status, summary });
  return data;
}

console.log("=== 1. Public package listing ===");
await call("GET /api/packages (no auth)", "GET", "/api/packages", null);

console.log("\n=== 2. Admin overview ===");
await call("GET /api/admin/overview (admin)", "GET", "/api/admin/overview", AT);
await call("GET /api/admin/overview (customer -> expect 403)", "GET", "/api/admin/overview", CT);

console.log("\n=== 3. Customer overview ===");
await call("GET /api/customer/overview (customer)", "GET", "/api/customer/overview", CT);
await call("GET /api/customer/overview (no token -> expect 401)", "GET", "/api/customer/overview", null);

console.log("\n=== 4. Manager overview ===");
await call("GET /api/manager/overview (manager)", "GET", "/api/manager/overview", MT);
await call("GET /api/manager/overview (customer -> expect 403)", "GET", "/api/manager/overview", CT);

console.log("\n=== 5. Create booking ===");
const bk = await call("POST /api/bookings (customer)", "POST", "/api/bookings", CT, { packageId: pkg, guestCount: 5 });
const bookingId = bk?._id ?? bk?.insertedId;
console.log("BOOKING ID:", bookingId);
console.log("Response keys:", bk ? Object.keys(bk).join(",") : "none");

if (bookingId) {
  console.log("\n=== 6. Booking reads ===");
  await call("GET /api/bookings/" + bookingId + " (customer)", "GET", "/api/bookings/" + bookingId, CT);
  await call("GET /api/bookings/" + bookingId + " (manager)", "GET", "/api/bookings/" + bookingId, MT);

  console.log("\n=== 7. Manager decision (valid confirm) ===");
  await call("POST decision=confirmed (manager)", "POST", "/api/manager/bookings/" + bookingId + "/decision", MT, { decision: "confirmed" });
  await call("POST decision=confirmed again (idempotency check)", "POST", "/api/manager/bookings/" + bookingId + "/decision", MT, { decision: "confirmed" });

  console.log("\n=== 8. Invalid decision (should reject 400) ===");
  await call("POST decision=banana (manager)", "POST", "/api/manager/bookings/" + bookingId + "/decision", MT, { decision: "banana" });
  await call("POST decision=banana (customer -> 403)", "POST", "/api/manager/bookings/" + bookingId + "/decision", CT, { decision: "confirmed" });

  console.log("\n=== 9. Malformed ObjectId (expect 400 not 500) ===");
  await call("POST /api/bookings bad id", "POST", "/api/bookings", CT, { packageId: "not-an-objectid", guestCount: 5 });
  await call("POST decision bad id", "POST", "/api/manager/bookings/invalidid/decision", MT, { decision: "confirmed" });

  console.log("\n=== 10. No auth (expect 401) ===");
  await call("POST /api/bookings no token", "POST", "/api/bookings", null, { packageId: pkg, guestCount: 5 });
}

console.log("\n\n================ RESULTS ================");
for (const r of results) {
  console.log(`[${r.status}] ${r.name}`);
  console.log(`        ${r.summary}\n`);
}
