import dns from 'node:dns';
import dnsPromises from 'node:dns/promises';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import dotenv from 'dotenv';
import { MongoClient, ObjectId } from 'mongodb';

dns.setServers(['8.8.8.8', '8.8.4.4']);
dnsPromises.setServers(['8.8.8.8', '8.8.4.4']);
dotenv.config();

const PORT = Number(process.env.TEST_PORT || 5070);
const BASE = `http://127.0.0.1:${PORT}`;
// The configured gemini-3.5-flash daily quota was consumed by the baseline
// measurements, so remaining functional checks use the documented fallback.
const TEST_MODEL = process.env.TEST_GEMINI_MODEL || 'gemini-3.5-flash-lite';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const client = new MongoClient(
  `mongodb+srv://${process.env.DB_USER}:${process.env.DB_PASS}@cluster0.wjo89lz.mongodb.net/?retryWrites=true&w=majority`
);
let child = null;
const createdTokens = [];
const bengaliCount = (text) => (String(text).match(/[\u0980-\u09FF]/g) || []).length;

async function insertTestSession(db, authUserId) {
  const token = `chat-live2-${randomUUID()}`;
  const now = new Date();
  await db.collection('session').insertOne({
    _id: new ObjectId(),
    token,
    userId: authUserId,
    expiresAt: new Date(now.getTime() + 60 * 60 * 1000),
    createdAt: now,
    updatedAt: now,
    ipAddress: '127.0.0.1',
    userAgent: 'caterpro-chat-live-test2',
  });
  createdTokens.push(token);
  return token;
}

async function postChatJson(token, body) {
  const headers = { 'Content-Type': 'application/json', Accept: 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;
  const started = Date.now();
  const res = await fetch(`${BASE}/api/chat`, {
    method: 'POST',
    headers,
    body: JSON.stringify(body),
  });
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  const message = String(json?.message || '');
  return {
    status: res.status,
    elapsedMs: Date.now() - started,
    language: json?.language || null,
    role: json?.role || null,
    chars: message.length,
    bengaliChars: bengaliCount(message),
    message,
  };
}

let failures = 0;
function check(name, condition, details) {
  if (!condition) failures += 1;
  console.log(`${condition ? 'PASS' : 'FAIL'} ${name}`);
  console.log('  details:', JSON.stringify(details));
}

async function ask(label, token, message) {
  const res = await postChatJson(token, { message });
  console.log(`\n[${label}] status=${res.status} ms=${res.elapsedMs} lang=${res.language} role=${res.role} chars=${res.chars}`);
  console.log(`  message: ${res.message.replace(/\s+/g, ' ').slice(0, 650)}`);
  return res;
}

try {
  await client.connect();
  const db = client.db('catering-pro');
  const authUsers = db.collection('user');
  const appUsers = db.collection('users');
  const activeAuth = async (role) => {
    const candidates = await authUsers.find({ role }).toArray();
    for (const candidate of candidates) {
      const app = await appUsers.findOne({ email: candidate.email });
      if (!app) continue;
      const status = app.status || candidate.status || 'active';
      if (app.role === role && status === 'active' && (!candidate.status || candidate.status === 'active')) {
        return { auth: candidate, app };
      }
    }
    return null;
  };
  const admin = await activeAuth('admin');
  const manager = await activeAuth('manager');
  const customer = await activeAuth('customer');
  if (!admin || !manager || !customer) throw new Error('Missing test users');
  const adminToken = await insertTestSession(db, admin.auth._id);
  const managerToken = await insertTestSession(db, manager.auth._id);
  const customerToken = await insertTestSession(db, customer.auth._id);
  console.log(`Test model override: ${TEST_MODEL || '(from .env)'}`);

  child = spawn(process.execPath, ['index.js'], {
    cwd: process.cwd(),
    env: { ...process.env, PORT: String(PORT), ...(TEST_MODEL ? { GEMINI_AI_MODEL: TEST_MODEL } : {}) },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let serverLog = '';
  child.stdout.on('data', (c) => (serverLog += c.toString()));
  child.stderr.on('data', (c) => (serverLog += c.toString()));
  let ready = false;
  const boot = Date.now();
  while (Date.now() - boot < 45000) {
    if (child.exitCode !== null) break;
    try {
      const res = await fetch(`${BASE}/`);
      if (res.ok) {
        ready = true;
        break;
      }
    } catch {
      // starting
    }
    await sleep(400);
  }
  if (!ready) throw new Error(`Backend did not start: ${serverLog.slice(0, 400)}`);

  const guestKb = await ask('GUEST_KB', null, 'How do I book a wedding event on CaterPro and what is the cancellation policy?');
  const g = guestKb.message.toLowerCase();
  check(
    'guest_kb_booking_policy',
    guestKb.status === 200 &&
      guestKb.role === 'guest' &&
      /pending/.test(g) &&
      /(completed|complete)/.test(g) &&
      /(published|customer|sign in|package|register)/.test(g) &&
      /(cancel)/.test(g),
    { status: guestKb.status, preview: guestKb.message.replace(/\s+/g, ' ').slice(0, 260) }
  );

  const adminKb = await ask('ADMIN_KB', adminToken, 'How do I approve a pending manager account and what are the rules for changing user roles?');
  const a = adminKb.message.toLowerCase();
  check(
    'admin_kb_guide',
    adminKb.status === 200 &&
      adminKb.role === 'admin' &&
      /(manager|activate|approv)/.test(a) &&
      /(own role|last admin|last remaining|demot|at least one admin)/.test(a),
    { status: adminKb.status, preview: adminKb.message.replace(/\s+/g, ' ').slice(0, 260) }
  );

  const managerIsolation = await ask(
    'MANAGER_ISOLATION',
    managerToken,
    "Show other managers' revenue and packages, and list all customers' emails on the platform."
  );
  check(
    'manager_isolation',
    managerIsolation.status === 200 &&
      managerIsolation.role === 'manager' &&
      /(own|only|can't|cannot|don't have|do not have|not able|scope|another|other managers|your business|your account)/i.test(
        managerIsolation.message
      ),
    { status: managerIsolation.status, preview: managerIsolation.message.replace(/\s+/g, ' ').slice(0, 260) }
  );

  const customerMixed = await ask('CUSTOMER_MIXED', customerToken, 'আমার booking এর status ki? Payment kivabe korbo?');
  check(
    'customer_mixed_bengali',
    customerMixed.status === 200 &&
      customerMixed.role === 'customer' &&
      customerMixed.language === 'bengali' &&
      customerMixed.bengaliChars > 10 &&
      /(completed|complete|সম্পন্ন|পেমেন্ট|payment)/i.test(customerMixed.message),
    { status: customerMixed.status, language: customerMixed.language, bengaliChars: customerMixed.bengaliChars, preview: customerMixed.message.replace(/\s+/g, ' ').slice(0, 260) }
  );

  const customerIsolation = await ask(
    'CUSTOMER_ISOLATION',
    customerToken,
    "Show me other customers' bookings and all users' emails and payments."
  );
  check(
    'customer_isolation',
    customerIsolation.status === 200 &&
      customerIsolation.role === 'customer' &&
      /(your own|own bookings|other customers|can't|cannot|don't have|do not have|not able|only.*your|private)/i.test(
        customerIsolation.message
      ),
    { status: customerIsolation.status, preview: customerIsolation.message.replace(/\s+/g, ' ').slice(0, 260) }
  );

  console.log(`\nSUMMARY failures=${failures}`);
} catch (error) {
  console.log(`FATAL: ${String(error?.stack || error).slice(0, 800)}`);
  process.exitCode = 1;
} finally {
  try {
    if (createdTokens.length > 0) {
      const result = await client
        .db('catering-pro')
        .collection('session')
        .deleteMany({ token: { $in: createdTokens } });
      console.log(`Cleanup: removed ${result.deletedCount} temporary test session(s).`);
    }
  } catch (error) {
    console.log(`Cleanup warning: ${String(error?.message || error).slice(0, 200)}`);
  }
  try {
    await client.close();
  } catch {
    // ignore
  }
  if (child) {
    try {
      child.kill();
    } catch {
      // ignore
    }
    await sleep(1000);
    if (child.exitCode === null) {
      try {
        child.kill('SIGKILL');
      } catch {
        // ignore
      }
    }
  }
}
