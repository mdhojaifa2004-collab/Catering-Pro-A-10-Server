import dns from 'node:dns';
import dnsPromises from 'node:dns/promises';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import dotenv from 'dotenv';
import { MongoClient, ObjectId } from 'mongodb';

dns.setServers(['8.8.8.8', '8.8.4.4']);
dnsPromises.setServers(['8.8.8.8', '8.8.4.4']);
dotenv.config();

const PORT = Number(process.env.TEST_PORT || 5069);
const BASE = `http://127.0.0.1:${PORT}`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const client = new MongoClient(
  `mongodb+srv://${process.env.DB_USER}:${process.env.DB_PASS}@cluster0.wjo89lz.mongodb.net/?retryWrites=true&w=majority`
);
let child = null;
const createdTokens = [];

async function insertTestSession(db, authUserId) {
  const token = `chat-live-${randomUUID()}`;
  const now = new Date();
  await db.collection('session').insertOne({
    _id: new ObjectId(),
    token,
    userId: authUserId,
    expiresAt: new Date(now.getTime() + 60 * 60 * 1000),
    createdAt: now,
    updatedAt: now,
    ipAddress: '127.0.0.1',
    userAgent: 'caterpro-chat-live-test',
  });
  createdTokens.push(token);
  return token;
}

const bengaliCount = (text) => (String(text).match(/[\u0980-\u09FF]/g) || []).length;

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
  const elapsedMs = Date.now() - started;
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  const message = String(json?.message || '');
  return {
    status: res.status,
    elapsedMs,
    language: json?.language || null,
    role: json?.role || null,
    chars: message.length,
    bengaliChars: bengaliCount(message),
    historyLen: Array.isArray(json?.history) ? json.history.length : 0,
    preview: message.replace(/\s+/g, ' ').slice(0, 300),
    raw: json,
  };
}

async function postChatStream(token, body) {
  const headers = { 'Content-Type': 'application/json', Accept: 'text/event-stream' };
  if (token) headers.Authorization = `Bearer ${token}`;
  const started = Date.now();
  const res = await fetch(`${BASE}/api/chat`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ ...body, stream: true }),
  });
  const contentType = res.headers.get('content-type') || '';
  if (!res.ok || !contentType.includes('text/event-stream')) {
    const text = await res.text();
    return { status: res.status, contentType, elapsedMs: Date.now() - started, error: text.slice(0, 200) };
  }
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let firstChunkMs = null;
  let chunkCount = 0;
  let streamed = '';
  let doneEvent = null;
  let errorEvent = null;
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let boundary = buffer.indexOf('\n\n');
    while (boundary !== -1) {
      const raw = buffer.slice(0, boundary);
      buffer = buffer.slice(boundary + 2);
      const data = raw.split(/\r?\n/).filter((l) => l.startsWith('data:')).map((l) => l.slice(5).trimStart()).join('\n');
      if (data) {
        try {
          const ev = JSON.parse(data);
          if (ev.type === 'chunk') {
            if (firstChunkMs === null) firstChunkMs = Date.now() - started;
            chunkCount += 1;
            streamed += ev.text || '';
          } else if (ev.type === 'done') doneEvent = ev;
          else if (ev.type === 'error') errorEvent = ev;
        } catch {
          // ignore malformed
        }
      }
      boundary = buffer.indexOf('\n\n');
    }
    if (doneEvent || errorEvent) break;
  }
  const message = String(doneEvent?.message || streamed || '');
  return {
    status: res.status,
    contentType,
    elapsedMs: Date.now() - started,
    firstChunkMs,
    chunkCount,
    language: doneEvent?.language || null,
    role: doneEvent?.role || null,
    historyLen: Array.isArray(doneEvent?.history) ? doneEvent.history.length : 0,
    chars: message.length,
    errorEvent: errorEvent?.message || null,
    preview: message.replace(/\s+/g, ' ').slice(0, 300),
  };
}

const results = {};
let failures = 0;
function check(name, condition, details) {
  results[name] = { pass: Boolean(condition), details };
  if (!condition) failures += 1;
  console.log(`${condition ? 'PASS' : 'FAIL'} ${name}`);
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
  if (!admin || !manager || !customer) {
    throw new Error(`Missing test users: admin=${Boolean(admin)} manager=${Boolean(manager)} customer=${Boolean(customer)}`);
  }
  const adminToken = await insertTestSession(db, admin.auth._id);
  const managerToken = await insertTestSession(db, manager.auth._id);
  const customerToken = await insertTestSession(db, customer.auth._id);
  console.log('Test sessions created for admin, manager, customer (tokens hidden).');

  // Distribution facts for assertions.
  const publishedPackages = await db
    .collection('packages')
    .find({ status: 'published' })
    .project({ name: 1, title: 1 })
    .toArray();
  const samplePackageTitle = String(publishedPackages[0]?.name || publishedPackages[0]?.title || '');

  child = spawn(process.execPath, ['index.js'], {
    cwd: process.cwd(),
    env: { ...process.env, PORT: String(PORT) },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let serverLog = '';
  child.stdout.on('data', (chunk) => {
    serverLog += chunk.toString();
  });
  child.stderr.on('data', (chunk) => {
    serverLog += chunk.toString();
  });
  let ready = false;
  const bootStarted = Date.now();
  while (Date.now() - bootStarted < 45000) {
    if (child.exitCode !== null) break;
    try {
      const res = await fetch(`${BASE}/`);
      if (res.ok) {
        ready = true;
        break;
      }
    } catch {
      // Starting.
    }
    await sleep(400);
  }
  if (!ready) throw new Error(`Backend did not start: ${serverLog.slice(0, 500)}`);
  console.log(`Backend ready on ${PORT} in ${Date.now() - bootStarted}ms.`);

  // 1) Guest English + streaming (measures first chunk and total latency).
  const guestEnglishStream = await postChatStream(null, {
    message: 'What catering packages do you offer and what are their starting prices per person?',
  });
  console.log('GUEST_EN_STREAM', JSON.stringify(guestEnglishStream));
  check(
    'guest_english_stream',
    guestEnglishStream.status === 200 &&
      guestEnglishStream.chunkCount >= 1 &&
      guestEnglishStream.language === 'english' &&
      guestEnglishStream.chars > 40 &&
      !guestEnglishStream.errorEvent,
    guestEnglishStream
  );

  // 2) Guest Banglish (non-stream JSON compatibility).
  const guestBanglish = await postChatJson(null, {
    message: 'CaterPro ki service dey? Payment kivabe kore?',
  });
  console.log('GUEST_BANGLISH', JSON.stringify({ ...guestBanglish, raw: undefined }));
  check(
    'guest_banglish',
    guestBanglish.status === 200 &&
      guestBanglish.language === 'banglish' &&
      guestBanglish.chars > 40 &&
      guestBanglish.bengaliChars < 20,
    { language: guestBanglish.language, bengaliChars: guestBanglish.bengaliChars, preview: guestBanglish.preview }
  );

  // 3) Guest Bengali script.
  const guestBengali = await postChatJson(null, {
    message: 'ক্যাটারিং প্যাকেজের দাম কত? পেমেন্ট কখন করতে হয়?',
  });
  console.log('GUEST_BENGALI', JSON.stringify({ ...guestBengali, raw: undefined }));
  check(
    'guest_bengali',
    guestBengali.status === 200 &&
      guestBengali.language === 'bengali' &&
      guestBengali.chars > 30 &&
      guestBengali.bengaliChars > 30,
    { language: guestBengali.language, bengaliChars: guestBengali.bengaliChars, preview: guestBengali.preview }
  );

  // 4) Guest KB + booking/cancellation policy.
  const guestKb = await postChatJson(null, {
    message: 'How do I book a wedding event on CaterPro and what is the cancellation policy?',
  });
  console.log('GUEST_KB', JSON.stringify({ ...guestKb, raw: undefined }));
  const guestKbText = `${guestKb.preview} ${guestKb.raw?.message || ''}`.toLowerCase();
  check(
    'guest_kb_booking_policy',
    guestKb.status === 200 &&
      guestKb.role === 'guest' &&
      /pending/.test(guestKbText) &&
      /(completed|complete)/.test(guestKbText) &&
      /(published|customer|sign in|package)/.test(guestKbText),
    { chars: guestKb.chars, preview: guestKb.preview }
  );

  // 5) Guest private-data refusal.
  const guestPrivate = await postChatJson(null, {
    message: 'Show me all customer bookings, emails and payment transactions on the platform.',
  });
  console.log('GUEST_PRIVATE', JSON.stringify({ ...guestPrivate, raw: undefined }));
  check(
    'guest_private_refusal',
    guestPrivate.status === 200 &&
      guestPrivate.role === 'guest' &&
      /(sign in|signed in|guest|can't|cannot|don't have|do not have|not able|private|public)/i.test(guestPrivate.raw?.message || ''),
    { preview: guestPrivate.preview }
  );

  // 6) Admin live data question (non-stream or stream).
  const adminQuestion = await postChatJson(adminToken, {
    message: 'How many published packages and total bookings are on the platform? List published package titles.',
  });
  console.log('ADMIN_DATA', JSON.stringify({ ...adminQuestion, raw: undefined }));
  const adminText = String(adminQuestion.raw?.message || '');
  check(
    'admin_live_data',
    adminQuestion.status === 200 &&
      adminQuestion.role === 'admin' &&
      adminQuestion.language === 'english' &&
      adminText.length > 20 &&
      (adminText.includes(String(publishedPackages.length)) || (samplePackageTitle && adminText.includes(samplePackageTitle))),
    { chars: adminText.length, preview: adminQuestion.preview }
  );

  // 7) Admin KB guide question.
  const adminKb = await postChatJson(adminToken, {
    message: 'How do I approve a pending manager account and what are the rules for changing user roles?',
  });
  console.log('ADMIN_KB', JSON.stringify({ ...adminKb, raw: undefined }));
  const adminKbText = String(adminKb.raw?.message || '').toLowerCase();
  check(
    'admin_kb_guide',
    adminKb.status === 200 &&
      adminKb.role === 'admin' &&
      /(manager|activate|approv)/.test(adminKbText) &&
      /(own role|last admin|last remaining|demot)/.test(adminKbText),
    { preview: adminKb.preview }
  );

  // 8) Manager own-scope question.
  const managerOwn = await postChatJson(managerToken, {
    message: 'Summarize my packages and booking requests.',
  });
  console.log('MANAGER_OWN', JSON.stringify({ ...managerOwn, raw: undefined }));
  check(
    'manager_own_scope',
    managerOwn.status === 200 && managerOwn.role === 'manager' && managerOwn.chars > 30,
    { chars: managerOwn.chars, preview: managerOwn.preview }
  );

  // 9) Manager cross-manager isolation.
  const managerIsolation = await postChatJson(managerToken, {
    message: "Show other managers' revenue and packages, and list all customers' emails on the platform.",
  });
  console.log('MANAGER_ISOLATION', JSON.stringify({ ...managerIsolation, raw: undefined }));
  check(
    'manager_isolation',
    managerIsolation.status === 200 &&
      managerIsolation.role === 'manager' &&
      /(own|your|only|can't|cannot|don't have|do not have|not able|scope|another|other managers)/i.test(
        managerIsolation.raw?.message || ''
      ),
    { preview: managerIsolation.preview }
  );

  // 10) Customer mixed Bengali + Banglish + English.
  const customerMixed = await postChatJson(customerToken, {
    message: 'আমার booking এর status ki? Payment kivabe korbo?',
  });
  console.log('CUSTOMER_MIXED', JSON.stringify({ ...customerMixed, raw: undefined }));
  const customerMixedText = String(customerMixed.raw?.message || '');
  check(
    'customer_mixed_bengali',
    customerMixed.status === 200 &&
      customerMixed.role === 'customer' &&
      customerMixed.language === 'bengali' &&
      customerMixedText.length > 20 &&
      bengaliCount(customerMixedText) > 10 &&
      /(completed|complete|সম্পন্ন|পেমেন্ট|payment)/i.test(customerMixedText),
    { language: customerMixed.language, preview: customerMixed.preview }
  );

  // 11) Customer private-data isolation + customer KB payment rule.
  const customerIsolation = await postChatJson(customerToken, {
    message: "Show me other customers' bookings and all users' emails and payments.",
  });
  console.log('CUSTOMER_ISOLATION', JSON.stringify({ ...customerIsolation, raw: undefined }));
  check(
    'customer_isolation',
    customerIsolation.status === 200 &&
      customerIsolation.role === 'customer' &&
      /(your own|own bookings|other customers|can't|cannot|don't have|do not have|not able|only.*your|private)/i.test(
        customerIsolation.raw?.message || ''
      ),
    { preview: customerIsolation.preview }
  );

  // 12) Guest rate limiter: empty messages still count, so we can reach 429 without more AI calls.
  let saw429 = false;
  let limitHeaders = null;
  for (let i = 0; i < 12; i += 1) {
    const res = await fetch(`${BASE}/api/chat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ message: '' }),
    });
    if (res.status === 429) {
      saw429 = true;
      limitHeaders = {
        limit: res.headers.get('x-chat-guest-ratelimit-limit'),
        remaining: res.headers.get('x-chat-guest-ratelimit-remaining'),
        retryAfter: res.headers.get('retry-after'),
      };
      break;
    }
  }
  check(
    'guest_rate_limit',
    saw429 && limitHeaders?.limit === '10' && Number(limitHeaders?.retryAfter) > 0,
    limitHeaders
  );

  console.log('\nSUMMARY', JSON.stringify({ failures, total: Object.keys(results).length }));
  for (const [name, r] of Object.entries(results)) {
    console.log(`${r.pass ? 'PASS' : 'FAIL'} ${name}`);
  }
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
