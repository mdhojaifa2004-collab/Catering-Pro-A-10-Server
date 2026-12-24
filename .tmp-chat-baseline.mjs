import dns from 'node:dns';
import dnsPromises from 'node:dns/promises';
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import dotenv from 'dotenv';
import { MongoClient, ObjectId } from 'mongodb';

dns.setServers(['8.8.8.8', '8.8.4.4']);
dnsPromises.setServers(['8.8.8.8', '8.8.4.4']);
dotenv.config();

const PORT = Number(process.env.BASELINE_PORT || 5068);
const BASE = `http://127.0.0.1:${PORT}`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const client = new MongoClient(
  `mongodb+srv://${process.env.DB_USER}:${process.env.DB_PASS}@cluster0.wjo89lz.mongodb.net/?retryWrites=true&w=majority`
);
let child = null;
let createdToken = null;

// Optional: rerun against an already-running server with BASE_URL.
const EXTERNAL_BASE = process.env.BASELINE_BASE_URL || '';
const BASE_URL = EXTERNAL_BASE || BASE;

async function postChat(token, body) {
  const headers = { 'Content-Type': 'application/json', Accept: 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;
  const started = Date.now();
  const res = await fetch(`${BASE_URL}/api/chat`, {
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
  return { status: res.status, elapsedMs, chars: message.length, preview: message.replace(/\s+/g, ' ').slice(0, 180) };
}

try {
  await client.connect();
  const db = client.db('catering-pro');
  const adminDoc = await db.collection('user').findOne({
    role: 'admin',
    $or: [{ status: 'active' }, { status: { $exists: false } }],
  });
  if (!adminDoc) throw new Error('No admin user found');
  const token = `chat-baseline-${randomUUID()}`;
  const now = new Date();
  await db.collection('session').insertOne({
    _id: new ObjectId(),
    token,
    userId: adminDoc._id,
    expiresAt: new Date(now.getTime() + 60 * 60 * 1000),
    createdAt: now,
    updatedAt: now,
    ipAddress: '127.0.0.1',
    userAgent: 'caterpro-chat-baseline',
  });
  createdToken = token;

  if (!EXTERNAL_BASE) {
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
    const started = Date.now();
    while (Date.now() - started < 45000) {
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
    if (!ready) throw new Error(`Backend did not start: ${serverLog.slice(0, 400)}`);
  }

  const results = {};
  results.guestEnglish = await postChat(null, {
    message: 'What catering packages do you offer and what are their starting prices per person?',
  });
  results.guestBanglish = await postChat(null, {
    message: 'CaterPro ki service dey? Payment kivabe kore?',
  });
  results.adminData = await postChat(token, {
    message: 'How many published packages and total bookings are on the platform? List published package titles.',
  });
  console.log(
    JSON.stringify(
      {
        model: process.env.GEMINI_AI_MODEL || '(default)',
        results,
      },
      null,
      2
    )
  );
} catch (error) {
  console.log(`FATAL: ${String(error?.message || error).slice(0, 500)}`);
  process.exitCode = 1;
} finally {
  try {
    if (createdToken) {
      const result = await client.db('catering-pro').collection('session').deleteMany({ token: createdToken });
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
