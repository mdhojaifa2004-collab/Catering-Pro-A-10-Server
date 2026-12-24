import dns from 'node:dns';
import dnsPromises from 'node:dns/promises';
import { spawn } from 'node:child_process';
import dotenv from 'dotenv';

dns.setServers(['8.8.8.8', '8.8.4.4']);
dnsPromises.setServers(['8.8.8.8', '8.8.4.4']);
dotenv.config();

const PORT = 5072;
const BASE = `http://127.0.0.1:${PORT}`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let child = null;

try {
  child = spawn(process.execPath, ['index.js'], {
    cwd: process.cwd(),
    env: { ...process.env, PORT: String(PORT), GEMINI_AI_MODEL: 'gemini-3.5-flash-lite' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let log = '';
  child.stdout.on('data', (c) => (log += c.toString()));
  child.stderr.on('data', (c) => (log += c.toString()));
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
  if (!ready) throw new Error(`Backend did not start: ${log.slice(0, 400)}`);

  const started = Date.now();
  const res = await fetch(`${BASE}/api/chat`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'text/event-stream' },
    body: JSON.stringify({
      stream: true,
      message: 'How do I register as a catering manager and when can I sign in?',
    }),
  });
  const contentType = res.headers.get('content-type') || '';
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let firstChunkMs = null;
  let chunkCount = 0;
  let text = '';
  let doneEvent = null;
  let errorEvent = null;
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let b = buffer.indexOf('\n\n');
    while (b !== -1) {
      const raw = buffer.slice(0, b);
      buffer = buffer.slice(b + 2);
      const data = raw.split(/\r?\n/).filter((l) => l.startsWith('data:')).map((l) => l.slice(5).trimStart()).join('\n');
      if (data) {
        try {
          const ev = JSON.parse(data);
          if (ev.type === 'chunk') {
            if (firstChunkMs === null) firstChunkMs = Date.now() - started;
            chunkCount += 1;
            text += ev.text || '';
          } else if (ev.type === 'done') doneEvent = ev;
          else if (ev.type === 'error') errorEvent = ev.message;
        } catch {
          // ignore
        }
      }
      b = buffer.indexOf('\n\n');
    }
    if (doneEvent || errorEvent) break;
  }
  const finalMessage = String(doneEvent?.message || text);
  console.log(
    JSON.stringify({
      status: res.status,
      contentType,
      elapsedMs: Date.now() - started,
      firstChunkMs,
      chunkCount,
      language: doneEvent?.language,
      role: doneEvent?.role,
      errorEvent,
      chars: finalMessage.length,
      preview: finalMessage.replace(/\s+/g, ' ').slice(0, 420),
    })
  );
  const lower = finalMessage.toLowerCase();
  const pass =
    res.status === 200 &&
    contentType.includes('text/event-stream') &&
    chunkCount >= 1 &&
    !errorEvent &&
    /pending/.test(lower) &&
    /(approv|activat)/.test(lower) &&
    /(sign in|login|log in)/.test(lower);
  console.log(pass ? 'PASS stream_smoke_manager_kb' : 'FAIL stream_smoke_manager_kb');
} catch (error) {
  console.log(`FATAL: ${String(error?.stack || error).slice(0, 600)}`);
  process.exitCode = 1;
} finally {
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
