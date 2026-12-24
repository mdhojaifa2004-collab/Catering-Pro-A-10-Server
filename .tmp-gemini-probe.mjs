import dns from 'node:dns';
import dnsPromises from 'node:dns/promises';
import dotenv from 'dotenv';
import { GoogleGenAI } from '@google/genai';
import { CATERPRO_KNOWLEDGE_TEXT } from './chat-knowledge.js';

dns.setServers(['8.8.8.8', '8.8.4.4']);
dnsPromises.setServers(['8.8.8.8', '8.8.4.4']);
dotenv.config();

const model = process.env.GEMINI_AI_MODEL || 'gemini-2.5-flash';
const ai = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY });
const staticText = `You are CaterPro Assistant. Follow strict security and accuracy rules.\n${CATERPRO_KNOWLEDGE_TEXT}`;
console.log(JSON.stringify({ model, knowledgeChars: CATERPRO_KNOWLEDGE_TEXT.length, staticChars: staticText.length }));

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const timed = async (label, fn) => {
  const started = Date.now();
  try {
    const value = await fn();
    return { label, ok: true, ms: Date.now() - started, ...value };
  } catch (error) {
    return {
      label,
      ok: false,
      ms: Date.now() - started,
      error: String(error?.message || error).replace(/\s+/g, ' ').slice(0, 240),
    };
  }
};

// 1) Count tokens for static text (if available).
let tokenCount = await timed('countTokens', async () => {
  const res = await ai.models.countTokens({
    model,
    contents: [{ role: 'user', parts: [{ text: staticText }] }],
  });
  return { totalTokens: res.totalTokens };
});
console.log(JSON.stringify(tokenCount));

// 2) Plain generation with thinking budget 0 vs default (short answer).
const prompt = 'In one sentence, what is CaterPro and when do customers pay?';
const plainDefault = await timed('plain-default', async () => {
  const res = await ai.models.generateContent({
    model,
    contents: [{ role: 'user', parts: [{ text: `${staticText}\n\nQUESTION: ${prompt}` }] }],
    config: { maxOutputTokens: 300 },
  });
  return { text: String(res.text || '').slice(0, 160), usage: res.usageMetadata || null };
});
console.log(JSON.stringify(plainDefault));
const plainNoThink = await timed('plain-thinking-0', async () => {
  const res = await ai.models.generateContent({
    model,
    contents: [{ role: 'user', parts: [{ text: `${staticText}\n\nQUESTION: ${prompt}` }] }],
    config: { maxOutputTokens: 300, thinkingConfig: { thinkingBudget: 0 } },
  });
  return { text: String(res.text || '').slice(0, 160), usage: res.usageMetadata || null };
});
console.log(JSON.stringify(plainNoThink));

// 3) Streaming first-chunk latency (thinking 0).
const streamRes = await timed('stream-first-chunk', async () => {
  const startedForChunk = Date.now();
  const stream = await ai.models.generateContentStream({
    model,
    contents: [{ role: 'user', parts: [{ text: `${staticText}\n\nQUESTION: ${prompt}` }] }],
    config: { maxOutputTokens: 300, thinkingConfig: { thinkingBudget: 0 } },
  });
  let firstChunkMs = null;
  let text = '';
  for await (const chunk of stream) {
    if (firstChunkMs === null) firstChunkMs = Date.now() - startedForChunk;
    text += chunk.text || '';
  }
  return { firstChunkMs, text: text.slice(0, 160) };
});
// timed() started its own timer; recompute by wrapping better if firstChunkMs is numeric.
console.log(JSON.stringify(streamRes));

// 4) Explicit context caching probe.
let cachedName = null;
const cacheCreate = await timed('cache-create', async () => {
  const created = await ai.caches.create({
    model,
    config: {
      displayName: 'caterpro-assistant-probe',
      systemInstruction: { parts: [{ text: staticText }] },
      contents: [{ role: 'user', parts: [{ text: 'Warm cache for CaterPro project knowledge.' }] }],
      ttl: '300s',
    },
  });
  cachedName = created.name || null;
  return { name: cachedName, usageMetadata: created.usageMetadata || null };
});
console.log(JSON.stringify(cacheCreate));
if (!cacheCreate.ok) {
  // Retry with static instruction only (contents included can affect min token count).
  const retry = await timed('cache-create-instruction-only', async () => {
    const created = await ai.caches.create({
      model,
      config: {
        displayName: 'caterpro-assistant-probe-2',
        systemInstruction: { parts: [{ text: staticText }] },
        ttl: '300s',
      },
    });
    cachedName = created.name || null;
    return { name: cachedName, usageMetadata: created.usageMetadata || null };
  });
  console.log(JSON.stringify(retry));
}
if (cachedName) {
  const cachedGen = await timed('cached-generate', async () => {
    const res = await ai.models.generateContent({
      model,
      contents: [{ role: 'user', parts: [{ text: `QUESTION: ${prompt}` }] }],
      config: {
        cachedContent: cachedName,
        maxOutputTokens: 300,
        thinkingConfig: { thinkingBudget: 0 },
      },
    });
    return { text: String(res.text || '').slice(0, 160), usage: res.usageMetadata || null };
  });
  console.log(JSON.stringify(cachedGen));
  const cachedGen2 = await timed('cached-generate-2', async () => {
    const res = await ai.models.generateContent({
      model,
      contents: [{ role: 'user', parts: [{ text: `QUESTION: ${prompt}` }] }],
      config: {
        cachedContent: cachedName,
        maxOutputTokens: 300,
        thinkingConfig: { thinkingBudget: 0 },
      },
    });
    return { text: String(res.text || '').slice(0, 160), usage: res.usageMetadata || null };
  });
  console.log(JSON.stringify(cachedGen2));
  const del = await timed('cache-delete', async () => {
    await ai.caches.delete({ name: cachedName });
    return { deleted: true };
  });
  console.log(JSON.stringify(del));
}
