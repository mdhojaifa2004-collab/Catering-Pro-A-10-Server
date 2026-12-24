import dns from 'node:dns';
import dnsPromises from 'node:dns/promises';
import dotenv from 'dotenv';
import { GoogleGenAI } from '@google/genai';
import { CATERPRO_ROLE_KNOWLEDGE } from './chat-knowledge.js';

dns.setServers(['8.8.8.8', '8.8.4.4']);
dnsPromises.setServers(['8.8.8.8', '8.8.4.4']);
dotenv.config();

const model = process.env.GEMINI_AI_MODEL || 'gemini-2.5-flash';
const ai = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY });
const system = `You are CaterPro Assistant. Answer concisely in the user's language.\n${CATERPRO_ROLE_KNOWLEDGE.guest}`;
const contents = [
  {
    role: 'user',
    parts: [
      {
        text:
          'CURRENT DATE: 2026-12-24\nCONTEXT DATA: {"role":"guest","categories":["Wedding Catering"],"packages":[{"title":"Royal Wedding Feast","pricePerPerson":1200,"minGuests":100,"maxGuests":500}]}\n\nCURRENT USER MESSAGE:\nWhat catering packages do you offer and what are the starting prices per person?',
      },
    ],
  },
];

async function run(label, config, stream = false) {
  const started = Date.now();
  try {
    if (!stream) {
      const res = await ai.models.generateContent({
        model,
        contents,
        config: { systemInstruction: { parts: [{ text: system }] }, ...config },
      });
      console.log(
        JSON.stringify({
          label,
          ms: Date.now() - started,
          chars: String(res.text || '').length,
          thoughts: res.usageMetadata?.thoughtsTokenCount ?? 0,
          out: res.usageMetadata?.candidatesTokenCount ?? 0,
          prompt: res.usageMetadata?.promptTokenCount ?? 0,
          preview: String(res.text || '').replace(/\s+/g, ' ').slice(0, 140),
        })
      );
    } else {
      const startedChunk = Date.now();
      const s = await ai.models.generateContentStream({
        model,
        contents,
        config: { systemInstruction: { parts: [{ text: system }] }, ...config },
      });
      let firstMs = null;
      let text = '';
      for await (const chunk of s) {
        if (firstMs === null) firstMs = Date.now() - startedChunk;
        text += chunk.text || '';
      }
      console.log(
        JSON.stringify({
          label,
          ms: Date.now() - started,
          firstMs,
          chars: text.length,
          preview: text.replace(/\s+/g, ' ').slice(0, 140),
        })
      );
    }
  } catch (error) {
    console.log(JSON.stringify({ label, ms: Date.now() - started, error: String(error?.message || error).replace(/\s+/g, ' ').slice(0, 220) }));
  }
}

await run('default-stream', { maxOutputTokens: 500, temperature: 0.3 }, true);
await run('thinkingLevel-low-stream', { maxOutputTokens: 500, temperature: 0.3, thinkingConfig: { thinkingLevel: 'LOW' } }, true);
await run('thinkingLevel-minimal', { maxOutputTokens: 500, temperature: 0.3, thinkingConfig: { thinkingLevel: 'MINIMAL' } }, false);
await run('thinkingBudget-0', { maxOutputTokens: 500, temperature: 0.3, thinkingConfig: { thinkingBudget: 0 } }, false);
