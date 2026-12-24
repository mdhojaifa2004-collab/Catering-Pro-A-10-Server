import { GoogleGenAI } from '@google/genai';
import dotenv from 'dotenv';
dotenv.config();

const ai = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY });
async function list() {
  const models = await ai.models.list();
  console.log(JSON.stringify(models, null, 2));
}
list().catch(console.error);
