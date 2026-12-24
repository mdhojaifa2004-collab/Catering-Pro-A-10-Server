import dotenv from 'dotenv';
dotenv.config();
import dns from 'node:dns';
dns.setServers(['8.8.8.8', '8.8.4.4']);
import { MongoClient } from 'mongodb';

const URI = `mongodb+srv://Catering-pro:y0bVNdvG07UwhnRP@cluster0.wjo89lz.mongodb.net/?retryWrites=true&w=majority`;

const client = new MongoClient(URI);
await client.connect();
const db = client.db();

const now = new Date();
const sessions = await db.collection('session').find({ expiresAt: { $gt: now } }).toArray();
console.log('Active sessions:', sessions.length);
for (const s of sessions) {
  const user = await db.collection('user').findOne({ _id: s.userId });
  console.log('userId:', s.userId, '| email:', user?.email, '| role:', user?.role, '| token:', (s.token || '').slice(0, 60), '...', '| expires:', s.expiresAt);
}

await client.close();
