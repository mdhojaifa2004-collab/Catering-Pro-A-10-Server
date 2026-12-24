import dotenv from 'dotenv';
dotenv.config();
import dns from 'node:dns';
dns.setServers(['8.8.8.8', '8.8.4.4']);
import { MongoClient } from 'mongodb';

const URI = `mongodb+srv://Catering-pro:y0bVNdvG07UwhnRP@cluster0.wjo89lz.mongodb.net/?retryWrites=true&w=majority`;

const client = new MongoClient(URI);
await client.connect();
const db = client.db("catering-pro");

console.log('=== ALL SESSIONS ===');
const sessions = await db.collection('session').find().toArray();
console.log('Total sessions:', sessions.length);
for (const s of sessions) {
  const user = await db.collection('user').findOne({ _id: s.userId });
  console.log('userId:', s.userId, '| email:', user?.email, '| role:', user?.role, '| token:', (s.token || '').slice(0, 60), '...', '| expires:', s.expiresAt, '| now:', new Date());
}

console.log('\n=== ALL USERS ===');
const users = await db.collection('user').find().toArray();
console.log('Total users:', users.length);
for (const u of users) {
  console.log('userId:', u._id, '| email:', u.email, '| role:', u.role, '| name:', u.name);
}

await client.close();
