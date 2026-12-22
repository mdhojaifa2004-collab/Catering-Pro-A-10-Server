import { MongoClient } from 'mongodb';

const URI = process.env.MONGODB_URI || 'mongodb+srv://Catering-pro:y0bVNdvG07UwhnRP@cluster0.xxx.mongodb.net/?retryWrites=true&w=majority';

const client = new MongoClient(URI);
await client.connect();
const db = client.db();

const sessions = await db.collection('session').find().toArray();
for (const s of sessions) {
  const user = await db.collection('user').findOne({ _id: s.userId });
  console.log('userId:', s.userId, '| email:', user?.email, '| role:', user?.role, '| status:', user?.status, '| token:', s.token, '| expiresAt:', s.expiresAt);
}

await client.close();
