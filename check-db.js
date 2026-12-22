import dns from 'node:dns';
import dnsPromises from 'node:dns/promises';
dns.setServers(['8.8.8.8', '8.8.4.4']);
dnsPromises.setServers(['8.8.8.8', '8.8.4.4']);
import { MongoClient } from 'mongodb';

const uri = `mongodb+srv://Catering-pro:y0bVNdvG07UwhnRP@cluster0.wjo89lz.mongodb.net/?retryWrites=true&w=majority`;
const client = new MongoClient(uri);

async function run() {
  await client.connect();
  const db = client.db("catering-pro");

  console.log("=== authUsers collection ===");
  const authUsers = await db.collection("user").find({}).toArray();
  console.log(JSON.stringify(authUsers.map(u => ({ id: u._id.toString(), email: u.email, name: u.name, role: u.role, status: u.status, phone: u.phone, businessName: u.businessName })), null, 2));

  console.log("\n=== app users collection ===");
  const appUsers = await db.collection("users").find({}).toArray();
  console.log(JSON.stringify(appUsers.map(u => ({ id: u._id.toString(), email: u.email, name: u.name, role: u.role, status: u.status, phone: u.phone, businessName: u.businessName })), null, 2));

  console.log("\n=== sessions collection ===");
  const sessions = await db.collection("session").find({}).toArray();
  console.log(JSON.stringify(sessions.map(s => ({ id: s._id.toString(), userId: s.userId.toString(), token: s.token ? s.token.slice(0, 20) + '...' : null, expiresAt: s.expiresAt })), null, 2));

  console.log("\n=== packages count ===");
  console.log(await db.collection("packages").countDocuments());

  await client.close();
}

run().catch(console.error);
