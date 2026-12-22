import dns from 'node:dns';
import dnsPromises from 'node:dns/promises';
dns.setServers(['8.8.8.8', '8.8.4.4']);
dnsPromises.setServers(['8.8.8.8', '8.8.4.4']);
import { MongoClient } from 'mongodb';
const client = new MongoClient('mongodb+srv://Catering-pro:y0bVNdvG07UwhnRP@cluster0.wjo89lz.mongodb.net/?retryWrites=true&w=majority');
async function run(){
  await client.connect();
  const db = client.db('catering-pro');
  const u = await db.collection('user').findOne({email:'manager@caterpro.test'});
  const keys = Object.keys(u).filter(k=>k.toLowerCase().includes('pass')||k.toLowerCase().includes('cred')||k.toLowerCase().includes('secret'));
  console.log(JSON.stringify({id:u._id.toString(), email:u.email, name:u.name, role:u.role, status:u.status, keys, passwordPresent:!!u.password}, null, 2));
  await client.close();
}
run().catch(console.error);
