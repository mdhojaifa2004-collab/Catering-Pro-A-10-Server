import dns from 'node:dns';
dns.setServers(['8.8.8.8', '8.8.4.4']);

import { MongoClient } from 'mongodb';
import dotenv from 'dotenv';

dotenv.config();

const uri = `mongodb+srv://${process.env.DB_USER}:${process.env.DB_PASS}@cluster0.wjo89lz.mongodb.net/?retryWrites=true&w=majority`;
const client = new MongoClient(uri);

async function seedData() {
  try {
    await client.connect();
    const db = client.db("catering-pro");
    const packagesCollection = db.collection("packages");

    const samplePackage = {
      name: "Royal Wedding Feast",
      category: "Wedding",
      pricePerPerson: 1200,
      description: "A grand buffet with traditional and modern dishes for weddings.",
      createdAt: new Date()
    };

    const result = await packagesCollection.insertOne(samplePackage);
    console.log(`Sample package inserted successfully with id: ${result.insertedId}`);
  } catch (err) {
    console.error("Error inserting data:", err);
  } finally {
    await client.close();
  }
}

seedData();
