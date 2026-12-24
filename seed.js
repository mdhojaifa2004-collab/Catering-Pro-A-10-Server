import dns from 'node:dns';
dns.setServers(['8.8.8.8', '8.8.4.4']);

import { MongoClient } from 'mongodb';
import dotenv from 'dotenv';
import { resolveMongoConfig } from './mongo-config.js';

dotenv.config();

const mongoConfig = resolveMongoConfig();
const client = new MongoClient(mongoConfig.uri);

async function seedData() {
  try {
    await client.connect();
    const db = client.db(mongoConfig.dbName);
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
