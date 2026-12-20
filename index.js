import dns from 'node:dns';
dns.setServers(['8.8.8.8', '8.8.4.4']); // DNS ইস্যু হ্যান্ডেল করার জন্য

import { MongoClient, ObjectId } from 'mongodb';
import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import jwt from 'jsonwebtoken';

dotenv.config();

const app = express();
app.use(cors());
app.use(express.json()); // JSON বডি পড়ার জন্য

const port = process.env.PORT || 5000;

// MongoDB কানেকশন স্ট্রিং
const uri = `mongodb+srv://${process.env.DB_USER}:${process.env.DB_PASS}@cluster0.wjo89lz.mongodb.net/?retryWrites=true&w=majority`;
const client = new MongoClient(uri);

async function run() {
  try {
    // ডাটাবেস কানেকশন
    // Atlas এর ক্ষেত্রে await client.connect() অনেক সময় অপশনাল, তবে দিয়ে রাখা ভালো
    const db = client.db("catering-pro");
    const packagesCollection = db.collection("packages");
    const bookingsCollection = db.collection("bookings");
    const usersCollection = db.collection("users");

    console.log("Database connected successfully!");

    // ---------------------------------------------------------
    // Task 2: JWT Verification & RBAC (Security)
    // ---------------------------------------------------------
    const verifyToken = (req, res, next) => {
      const authHeader = req.headers.authorization;
      if (!authHeader) {
        return res.status(401).send({ message: 'Unauthorized access' });
      }
      const token = authHeader.split(' ')[1];

      jwt.verify(token, process.env.BETTER_AUTH_SECRET, (err, decoded) => {
        if (err) {
          return res.status(403).send({ message: 'Forbidden access' });
        }
        req.user = decoded;
        next();
      });
    };

    // রোল ভেরিফাই করার জন্য মিডলওয়্যার
    const verifyRole = (roles) => {
      return async (req, res, next) => {
        const user = await usersCollection.findOne({ email: req.user.email });
        if (!user || !roles.includes(user.role)) {
          return res.status(403).send({ message: 'Forbidden: You do not have permission' });
        }
        next();
      };
    };

    // ---------------------------------------------------------
    // Task 1: Advanced Search, Filter, Sort & Pagination
    // ---------------------------------------------------------
    app.get('/api/packages', async (req, res) => {
      const { search, category, minPrice, maxPrice, sort, page = 1, limit = 10 } = req.query;

      let query = {};

      // ১. সার্চ (নাম দিয়ে)
      if (search) {
        query.name = { $regex: search, $options: 'i' };
      }

      // ২. ফিল্টার (ক্যাটাগরি দিয়ে)
      if (category) {
        query.category = category;
      }

      // ৩. প্রাইস রেঞ্জ ফিল্টার
      if (minPrice || maxPrice) {
        query.pricePerPerson = {};
        if (minPrice) query.pricePerPerson.$gte = parseFloat(minPrice);
        if (maxPrice) query.pricePerPerson.$lte = parseFloat(maxPrice);
      }

      // ৪. সর্টিং (দাম কম থেকে বেশি বা বেশি থেকে কম)
      let sortOption = {};
      if (sort === 'asc') sortOption.pricePerPerson = 1;
      if (sort === 'desc') sortOption.pricePerPerson = -1;

      // ৫. প্যাগিনেশন
      const skip = (parseInt(page) - 1) * parseInt(limit);

      const result = await packagesCollection.find(query)
        .sort(sortOption)
        .skip(skip)
        .limit(parseInt(limit))
        .toArray();

      const total = await packagesCollection.countDocuments(query);

      res.send({
        packages: result,
        total,
        page: parseInt(page),
        totalPages: Math.ceil(total / parseInt(limit))
      });
    });

    // ---------------------------------------------------------
    // Task 5: Booking & Price Calculation (Security)
    // ---------------------------------------------------------
    app.post('/api/bookings', verifyToken, async (req, res) => {
      const { packageId, guestCount } = req.body;

      // ডাটাবেস থেকে প্যাকেজটি খুঁজে আনা (নিরাপত্তার জন্য)
      const cateringPackage = await packagesCollection.findOne({ _id: new ObjectId(packageId) });
      if (!cateringPackage) {
        return res.status(404).send({ message: 'Package not found' });
      }

      // সার্ভার সাইডে টোটাল প্রাইস হিসাব করা (যাতে কেউ ফ্রন্টএন্ডে প্রাইস পাল্টাতে না পারে)
      const totalAmount = cateringPackage.pricePerPerson * parseInt(guestCount);

      const newBooking = {
        packageId,
        packageName: cateringPackage.name,
        customerEmail: req.user.email,
        guestCount: parseInt(guestCount),
        totalAmount,
        status: 'Pending',
        paymentStatus: 'Unpaid',
        createdAt: new Date()
      };

      const result = await bookingsCollection.insertOne(newBooking);
      res.send(result);
    });

    // ---------------------------------------------------------
    // Task 3: Advanced Analytics (MongoDB Aggregation)
    // ---------------------------------------------------------
    app.get('/api/admin/stats', verifyToken, verifyRole(['admin']), async (req, res) => {
      const stats = await bookingsCollection.aggregate([
        {
          $facet: {
            // মোট আয় হিসাব
            totalRevenue: [
              { $match: { paymentStatus: 'Paid' } },
              { $group: { _id: null, total: { $sum: "$totalAmount" } } }
            ],
            // কোন স্ট্যাটাসে কয়টি বুকিং আছে
            statusCounts: [
              { $group: { _id: "$status", count: { $sum: 1 } } }
            ],
            // সেরা ৫টি প্যাকেজ (বুকিং অনুযায়ী)
            popularPackages: [
              { $group: { _id: "$packageName", count: { $sum: 1 } } },
              { $sort: { count: -1 } },
              { $limit: 5 }
            ]
          }
        }
      ]).toArray();

      res.send(stats[0]);
    });

    // হোম রুট
    app.get('/', (req, res) => {
      res.send('CaterPro API is running...');
    });

    app.listen(port, () => {
      console.log(`Server is running on port ${port}`);
    });

  } catch (err) {
    console.error(err);
  }
}

run().catch(console.dir);
