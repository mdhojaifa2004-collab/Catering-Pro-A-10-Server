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

    const toObjectId = (id) => {
      try {
        if (!id || !ObjectId.isValid(id)) return null;
        return new ObjectId(id);
      } catch (e) {
        return null;
      }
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
      const { packageId, guestCount, eventDate, location, eventType, specialRequirements } = req.body;
      const pkgId = toObjectId(packageId);
      if (!pkgId) {
        return res.status(400).send({ message: 'Invalid or missing packageId' });
      }
      const guests = parseInt(guestCount);
      if (isNaN(guests) || guests <= 0) {
        return res.status(400).send({ message: 'Invalid guestCount' });
      }

      // ডাটাবেস থেকে প্যাকেজটি খুঁজে আনা (নিরাপত্তার জন্য)
      const cateringPackage = await packagesCollection.findOne({ _id: pkgId });
      if (!cateringPackage) {
        return res.status(404).send({ message: 'Package not found' });
      }

      if (cateringPackage.minGuests && guests < cateringPackage.minGuests) {
        return res.status(400).send({ message: `Minimum guests required is ${cateringPackage.minGuests}` });
      }
      if (cateringPackage.maxGuests && guests > cateringPackage.maxGuests) {
        return res.status(400).send({ message: `Maximum guests allowed is ${cateringPackage.maxGuests}` });
      }

      // সার্ভার সাইডে টোটাল প্রাইস হিসাব করা (যাতে কেউ ফ্রন্টএন্ডে প্রাইস পাল্টাতে না পারে)
      const totalAmount = cateringPackage.pricePerPerson * guests;

      // Assign a manager if the package has one, otherwise the first manager available
      let assignedManagerId = cateringPackage.managerId || null;
      if (!assignedManagerId) {
        const anyMgr = await usersCollection.findOne({ role: 'manager' });
        if (anyMgr) assignedManagerId = anyMgr._id.toString();
      }

      const newBooking = {
        packageId,
        packageName: cateringPackage.name,
        customerEmail: req.user.email,
        guestCount: guests,
        totalAmount,
        eventDate: eventDate || new Date().toISOString().slice(0, 10),
        location: location || 'Main Venue',
        eventType: eventType || 'Catering Event',
        specialRequirements: specialRequirements || '',
        managerId: assignedManagerId,
        status: 'Pending',
        paymentStatus: 'Unpaid',
        createdAt: new Date()
      };

      const result = await bookingsCollection.insertOne(newBooking);
      res.status(201).send({ ...newBooking, _id: result.insertedId.toString() });
    });

    // Get Single Booking Endpoint
    app.get('/api/bookings/:id', verifyToken, async (req, res) => {
      const bookingId = toObjectId(req.params.id);
      if (!bookingId) {
        return res.status(400).send({ message: 'Invalid booking id' });
      }
      const booking = await bookingsCollection.findOne({ _id: bookingId });
      if (!booking) {
        return res.status(404).send({ message: 'Booking not found' });
      }

      const user = await usersCollection.findOne({ email: req.user.email });
      const userRole = user?.role || 'customer';

      if (userRole === 'customer' && booking.customerEmail !== req.user.email) {
        return res.status(403).send({ message: 'Forbidden access to this booking' });
      }
      if (userRole === 'manager' && booking.managerId !== user._id.toString()) {
        return res.status(403).send({ message: 'Forbidden access to this booking' });
      }

      res.send({
        id: booking._id.toString(),
        reference: booking.reference || `BK-${booking._id.toString().slice(-6).toUpperCase()}`,
        ...booking,
        _id: undefined
      });
    });

    // ---------------------------------------------------------
    // Task 3: Advanced Analytics & Admin Overview (MongoDB)
    // ---------------------------------------------------------
    app.get('/api/admin/overview', verifyToken, verifyRole(['admin']), async (req, res) => {
      const users = await usersCollection.find({}).toArray();
      const packages = await packagesCollection.find({}).toArray();
      const bookings = await bookingsCollection.find({}).sort({ createdAt: -1 }).toArray();

      const customers = users.filter(u => u.role === 'customer' || !u.role);
      const managers = users.filter(u => u.role === 'manager');

      const paidBookings = bookings.filter(b => b.paymentStatus === 'Paid' || b.paymentStatus === 'successful' || b.paymentStatus === 'Paid');
      const revenueReceived = paidBookings.reduce((sum, b) => sum + (b.totalAmount || 0), 0);
      const completedEvents = bookings.filter(b => (b.status || '').toLowerCase() === 'completed').length;

      const statusCounts = {};
      bookings.forEach(b => {
        const st = (b.status || 'pending').toLowerCase();
        statusCounts[st] = (statusCounts[st] || 0) + 1;
      });

      const packageCounts = {};
      bookings.forEach(b => {
        if (b.packageName) {
          packageCounts[b.packageName] = (packageCounts[b.packageName] || 0) + 1;
        }
      });

      const popularPackages = Object.entries(packageCounts)
        .map(([name, count]) => {
          const pkg = packages.find(p => p.name === name) || packages[0];
          return {
            pkg: {
              id: pkg?._id?.toString() || name,
              title: pkg?.name || name,
              image: pkg?.image || "https://images.unsplash.com/photo-1555244162-803834f70033?w=500&auto=format&fit=crop&q=60",
              categoryId: pkg?.category || "general",
            },
            bookingsCount: count,
            managerName: pkg?.managerName || "CaterPro Partner"
          };
        })
        .sort((a, b) => b.bookingsCount - a.bookingsCount)
        .slice(0, 5);

      res.send({
        stats: {
          customers: customers.length,
          managers: managers.length,
          packages: packages.length,
          totalBookings: bookings.length,
          completedEvents,
          revenueReceived,
        },
        customers: customers.map(c => ({ id: c._id.toString(), name: c.name || c.email, email: c.email, avatar: c.image || c.avatar, status: 'active', joinedAt: c.createdAt || new Date().toISOString() })),
        managers: managers.map(m => ({ id: m._id.toString(), businessName: m.businessName || m.name || m.email, status: 'active' })),
        packages: packages.map(p => ({ id: p._id.toString(), title: p.name, categoryId: p.category, pricePerPerson: p.pricePerPerson, image: p.image || "https://images.unsplash.com/photo-1555244162-803834f70033?w=500&auto=format&fit=crop&q=60", status: 'published' })),
        bookings: bookings.map(b => ({
          id: b._id.toString(),
          reference: b.reference || `BK-${b._id.toString().slice(-6).toUpperCase()}`,
          customerId: b.customerEmail || b.customerId || 'customer@caterpro.com',
          packageId: b.packageId?.toString() || '',
          eventType: b.eventType || 'Catering Event',
          eventDate: b.eventDate || new Date().toISOString().slice(0, 10),
          totalAmount: b.totalAmount || 0,
          status: (b.status || 'pending').toLowerCase(),
          paymentStatus: (b.paymentStatus || 'unpaid').toLowerCase(),
          createdAt: b.createdAt ? new Date(b.createdAt).toISOString() : new Date().toISOString()
        })),
        popularPackages,
        statusCounts,
      });
    });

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

    // ---------------------------------------------------------
    // Customer Overview API
    // ---------------------------------------------------------
    app.get('/api/customer/overview', verifyToken, async (req, res) => {
      const email = req.user.email;
      const user = await usersCollection.findOne({ email });
      const bookings = await bookingsCollection.find({ customerEmail: email }).sort({ createdAt: -1 }).toArray();
      const packages = await packagesCollection.find({}).toArray();
      const users = await usersCollection.find({}).toArray();
      const managers = users.filter(u => u.role === 'manager');

      const total = bookings.length;
      const pending = bookings.filter(b => (b.status || '').toLowerCase() === 'pending').length;
      const confirmed = bookings.filter(b => (b.status || '').toLowerCase() === 'confirmed' || (b.status || '').toLowerCase() === 'active').length;
      const completed = bookings.filter(b => (b.status || '').toLowerCase() === 'completed').length;

      const paidBookings = bookings.filter(b => (b.paymentStatus || '').toLowerCase() === 'paid' || (b.paymentStatus || '').toLowerCase() === 'successful');
      const totalPaid = paidBookings.reduce((sum, b) => sum + (b.totalAmount || 0), 0);

      const awaitingPayment = bookings.filter(b => (b.status || '').toLowerCase() === 'completed' && (b.paymentStatus || '').toLowerCase() !== 'paid');

      // Find upcoming event (earliest future confirmed/active booking)
      const now = new Date();
      const upcomingBookings = bookings
        .filter(b => ['confirmed', 'active', 'pending'].includes((b.status || '').toLowerCase()) && new Date(b.eventDate || '') >= now)
        .sort((a, b) => new Date(a.eventDate) - new Date(b.eventDate));
      const upcoming = upcomingBookings.length > 0 ? upcomingBookings[0] : null;

      const statusCounts = {};
      bookings.forEach(b => {
        const st = (b.status || 'pending').toLowerCase();
        statusCounts[st] = (statusCounts[st] || 0) + 1;
      });

      const statusBreakdown = [
        { key: 'pending', label: 'Pending', value: statusCounts['pending'] || 0 },
        { key: 'active', label: 'Active / Confirmed', value: (statusCounts['confirmed'] || 0) + (statusCounts['active'] || 0) },
        { key: 'completed', label: 'Completed', value: statusCounts['completed'] || 0 },
        { key: 'closed', label: 'Closed / Cancelled', value: (statusCounts['cancelled'] || 0) + (statusCounts['closed'] || 0) },
      ];

      res.send({
        currentUser: {
          id: user?._id?.toString() || '',
          name: user?.name || email,
          email: email,
          role: user?.role || 'customer'
        },
        stats: {
          total,
          pending,
          confirmed,
          completed,
          totalPaid
        },
        bookings: bookings.map(b => ({
          id: b._id.toString(),
          reference: b.reference || `BK-${b._id.toString().slice(-6).toUpperCase()}`,
          customerId: email,
          packageId: b.packageId?.toString() || '',
          managerId: b.managerId?.toString() || '',
          eventType: b.eventType || 'Catering Event',
          eventDate: b.eventDate || new Date().toISOString().slice(0, 10),
          totalAmount: b.totalAmount || 0,
          guestCount: b.guestCount || 0,
          location: b.location || 'Main Venue',
          status: (b.status || 'pending').toLowerCase(),
          paymentStatus: (b.paymentStatus || 'unpaid').toLowerCase(),
          createdAt: b.createdAt ? new Date(b.createdAt).toISOString() : new Date().toISOString()
        })),
        awaitingPayment: awaitingPayment.map(b => ({
          id: b._id.toString(),
          reference: b.reference || `BK-${b._id.toString().slice(-6).toUpperCase()}`,
          customerId: email,
          packageId: b.packageId?.toString() || '',
          managerId: b.managerId?.toString() || '',
          eventType: b.eventType || 'Catering Event',
          eventDate: b.eventDate || new Date().toISOString().slice(0, 10),
          totalAmount: b.totalAmount || 0,
          guestCount: b.guestCount || 0,
          location: b.location || 'Main Venue',
          status: (b.status || 'pending').toLowerCase(),
          paymentStatus: (b.paymentStatus || 'unpaid').toLowerCase(),
          createdAt: b.createdAt ? new Date(b.createdAt).toISOString() : new Date().toISOString()
        })),
        upcoming: upcoming ? {
          id: upcoming._id.toString(),
          reference: upcoming.reference || `BK-${upcoming._id.toString().slice(-6).toUpperCase()}`,
          customerId: email,
          packageId: upcoming.packageId?.toString() || '',
          managerId: upcoming.managerId?.toString() || '',
          eventType: upcoming.eventType || 'Catering Event',
          eventDate: upcoming.eventDate || new Date().toISOString().slice(0, 10),
          totalAmount: upcoming.totalAmount || 0,
          guestCount: upcoming.guestCount || 0,
          location: upcoming.location || 'Main Venue',
          status: (upcoming.status || 'pending').toLowerCase(),
          paymentStatus: (upcoming.paymentStatus || 'unpaid').toLowerCase(),
          createdAt: upcoming.createdAt ? new Date(upcoming.createdAt).toISOString() : new Date().toISOString()
        } : null,
        statusBreakdown,
        packages: packages.map(p => ({
          id: p._id.toString(),
          title: p.name,
          categoryId: p.category,
          pricePerPerson: p.pricePerPerson,
          image: p.image || "https://images.unsplash.com/photo-1555244162-803834f70033?w=500&auto=format&fit=crop&q=60",
          status: 'published'
        })),
        managers: managers.map(m => ({
          id: m._id.toString(),
          businessName: m.businessName || m.name || m.email,
          status: 'active'
        }))
      });
    });

    // ---------------------------------------------------------
    // Manager Overview API
    // ---------------------------------------------------------
    app.get('/api/manager/overview', verifyToken, verifyRole(['manager']), async (req, res) => {
      const email = req.user.email;
      const user = await usersCollection.findOne({ email });
      const managerId = user._id.toString();
      const bookings = await bookingsCollection.find({ managerId: managerId }).sort({ createdAt: -1 }).toArray();
      const packages = await packagesCollection.find({}).toArray();

      // Compute analytics, similar to admin/customer overview
      const stats = {
          packages: packages.length,
          totalRequests: bookings.length,
          pendingRequests: bookings.filter(b => b.status === 'Pending').length,
          confirmedBookings: bookings.filter(b => b.status === 'Confirmed').length,
          completedEvents: bookings.filter(b => b.status === 'Completed').length,
          totalRevenue: bookings.reduce((sum, b) => sum + (b.totalAmount || 0), 0),
          awaitingCount: bookings.filter(b => b.status === 'Completed' && b.paymentStatus !== 'Paid').length,
          awaitingAmount: bookings.filter(b => b.status === 'Completed' && b.paymentStatus !== 'Paid').reduce((sum, b) => sum + (b.totalAmount || 0), 0),
          successfulTransactions: bookings.filter(b => b.paymentStatus === 'Paid').length
      };

      res.send({
        stats,
        recentRequests: bookings.filter(b => b.status === 'Pending').slice(0, 5),
        upcomingEvents: bookings.filter(b => b.status === 'Confirmed').slice(0, 5),
        awaitingPayment: bookings.filter(b => b.status === 'Completed' && b.paymentStatus !== 'Paid'),
        revenueSeries: [], // Need aggregation
        currentMonthRevenue: 0,
        revenueGrowth: 0,
        pipeline: [],
        packages: packages.map(p => ({
            id: p._id.toString(),
            title: p.name,
            status: 'published'
        }))
      });
    });

    // ---------------------------------------------------------
    // Manager Decision API
    // ---------------------------------------------------------
    app.post('/api/manager/bookings/:id/decision', verifyToken, verifyRole(['manager']), async (req, res) => {
        const bookingId = toObjectId(req.params.id);
        if (!bookingId) {
          return res.status(400).send({ message: 'Invalid booking id' });
        }
        const { decision } = req.body;
        const normalized = typeof decision === 'string' ? decision.toLowerCase() : '';
        if (!['confirmed', 'rejected'].includes(normalized)) {
          return res.status(400).send({ message: 'Invalid decision. Must be confirmed or rejected' });
        }

        const booking = await bookingsCollection.findOne({ _id: bookingId });
        if (!booking) {
          return res.status(404).send({ message: 'Booking not found' });
        }

        const user = await usersCollection.findOne({ email: req.user.email });
        if (booking.managerId && booking.managerId !== user._id.toString()) {
          return res.status(403).send({ message: 'Forbidden: You do not manage this booking' });
        }

        if (booking.status && booking.status.toLowerCase() !== 'pending') {
          return res.status(400).send({ message: `Cannot change decision for booking already in status: ${booking.status}` });
        }

        const status = normalized === 'confirmed' ? 'Confirmed' : 'Rejected';
        const result = await bookingsCollection.updateOne({ _id: bookingId }, { $set: { status: status, updatedAt: new Date() } });
        res.send({ message: `Booking successfully ${normalized}`, modifiedCount: result.modifiedCount });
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
