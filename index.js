require("dotenv").config();
const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const stripe = require("stripe")(process.env.STRIPE_SECRET_KEY);
const admin = require("firebase-admin");
const { MongoClient, ServerApiVersion, ObjectId } = require("mongodb");
const path = require("path");
const fs = require("fs");

// Firebase Admin Initialization
const serviceAccount = require("./serviceAccountKey.json");
admin.initializeApp({
  credential: admin.credential.cert(serviceAccount),
});

//  JWT secret (fallback if not provided)
const JWT_SECRET = process.env.JWT_SECRET || "fallback-secret";

//  MongoDB Connection
const uri = process.env.MONGODB_URI;
const client = new MongoClient(uri, {
  serverApi: { version: ServerApiVersion.v1, strict: true, deprecationErrors: true },
});

let db;
const app = express();
const port = process.env.PORT || 5000;

//  Middleware
app.use(cors());
app.use(express.json());

//  Firebase Token Verification
const verifyFirebaseToken = async (req, res, next) => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).json({ error: "Unauthorized" });
  }

  const token = authHeader.split(" ")[1];
  try {
    const decoded = await admin.auth().verifyIdToken(token);
    req.decodedUser = decoded;
    next();
  } catch (err) {
    return res.status(403).json({ error: "Forbidden" });
  }
};

//  Check if current user is Admin
const verifyAdmin = async (req, res, next) => {
  const user = await db.collection("users").findOne({ email: req.decodedUser.email });
  if (!user || user.role !== "admin") {
    return res.status(403).json({ error: "Admin access required" });
  }
  next();
};

//  API Routes
app.get("/", (req, res) => {
  res.send("✅ BloodBridge API is running...");
});

//  JWT issuing route
app.post("/jwt", async (req, res) => {
  const { token } = req.body;
  try {
    const decoded = await admin.auth().verifyIdToken(token);
    const customToken = jwt.sign(
      { uid: decoded.uid, email: decoded.email },
      JWT_SECRET,
      { expiresIn: "7d" }
    );
    res.json({ token: customToken });
  } catch (err) {
    res.status(403).json({ message: "Invalid token" });
  }
});

//  Connect DB and define routes
async function run() {
  try {
    await client.connect();
    db = client.db("bloodBridgeDB");
    console.log(" MongoDB Connected");

    const usersCollection = db.collection("users");
    const donationsCollection = db.collection("donations");
    const blogsCollection = db.collection("blogs");
    const fundsCollection = db.collection("funds");

    //  Users
    app.post("/users", async (req, res) => {
      try {
        const user = req.body;
        const existingUser = await usersCollection.findOne({ email: user.email });
        if (existingUser) return res.status(409).json({ message: "User already exists" });
        user.createdAt = new Date();
        const result = await usersCollection.insertOne(user);
        res.status(201).json({ message: "User created", insertedId: result.insertedId });
      } catch (error) {
        res.status(500).json({ message: "Server error" });
      }
    });

    app.get("/users", verifyFirebaseToken, async (req, res) => {
      try {
        const { status, page = 1, limit = 10 } = req.query;
        const query = status && status !== "all" ? { status } : {};
        const skip = (parseInt(page) - 1) * parseInt(limit);
        const total = await usersCollection.countDocuments(query);
        const users = await usersCollection.find(query).sort({ createdAt: -1 }).skip(skip).limit(parseInt(limit)).toArray();
        res.json({ data: users, total });
      } catch (err) {
        res.status(500).json({ error: "Server error" });
      }
    });

    app.get("/users/:email", verifyFirebaseToken, async (req, res) => {
      const user = await usersCollection.findOne({ email: req.params.email });
      if (!user) return res.status(404).json({ message: "User not found" });
      res.json(user);
    });

    app.patch("/users/:email", verifyFirebaseToken, async (req, res) => {
      const { email } = req.params;
      const updateData = req.body;
      const result = await usersCollection.updateOne({ email }, { $set: updateData });
      res.json({ message: "User updated" });
    });

    app.patch("/users/:email/status", verifyFirebaseToken, verifyAdmin, async (req, res) => {
      const { email } = req.params;
      const { status } = req.body;
      await usersCollection.updateOne({ email }, { $set: { status } });
      res.json({ message: "Status updated" });
    });

    app.patch("/users/:email/role", verifyFirebaseToken, verifyAdmin, async (req, res) => {
      const { email } = req.params;
      const { role } = req.body;
      await usersCollection.updateOne({ email }, { $set: { role } });
      res.json({ message: "Role updated" });
    });

    //  Donations
    app.get("/donations", verifyFirebaseToken, async (req, res) => {
      const { email, status, page = 1, limit = 10 } = req.query;
      const query = {};
      if (email) query.requesterEmail = email;
      if (status) query.status = status;
      const skip = (parseInt(page) - 1) * parseInt(limit);
      const total = await donationsCollection.countDocuments(query);
      const donations = await donationsCollection.find(query).sort({ createdAt: -1 }).skip(skip).limit(parseInt(limit)).toArray();
      res.json({ data: donations, total });
    });

    app.post("/donations", verifyFirebaseToken, async (req, res) => {
      const donation = req.body;
      donation.createdAt = new Date();
      const user = await usersCollection.findOne({ email: donation.requesterEmail });
      if (!user || user.status === "blocked") return res.status(403).json({ error: "Access denied" });
      const result = await donationsCollection.insertOne(donation);
      res.status(201).json({ message: "Donation request created", id: result.insertedId });
    });

    app.patch("/donations/:id/status", verifyFirebaseToken, async (req, res) => {
      const { id } = req.params;
      const { status, donorName, donorEmail } = req.body;
      await donationsCollection.updateOne(
        { _id: new ObjectId(id) },
        { $set: { status, donorName, donorEmail } }
      );
      res.json({ message: "Donation status updated" });
    });

    //  Blogs
    app.get("/blogs", async (req, res) => {
      const { status, search, page = 1, limit = 6 } = req.query;
      const query = {};
      if (status) query.status = status;
      if (search) {
        query.$or = [
          { title: { $regex: search, $options: "i" } },
          { content: { $regex: search, $options: "i" } }
        ];
      }
      const total = await blogsCollection.countDocuments(query);
      const blogs = await blogsCollection.find(query).sort({ createdAt: -1 }).skip((parseInt(page) - 1) * parseInt(limit)).limit(parseInt(limit)).toArray();
      res.json({ data: blogs, total });
    });

    app.post("/blogs", verifyFirebaseToken, async (req, res) => {
      const { title, thumbnail, content } = req.body;
      const newBlog = {
        title, thumbnail, content, status: "draft", authorEmail: req.decodedUser.email, createdAt: new Date()
      };
      await blogsCollection.insertOne(newBlog);
      res.status(201).json({ message: "Blog created" });
    });

    app.patch("/blogs/:id/status", verifyFirebaseToken, verifyAdmin, async (req, res) => {
      const { id } = req.params;
      const { status } = req.body;
      await blogsCollection.updateOne({ _id: new ObjectId(id) }, { $set: { status } });
      res.json({ message: "Blog status updated" });
    });

    app.delete("/blogs/:id", verifyFirebaseToken, verifyAdmin, async (req, res) => {
      await blogsCollection.deleteOne({ _id: new ObjectId(req.params.id) });
      res.json({ message: "Blog deleted" });
    });

    //  Funds + Stripe Payment
    app.post("/create-payment-intent", verifyFirebaseToken, async (req, res) => {
      console.log("➡️ Hit /create-payment-intent route");
  const { amount } = req.body;
  console.log("➡️ Amount received:", amount);
      if (!amount || amount <= 0) return res.status(400).json({ error: "Invalid amount" });
      const paymentIntent = await stripe.paymentIntents.create({
        amount: amount * 100,
        currency: "usd",
        automatic_payment_methods: { enabled: true }
      });
      res.send({ clientSecret: paymentIntent.client_secret });
    });

    app.get("/funds", verifyFirebaseToken, async (req, res) => {
      const { page = 1, limit = 10 } = req.query;
      const skip = (parseInt(page) - 1) * parseInt(limit);
      const currentUser = await usersCollection.findOne({ email: req.decodedUser.email });
      const query = (currentUser.role === "admin" || currentUser.role === "volunteer") ? {} : { email: req.decodedUser.email };
      const total = await fundsCollection.countDocuments(query);
      const funds = await fundsCollection.find(query).sort({ createdAt: -1 }).skip(skip).limit(parseInt(limit)).toArray();
      res.json({ data: funds, total });
    });

    //  Save funds after successful payment
app.post("/funds", verifyFirebaseToken, async (req, res) => {
  try {
    const { amount, name, email, paymentId } = req.body;
    if (!amount || amount <= 0 || !email || !paymentId) {
      return res.status(400).json({ error: "Invalid fund data" });
    }

    const newFund = {
      amount,
      name,
      email,
      paymentId,
      createdAt: new Date(),
    };

    const result = await fundsCollection.insertOne(newFund);
    res.status(201).json({ message: "Fund saved", id: result.insertedId });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Server error" });
  }
});


    //  Dashboard Stats Routes
    app.get("/stats", verifyFirebaseToken, async (req, res) => {
      const currentUser = await usersCollection.findOne({ email: req.decodedUser.email });
      if (!currentUser || (currentUser.role !== "admin" && currentUser.role !== "volunteer")) {
        return res.status(403).json({ error: "Forbidden" });
      }
      const totalUsers = await usersCollection.countDocuments();
      const totalDonations = await donationsCollection.countDocuments();
      const totalFundsData = await fundsCollection.aggregate([{ $group: { _id: null, total: { $sum: "$amount" } } }]).toArray();
      const totalFunds = totalFundsData[0]?.total || 0;
      res.json({ totalUsers, totalDonations, totalFunds });
    });


//  Donations Stats by Status (for Pie Chart)
app.get("/donations/stats", verifyFirebaseToken, async (req, res) => {
  try {
    const currentUser = await db.collection("users").findOne({ email: req.decodedUser.email });
    if (!currentUser || (currentUser.role !== "admin" && currentUser.role !== "volunteer")) {
      return res.status(403).json({ error: "Forbidden" });
    }

    const stats = await db.collection("donations").aggregate([
      {
        $group: {
          _id: "$status",
          count: { $sum: 1 }
        }
      }
    ]).toArray();

    res.json(stats);
  } catch (err) {
    console.error("Error in /donations/stats:", err);
    res.status(500).json({ error: "Server error" });
  }
});

//  Funds Stats by Month (for Line Chart)
app.get("/funds/stats", verifyFirebaseToken, async (req, res) => {
  try {
    const currentUser = await db.collection("users").findOne({ email: req.decodedUser.email });
    if (!currentUser || (currentUser.role !== "admin" && currentUser.role !== "volunteer")) {
      return res.status(403).json({ error: "Forbidden" });
    }

    const stats = await db.collection("funds").aggregate([
      {
        $group: {
          _id: {
            year: { $year: "$createdAt" },
            month: { $month: "$createdAt" }
          },
          totalAmount: { $sum: "$amount" }
        }
      },
      { $sort: { "_id.year": 1, "_id.month": 1 } }
    ]).toArray();

    res.json(stats);
  } catch (err) {
    console.error("Error in /funds/stats:", err);
    res.status(500).json({ error: "Server error" });
  }
});


    //  Start Server
    app.listen(port, () => {
      console.log(` Server running at http://localhost:${port}`);
    });
  } catch (err) {
    console.error(" DB connection failed", err);
  }
}

run();
