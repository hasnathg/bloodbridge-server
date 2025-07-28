require("dotenv").config();
const express = require("express");
const jwt = require("jsonwebtoken");
const stripe = require("stripe")(process.env.STRIPE_SECRET_KEY);
const admin = require("firebase-admin");
const { MongoClient, ServerApiVersion, ObjectId } = require("mongodb");

//  Initialize Firebase Admin
admin.initializeApp({
  credential: admin.credential.cert({
    projectId: process.env.FIREBASE_PROJECT_ID,
    clientEmail: process.env.FIREBASE_CLIENT_EMAIL,
    privateKey: process.env.FIREBASE_PRIVATE_KEY.replace(/\\n/g, "\n"),
  }),
});

//  JWT Secret
const JWT_SECRET = process.env.JWT_SECRET || "fallback-secret";

//  MongoDB Connection (with caching for Vercel)
const uri = process.env.MONGODB_URI;
const client = new MongoClient(uri, {
  serverApi: { version: ServerApiVersion.v1, strict: true, deprecationErrors: true },
});

let cachedDb = null;
async function connectDB() {
  if (cachedDb) return cachedDb;
  await client.connect();
  cachedDb = client.db("bloodBridgeDB");
  console.log("✅ MongoDB Connected");
  return cachedDb;
}

//  Collections
const usersCollection = async () => (await connectDB()).collection("users");
const donationsCollection = async () => (await connectDB()).collection("donations");
const blogsCollection = async () => (await connectDB()).collection("blogs");
const fundsCollection = async () => (await connectDB()).collection("funds");

const app = express();
const port = process.env.PORT || 5000;

//  CORS Config 
const allowedOrigins = [
  "https://bloodbridge-donate-blood.web.app", 
  "http://localhost:5173" 
];

app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (allowedOrigins.includes(origin)) {
    res.header("Access-Control-Allow-Origin", origin);
  }
  res.header("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS");
  res.header("Access-Control-Allow-Headers", "Content-Type, Authorization");
  res.header("Access-Control-Allow-Credentials", "true");

  if (req.method === "OPTIONS") {
    return res.sendStatus(200);
  }

  next();
});

app.use(express.json());

//  Firebase Token Verification Middleware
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

//  Verify Admin Middleware
const verifyAdmin = async (req, res, next) => {
  const user = await (await usersCollection()).findOne({ email: req.decodedUser.email });
  if (!user || user.role !== "admin") {
    return res.status(403).json({ error: "Admin access required" });
  }
  next();
};

//  Root Route
app.get("/", (req, res) => {
  res.send("✅ BloodBridge API is running...");
});

// Custom JWT Token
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



//  Create or return existing user 
app.post("/users", async (req, res) => {
  try {
    const collection = await usersCollection();
    const user = req.body;

    if (!user.email) {
      return res.status(400).json({ message: "Email is required" });
    }

    // Check if user already exists
    const existingUser = await collection.findOne({ email: user.email });

    if (existingUser) {
     
      return res.status(200).json({
        message: "User already exists",
        user: existingUser
      });
    }

    // Add timestamps
    user.createdAt = new Date();
    user.role = user.role || "donor"; 
    user.status = user.status || "active"; 

    // Insert new user
    const result = await collection.insertOne(user);

    res.status(201).json({
      message: "User created successfully",
      insertedId: result.insertedId
    });

  } catch (error) {
    console.error("Error creating user:", error);
    res.status(500).json({ message: "Server error" });
  }
});


app.get("/users", verifyFirebaseToken, async (req, res) => {
  const collection = await usersCollection();
  const { status, bloodGroup, district, upazila, role, page = 1, limit = 10 } = req.query;
  const query = {};
  if (status && status !== "all") query.status = status;
  if (bloodGroup) query.bloodGroup = bloodGroup;
  if (district) query.district = district;
  if (upazila) query.upazila = upazila;
  if (role) query.role = role;

  const skip = (parseInt(page) - 1) * parseInt(limit);
  const total = await collection.countDocuments(query);
  const users = await collection.find(query).sort({ createdAt: -1 }).skip(skip).limit(parseInt(limit)).toArray();
  res.json({ data: users, total });
});

app.get("/users/:email", verifyFirebaseToken, async (req, res) => {
  const collection = await usersCollection();
  const user = await collection.findOne({ email: req.params.email });
  if (!user) return res.status(404).json({ message: "User not found" });
  res.json(user);
});

app.patch("/users/:email", verifyFirebaseToken, async (req, res) => {
  const collection = await usersCollection();
  const { email } = req.params;
  const updateData = req.body;
  await collection.updateOne({ email }, { $set: updateData });
  res.json({ message: "User updated" });
});

app.patch("/users/:email/status", verifyFirebaseToken, verifyAdmin, async (req, res) => {
  const collection = await usersCollection();
  const { email } = req.params;
  const { status } = req.body;
  await collection.updateOne({ email }, { $set: { status } });
  res.json({ message: "Status updated" });
});

app.patch("/users/:email/role", verifyFirebaseToken, verifyAdmin, async (req, res) => {
  const collection = await usersCollection();
  const { email } = req.params;
  const { role } = req.body;
  await collection.updateOne({ email }, { $set: { role } });
  res.json({ message: "Role updated" });
});

// Donations

//  Get all donations 
app.get("/donations", verifyFirebaseToken, async (req, res) => {
  try {
    const db = await connectDB();
    const collection = db.collection("donations");

    const { email, status, page = 1, limit = 10 } = req.query;
    const currentUser = await (await usersCollection()).findOne({ email: req.decodedUser.email });

    
    const query = {};
    if (currentUser.role === "donor") {
      query.requesterEmail = req.decodedUser.email;
    } else if (email) {
      query.requesterEmail = email;
    }
    if (status && status !== "all") {
      query.status = status;
    }

    const skip = (parseInt(page) - 1) * parseInt(limit);
    const total = await collection.countDocuments(query);
    const donations = await collection
      .find(query)
      .sort({ createdAt: -1 })
      .skip(skip)
      .limit(parseInt(limit))
      .toArray();

    res.json({ data: donations, total, page: parseInt(page) });
  } catch (err) {
    console.error("Error fetching donations:", err);
    res.status(500).json({ error: "Server error" });
  }
});


app.get("/donations/public", async (req, res) => {
  const collection = await donationsCollection();
  const { bloodGroup, district, upazila, page = 1, limit = 10 } = req.query;
  const query = { status: "pending" };
  if (bloodGroup) query.bloodGroup = bloodGroup;
  if (district) query.recipientDistrict = district;
  if (upazila) query.recipientUpazila = upazila;

  const skip = (parseInt(page) - 1) * parseInt(limit);
  const total = await collection.countDocuments(query);
  const donations = await collection.find(query).sort({ createdAt: -1 }).skip(skip).limit(parseInt(limit)).toArray();
  res.json({ data: donations, total });
});

//  Donation Stats by Status (Admin )
app.get("/donations/stats", verifyFirebaseToken, verifyAdmin, async (req, res) => {
  try {
    const collection = await donationsCollection();
    const stats = await collection.aggregate([
      { $group: { _id: "$status", count: { $sum: 1 } } }
    ]).toArray();

    const formatted = stats.map(s => ({ name: s._id, value: s.count }));
    res.json(formatted);
  } catch (err) {
    console.error("Error fetching stats:", err);
    res.status(500).json({ error: "Server error" });
  }
});

app.get("/donations/:id", verifyFirebaseToken, async (req, res) => {
  const collection = await donationsCollection();
  const { id } = req.params;
  if (!ObjectId.isValid(id)) return res.status(400).json({ error: "Invalid donation ID" });
  const donation = await collection.findOne({ _id: new ObjectId(id) });
  if (!donation) return res.status(404).json({ error: "Donation not found" });
  res.json(donation);
});

app.post("/donations", verifyFirebaseToken, async (req, res) => {
  const collection = await donationsCollection();
  const donation = req.body;
  donation.createdAt = new Date();
  const user = await (await usersCollection()).findOne({ email: donation.requesterEmail });
  if (!user || user.status === "blocked") return res.status(403).json({ error: "Access denied" });
  const result = await collection.insertOne(donation);
  res.status(201).json({ message: "Donation request created", id: result.insertedId });
});

app.patch("/donations/:id/status", verifyFirebaseToken, async (req, res) => {
  const collection = await donationsCollection();
  const { id } = req.params;
  const { status, donorName, donorEmail } = req.body;
  await collection.updateOne({ _id: new ObjectId(id) }, { $set: { status, donorName, donorEmail } });
  res.json({ message: "Donation status updated" });
});

// Blogs
app.get("/blogs", async (req, res) => {
  const collection = await blogsCollection();
  const { status, search, page = 1, limit = 6 } = req.query;
  const query = {};
  if (status) query.status = status;
  if (search) {
    query.$or = [
      { title: { $regex: search, $options: "i" } },
      { content: { $regex: search, $options: "i" } }
    ];
  }
  const total = await collection.countDocuments(query);
  const blogs = await collection.find(query).sort({ createdAt: -1 }).skip((parseInt(page) - 1) * parseInt(limit)).limit(parseInt(limit)).toArray();
  res.json({ data: blogs, total });
});

app.post("/blogs", verifyFirebaseToken, async (req, res) => {
  const collection = await blogsCollection();
  const { title, thumbnail, content } = req.body;
  const newBlog = { title, thumbnail, content, status: "draft", authorEmail: req.decodedUser.email, createdAt: new Date() };
  await collection.insertOne(newBlog);
  res.status(201).json({ message: "Blog created" });
});

//  Get single blog details (published )
app.get("/blogs/:id", async (req, res) => {
  try {
    const collection = await blogsCollection();
    const { id } = req.params;

    if (!ObjectId.isValid(id)) {
      return res.status(400).json({ error: "Invalid blog ID" });
    }

    const blog = await collection.findOne({
      _id: new ObjectId(id),
      status: "published", 
    });

    if (!blog) {
      return res.status(404).json({ error: "Blog not found or not published" });
    }

    res.json(blog);
  } catch (err) {
    console.error("Error fetching blog details:", err);
    res.status(500).json({ error: "Server error" });
  }
});


app.patch("/blogs/:id/status", verifyFirebaseToken, verifyAdmin, async (req, res) => {
  const collection = await blogsCollection();
  const { id } = req.params;
  const { status } = req.body;
  await collection.updateOne({ _id: new ObjectId(id) }, { $set: { status } });
  res.json({ message: "Blog status updated" });
});

app.delete("/blogs/:id", verifyFirebaseToken, verifyAdmin, async (req, res) => {
  try {
    const collection = await blogsCollection();
    const { id } = req.params;

    if (!ObjectId.isValid(id)) {
      return res.status(400).json({ error: "Invalid blog ID" });
    }

    const result = await collection.deleteOne({ _id: new ObjectId(id) });

    if (result.deletedCount === 0) {
      return res.status(404).json({ error: "Blog not found" });
    }

    res.json({ message: "Blog deleted successfully" });
  } catch (error) {
    console.error("Error deleting blog:", error);
    res.status(500).json({ error: "Server error" });
  }
});


//  STRIPE & FUNDS 
app.post("/create-payment-intent", verifyFirebaseToken, async (req, res) => {
  const { amount } = req.body;
  if (!amount || amount <= 0) return res.status(400).json({ error: "Invalid amount" });
  const paymentIntent = await stripe.paymentIntents.create({
    amount: amount * 100,
    currency: "usd",
    automatic_payment_methods: { enabled: true }
  });
  res.send({ clientSecret: paymentIntent.client_secret });
});

//  Fetch funds with pagination
app.get("/funds", verifyFirebaseToken, async (req, res) => {
  try {
    const db = await connectDB();
    const collection = db.collection("funds");

    const { page = 1, limit = 10 } = req.query;
    const skip = (parseInt(page) - 1) * parseInt(limit);

    const currentUser = await (await usersCollection()).findOne({ email: req.decodedUser.email });

    let query = {};
    if (currentUser.role !== "admin" && currentUser.role !== "volunteer") {
      
      query.email = req.decodedUser.email;
    }

    const total = await collection.countDocuments(query);
    const funds = await collection
      .find(query)
      .sort({ createdAt: -1 })
      .skip(skip)
      .limit(parseInt(limit))
      .toArray();

    res.json({ data: funds, total });
  } catch (err) {
    console.error("Error fetching funds:", err);
    res.status(500).json({ error: "Server error" });
  }
});


app.post("/funds", verifyFirebaseToken, async (req, res) => {
  const collection = await fundsCollection();
  const { amount, name, email, paymentId } = req.body;
  if (!amount || amount <= 0 || !email || !paymentId) return res.status(400).json({ error: "Invalid fund data" });
  const newFund = { amount, name, email, paymentId, createdAt: new Date() };
  const result = await collection.insertOne(newFund);
  res.status(201).json({ message: "Fund saved", id: result.insertedId });
});

//  DASHBOARD STATS 
app.get("/stats", verifyFirebaseToken, async (req, res) => {
  const user = await (await usersCollection()).findOne({ email: req.decodedUser.email });
  if (!user || (user.role !== "admin" && user.role !== "volunteer")) {
    return res.status(403).json({ error: "Forbidden" });
  }
  const totalUsers = await (await usersCollection()).countDocuments();
  const totalDonations = await (await donationsCollection()).countDocuments();
  const fundsAgg = await (await fundsCollection()).aggregate([{ $group: { _id: null, total: { $sum: "$amount" } } }]).toArray();
  const totalFunds = fundsAgg[0]?.total || 0;
  res.json({ totalUsers, totalDonations, totalFunds });
});

app.get("/funds/stats", verifyFirebaseToken, async (req, res) => {
  const user = await (await usersCollection()).findOne({ email: req.decodedUser.email });
  if (!user || (user.role !== "admin" && user.role !== "volunteer")) {
    return res.status(403).json({ error: "Forbidden" });
  }
  const stats = await (await fundsCollection()).aggregate([
    {
      $group: {
        _id: { year: { $year: "$createdAt" }, month: { $month: "$createdAt" } },
        totalAmount: { $sum: "$amount" }
      }
    },
    { $sort: { "_id.year": 1, "_id.month": 1 } }
  ]).toArray();
  res.json(stats);
});



// START SERVER 
app.listen(port, () => {
  console.log(`✅ Server running at http://localhost:${port}`);
});
