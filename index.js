require("dotenv").config();

const stripe = require("stripe")(process.env.STRIPE_SECRET_KEY);

const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const admin = require("firebase-admin");
const { MongoClient, ServerApiVersion, ObjectId } = require("mongodb");
const fs = require("fs");
const path = require("path");

// Firebase Admin SDK setup
const serviceAccount = require("./serviceAccountKey.json");

admin.initializeApp({
  credential: admin.credential.cert(serviceAccount),
});

// JWT secret from .env or fallback 
const JWT_SECRET = process.env.JWT_SECRET || "fallback-dev-secret";

// MongoDB Atlas setup
const uri = process.env.MONGODB_URI;
const client = new MongoClient(uri);
let db;

const app = express();
const port = process.env.PORT || 5000;

// Middleware
app.use(cors());
app.use(express.json());


const verifyFirebaseToken = async (req, res, next) => {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).json({ error: "Unauthorized" });
  }

  const token = authHeader.split(" ")[1];

  try {
    const decoded = await admin.auth().verifyIdToken(token);
    req.decodedUser = decoded; // Store user info on request object
    next();
  } catch (err) {
    console.error("JWT verification failed:", err);
    res.status(403).json({ error: "Forbidden" });
  }
};


    // JWT issuing route 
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
    console.error("Token verification failed", err);
    res.status(403).json({ message: "Invalid token" });
  }
});

// Connect to MongoDB and start server
async function run() {
  try {
    await client.connect();
    db = client.db("bloodBridgeDB"); 
    console.log("MongoDB Connected");

    app.get("/", (req, res) => {
    res.send("BloodBridge API is running.");
    });

    // protected route using Firebase JWT
    app.get("/api/protected", async (req, res) => {
      const authHeader = req.headers.authorization;
      if (!authHeader || !authHeader.startsWith("Bearer ")) {
        return res.status(401).json({ error: "Unauthorized" });
      }

      const token = authHeader.split(" ")[1];

      try {
        const decodedToken = await admin.auth().verifyIdToken(token);
        res.status(200).json({ message: "Authorized", user: decodedToken });
      } catch (error) {
        console.error("JWT verification failed", error);
        res.status(403).json({ error: "Forbidden" });
      }
    });

    

    // Save user to MongoDB
    app.post("/users", async (req, res) => {
        try {
            const user = req.body;
            const usersCollection = db.collection("users");

            const existingUser = await usersCollection.findOne({ email: user.email });
            if (existingUser) {
            return res.status(409).json({ message: "User already exists" });
            }

            const result = await usersCollection.insertOne(user);
            res.status(201).json({ message: "User created", insertedId: result.insertedId });
        } catch (error) {
            console.error("Error saving user:", error);
            res.status(500).json({ message: "Server error" });
        }
        });


        // Get all users with pagination and filter
  app.get("/users", verifyFirebaseToken, async (req, res) => {
   try {
    const usersCollection = db.collection("users");
    const { status, page = 1, limit = 10 } = req.query;

    const query = {};
    if (status && status !== "all") {
      query.status = status;
    }

    const pageNum = parseInt(page);
    const limitNum = parseInt(limit);
    const skip = (pageNum - 1) * limitNum;

    const total = await usersCollection.countDocuments(query);
    const users = await usersCollection
      .find(query)
      .sort({ createdAt: -1 })
      .skip(skip)
      .limit(limitNum)
      .toArray();

    res.json({
      data: users,
      total,
      page: pageNum,
      limit: limitNum,
    });
  } catch (err) {
    console.error("Error fetching users:", err);
    res.status(500).json({ error: "Server error" });
  }
});

        app.get("/users/:email", async (req, res) => {
        const email = req.params.email;
        const usersCollection = db.collection("users");
        const user = await usersCollection.findOne({ email });

        if (!user) {
            return res.status(404).json({ message: "User not found" });
        }

        res.status(200).json(user);
        });


        

  app.patch("/users/:email", verifyFirebaseToken, async (req, res) => {
  const email = req.params.email;
  const updateData = req.body;
  try {
    const usersCollection = db.collection("users");
    const result = await usersCollection.updateOne(
      { email },
      { $set: updateData }
    );
    res.status(200).json({ message: "User updated" });
  } catch (err) {
    console.error("Error updating user:", err);
    res.status(500).json({ error: "Server error" });
  }
});


//  Update user status (block/unblock)
app.patch("/users/:email/status", verifyFirebaseToken, async (req, res) => {
  try {
    const usersCollection = db.collection("users");
    const admins = await usersCollection.findOne({ email: req.decodedUser.email });

    if (!admins || admins.role !== "admin") {
      return res.status(403).json({ error: "Forbidden: Admins only" });
    }

    const email = req.params.email;
    const { status } = req.body;

    const result = await usersCollection.updateOne(
      { email },
      { $set: { status } }
    );

    if (result.modifiedCount === 0) {
      return res.status(404).json({ message: "User not found or unchanged" });
    }

    res.json({ message: "Status updated" });
  } catch (err) {
    console.error("Error updating status:", err);
    res.status(500).json({ error: "Server error" });
  }
});

//  Update user role 
app.patch("/users/:email/role", verifyFirebaseToken, async (req, res) => {
  try {
    const usersCollection = db.collection("users");
    const admins = await usersCollection.findOne({ email: req.decodedUser.email });

    if (!admins || admins.role !== "admin") {
      return res.status(403).json({ error: "Forbidden: Admins only" });
    }

    const email = req.params.email;
    const { role } = req.body;

    const result = await usersCollection.updateOne(
      { email },
      { $set: { role } }
    );

    if (result.modifiedCount === 0) {
      return res.status(404).json({ message: "User not found or unchanged" });
    }

    res.json({ message: "Role updated" });
  } catch (err) {
    console.error("Error updating role:", err);
    res.status(500).json({ error: "Server error" });
  }
});


  app.get("/donations", verifyFirebaseToken, async (req, res) =>  { 
  try{
  const { email, status, limit, page } = req.query;
    const query = {};

  if (email) query.requesterEmail = email;
    if (status) query.status = status;

    const limitNum = parseInt(limit) || 10;
    const pageNum = parseInt(page) || 1;
    const skip = (pageNum - 1) * limitNum;

  const donationsCollection = db.collection("donations");

    const totalCount = await donationsCollection.countDocuments(query);
     const cursor = donationsCollection.find(query).sort({ createdAt: -1 });

     const donations = await cursor.skip(skip).limit(limitNum).toArray();

      res.json({
      data: donations,
      total: totalCount,
      page: pageNum,
      limit: limitNum,
    });
  } catch (err) {
    console.error("Error fetching donations:", err);
    res.status(500).json({ error: "Server error" });
  }
});


// Create Donation Request 
app.post("/donations", verifyFirebaseToken, async (req, res) => {
  try {
    const donationsCollection = db.collection("donations");
    const usersCollection = db.collection("users");

    const donation = req.body;


    const user = await usersCollection.findOne({ email: donation.requesterEmail });

    if (!user || user.status === "blocked") {
      return res.status(403).json({ error: "Access denied. You are blocked." });
    }

    const result = await donationsCollection.insertOne(donation);
    res.status(201).json({ message: "Donation request created", insertedId: result.insertedId });
  } catch (err) {
    console.error("Failed to create donation:", err);
    res.status(500).json({ error: "Server error" });
  }
});

// Get single donation request
app.get("/donations/:id", verifyFirebaseToken, async (req, res) => {
  const id = req.params.id;
  const donationsCollection = db.collection("donations");

  try {
    const donation = await donationsCollection.findOne({ _id: new ObjectId(id) });
    if (!donation) {
      return res.status(404).json({ error: "Donation request not found" });
    }
    res.status(200).json(donation);
  } catch (err) {
    console.error("Error fetching donation:", err);
    res.status(500).json({ error: "Server error" });
  }
});

// Update donation request
app.put("/donations/:id", verifyFirebaseToken, async (req, res) => {
  const id = req.params.id;
  const updateData = req.body;
  

  try {
    const donationsCollection = db.collection("donations");
    const result = await donationsCollection.updateOne(
      { _id: new ObjectId(id) },
      { $set: updateData }
    );

    if (result.modifiedCount === 1) {
      res.status(200).json({ message: "Donation request updated" });
    } else {
      res.status(404).json({ message: "Donation not found or not modified" });
    }
  } catch (err) {
    console.error("Update donation error:", err.message);
    res.status(500).json({ message: "Internal Server Error" });
  }
});

app.patch("/donations/:id/status", verifyFirebaseToken, async (req, res) => {
  try {
    const id = req.params.id;
    const { status, donorName, donorEmail } = req.body;

    const donationsCollection = db.collection("donations");

    const result = await donationsCollection.updateOne(
      { _id: new ObjectId(id) },
      {
        $set: {
          status,
          donorName,
          donorEmail,
        },
      }
    );

    if (result.modifiedCount === 0) {
      return res.status(404).json({ message: "Donation not updated" });
    }

    res.json({ message: "Donation updated" });
  } catch (err) {
    console.error("Update error:", err);
    res.status(500).json({ error: "Server error" });
  }
});



// DELETE a donation
app.delete("/donations/:id", verifyFirebaseToken, async (req, res) => {
  const { id } = req.params;
  const result = await db
    .collection("donations")
    .deleteOne({ _id: new ObjectId(id) });
  res.status(200).json({ deleted: result.deletedCount > 0 });
});


const blogsCollection = db.collection("blogs");

app.get("/blogs", async (req, res) => {
  try {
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

    const blogs = await blogsCollection
      .find(query)
      .sort({ createdAt: -1 })
      .skip((parseInt(page) - 1) * parseInt(limit))
      .limit(parseInt(limit))
      .toArray();

    res.status(200).json({ data: blogs, total });
  } catch (err) {
    console.error("Error fetching blogs:", err);
    res.status(500).json({ error: "Server error" });
  }
});


app.get("/blogs/:id", async (req, res) => {
  try {
    const blog = await db
      .collection("blogs")
      .findOne({ _id: new ObjectId(req.params.id) });

    if (!blog) {
      return res.status(404).json({ error: "Blog not found" });
    }

    res.status(200).json(blog);
  } catch (err) {
    console.error("Error fetching blog details:", err);
    res.status(500).json({ error: "Server error" });
  }
});



app.post("/blogs", verifyFirebaseToken, async (req, res) => {
  try {
    const { title, thumbnail, content } = req.body;

    const newBlog = {
      title,
      thumbnail,
      content,
      status: "draft", // default
      authorEmail: req.decodedUser.email,
      createdAt: new Date(),
    };

    const result = await blogsCollection.insertOne(newBlog);

    res.status(201).json({ message: "Blog created", id: result.insertedId });
  } catch (err) {
    console.error("Error creating blog:", err);
    res.status(500).json({ error: "Server error" });
  }
});

app.patch("/blogs/:id/status", verifyFirebaseToken, async (req, res) => {
  try {
    const blogsCollection = db.collection("blogs");
    const usersCollection = db.collection("users");
    const { id } = req.params;
    const { status } = req.body;

    // Get current user
    const user = await usersCollection.findOne({ email: req.decodedUser.email });
    if (!user || user.role !== "admin") {
      return res.status(403).json({ error: "Forbidden: Admins only" });
    }

    const validStatuses = ["draft", "published"];
if (!validStatuses.includes(status)) {
  return res.status(400).json({ error: "Invalid status value" });
}

    const result = await blogsCollection.updateOne(
      { _id: new ObjectId(id) },
      { $set: { status } }
    );

    if (result.modifiedCount === 0) {
      return res.status(404).json({ error: "Blog not found or not updated" });
    }

    res.json({ message: "Blog status updated", modifiedCount: result.modifiedCount });
  } catch (err) {
    console.error("PATCH blog status error:", err);
    res.status(500).json({ error: "Server error" });
  }
});


app.delete("/blogs/:id", verifyFirebaseToken, async (req, res) => {
  try {
    const blogsCollection = db.collection("blogs");
    const usersCollection = db.collection("users");
    const { id } = req.params;

    // Check role
    const user = await usersCollection.findOne({ email: req.decodedUser.email });
    if (!user || user.role !== "admin") {
      return res.status(403).json({ error: "Forbidden: Admins only" });
    }

    const result = await blogsCollection.deleteOne({ _id: new ObjectId(id) });

    if (result.deletedCount === 0) {
      return res.status(404).json({ error: "Blog not found or already deleted" });
    }

    res.json({ message: "Blog deleted", deletedCount: result.deletedCount });
  } catch (err) {
    console.error("DELETE blog error:", err);
    res.status(500).json({ error: "Server error" });
  }
});

// Create Payment Intent
app.post("/create-payment-intent", verifyFirebaseToken, async (req, res) => {
  try {
    const { amount } = req.body; // in USD
     if (!amount || amount <= 0) {
      return res.status(400).json({ error: "Invalid amount" });
    }
    const paymentIntent = await stripe.paymentIntents.create({
      amount: amount * 100, // convert to cents
      currency: "usd",
      automatic_payment_methods: { enabled: true },
    });
    res.send({ clientSecret: paymentIntent.client_secret });
  } catch (err) {
    console.error("Stripe error:", err);
    res.status(500).json({ error: "Payment failed" });
  }
});

// Store fund details
app.post("/funds", verifyFirebaseToken, async (req, res) => {
  try {
    const usersCollection = db.collection("users");
    const currentUser = await usersCollection.findOne({ email: req.decodedUser.email });

    const { amount, paymentId } = req.body;
    if (!amount || !paymentId) {
      return res.status(400).json({ error: "Missing data" });
    }
    const fundData = {
      name: currentUser.name,
      email: currentUser.email,
      amount,
      paymentId,
      createdAt: new Date(),
    };

    const result = await db.collection("funds").insertOne(fundData);
    res.status(201).json({ message: "Funding saved", id: result.insertedId });
  } catch (err) {
    console.error("Error saving fund:", err);
    res.status(500).json({ error: "Server error" });
  }
});

// Fetch funds with role-based access
app.get("/funds", verifyFirebaseToken, async (req, res) => {
  try {
    const { page = 1, limit = 10 } = req.query;
    const skip = (parseInt(page) - 1) * parseInt(limit);

    const usersCollection = db.collection("users");
    const currentUser = await usersCollection.findOne({ email: req.decodedUser.email });

    const query =
      currentUser.role === "admin" || currentUser.role === "volunteer"
        ? {}
        : { email: req.decodedUser.email };

    const total = await db.collection("funds").countDocuments(query);

    const funds = await db
      .collection("funds")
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

//  Total funds for dashboard stats
app.get("/funds/total", async (req, res) => {
  try {
    const result = await db
      .collection("funds")
      .aggregate([{ $group: { _id: null, total: { $sum: "$amount" } } }])
      .toArray();

    res.json({ total: result[0]?.total || 0 });
  } catch (err) {
    console.error("Error calculating total funds:", err);
    res.status(500).json({ error: "Server error" });
  }
});


//  Fetch funds with role-based access
app.get("/funds", verifyFirebaseToken, async (req, res) => {
  try {
    const { page = 1, limit = 10 } = req.query;
    const skip = (parseInt(page) - 1) * parseInt(limit);

    const usersCollection = db.collection("users");
    const currentUser = await usersCollection.findOne({ email: req.decodedUser.email });

    const query =
      currentUser.role === "admin" || currentUser.role === "volunteer"
        ? {}
        : { email: req.decodedUser.email };

    const total = await db.collection("funds").countDocuments(query);

    const funds = await db
      .collection("funds")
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

//  Total funds for dashboard stats
app.get("/funds/total", async (req, res) => {
  try {
    const result = await db
      .collection("funds")
      .aggregate([{ $group: { _id: null, total: { $sum: "$amount" } } }])
      .toArray();

    res.json({ total: result[0]?.total || 0 });
  } catch (err) {
    console.error("Error calculating total funds:", err);
    res.status(500).json({ error: "Server error" });
  }
});





    // Start server
    app.listen(port, () => {
      console.log(`Server running at http://localhost:${port}`);
    });
  } catch (err) {
    console.error("Failed to connect to MongoDB", err);
  }
}

run();
