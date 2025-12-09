require('dotenv').config();
const express = require('express');
const { MongoClient, ObjectId } = require('mongodb');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const cors = require('cors');

const app = express();
const PORT = process.env.PORT || 5000;

// Middleware
app.use(express.json());
app.use(cors());

// DB credentials from .env
const DB_USER = process.env.DB_USER;
const DB_PASSWORD = process.env.DB_PASSWORD;

if (!DB_USER || !DB_PASSWORD) {
  console.error("DB_USER or DB_PASSWORD missing in .env");
  process.exit(1);
}

// Build MongoDB URI (directly)
const MONGO_URI = `mongodb+srv://${DB_USER}:${DB_PASSWORD}@cluster0.n063kih.mongodb.net/blood_donation_db?retryWrites=true&w=majority`;

// JWT secret
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  console.error("JWT_SECRET missing in .env");
  process.exit(1);
}

// MongoDB client
const client = new MongoClient(MONGO_URI); // v5+ no options needed
let usersCollection;

// Start server and connect to DB
async function start() {
  try {
    await client.connect();
    console.log("MongoDB connected ✅");

    const db = client.db("blood_donation_db");
    usersCollection = db.collection("users");

    // ensure email uniqueness
    await usersCollection.createIndex({ email: 1 }, { unique: true });

    app.listen(PORT, () => console.log(`Server running on port ${PORT} 🚀`));
  } catch (err) {
    console.error(err);
    process.exit(1);
  }
}
start();

/** ----------------- HELPERS ----------------- **/

// Create JWT
function createToken(payload) {
  return jwt.sign(payload, JWT_SECRET, { expiresIn: '7d' });
}

// Verify JWT middleware
function verifyToken(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader) return res.status(401).json({ message: "Missing auth token" });
  const token = authHeader.split(" ")[1];
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    if (decoded.status === "blocked") return res.status(403).json({ message: "Account blocked" });
    next();
  } catch {
    return res.status(401).json({ message: "Invalid or expired token" });
  }
}

// Role-based access middleware
function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user || !roles.includes(req.user.role)) return res.status(403).json({ message: "Forbidden" });
    next();
  };
}

/** ----------------- ROUTES ----------------- **/

// Health check
app.get("/", (req, res) => res.send("Blood donation API running ✔️"));

// Register
app.post("/api/auth/register", async (req, res) => {
  try {
    const { email, name, bloodGroup, district, upazila, password, confirm_password, avatarUrl } = req.body;

    if (!email || !name || !bloodGroup || !district || !upazila || !password || !confirm_password) {
      return res.status(400).json({ message: "Missing required fields" });
    }

    if (password !== confirm_password) return res.status(400).json({ message: "Passwords do not match" });

    const existing = await usersCollection.findOne({ email: email.toLowerCase() });
    if (existing) return res.status(409).json({ message: "Email already exists" });

    const hashedPassword = await bcrypt.hash(password, 10);

    const userDoc = {
      email: email.toLowerCase(),
      name,
      avatar: avatarUrl || null,
      bloodGroup,
      district,
      upazila,
      password: hashedPassword,
      role: "donor",
      status: "active",
      createdAt: new Date()
    };

    const result = await usersCollection.insertOne(userDoc);
    const token = createToken({ id: result.insertedId.toString(), role: "donor", status: "active" });

    res.status(201).json({ message: "User registered", token });
  } catch (err) {
    console.error(err);
    if (err.code === 11000) return res.status(409).json({ message: "Email already in use" });
    res.status(500).json({ message: "Server error" });
  }
});

// Login
app.post("/api/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ message: "Provide email and password" });

    const user = await usersCollection.findOne({ email: email.toLowerCase() });
    if (!user) return res.status(401).json({ message: "Invalid credentials" });

    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.status(401).json({ message: "Invalid credentials" });
    if (user.status === "blocked") return res.status(403).json({ message: "Account blocked" });

    const token = createToken({ id: user._id.toString(), role: user.role, status: user.status });

    res.json({
      message: "Login successful",
      token,
      user: {
        id: user._id,
        email: user.email,
        name: user.name,
        avatar: user.avatar,
        role: user.role,
        status: user.status
      }
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: "Server error" });
  }
});

// Get current user
app.get("/api/auth/me", verifyToken, async (req, res) => {
  const user = await usersCollection.findOne({ _id: new ObjectId(req.user.id) }, { projection: { password: 0 } });
  if (!user) return res.status(404).json({ message: "User not found" });
  res.json({ user });
});

// ADMIN: get all users
app.get("/api/users", verifyToken, requireRole("admin"), async (req, res) => {
  const users = await usersCollection.find({}, { projection: { password: 0 } }).toArray();
  res.json({ users });
});

// ADMIN: update user role
app.put("/api/users/:id/role", verifyToken, requireRole("admin"), async (req, res) => {
  const { role } = req.body;
  if (!["admin", "donor", "volunteer"].includes(role)) return res.status(400).json({ message: "Invalid role" });

  const result = await usersCollection.updateOne({ _id: new ObjectId(req.params.id) }, { $set: { role } });
  if (result.matchedCount === 0) return res.status(404).json({ message: "User not found" });

  res.json({ message: "Role updated" });
});

// ADMIN: update user status
app.put("/api/users/:id/status", verifyToken, requireRole("admin"), async (req, res) => {
  const { status } = req.body;
  if (!["active", "blocked"].includes(status)) return res.status(400).json({ message: "Invalid status" });

  const result = await usersCollection.updateOne({ _id: new ObjectId(req.params.id) }, { $set: { status } });
  if (result.matchedCount === 0) return res.status(404).json({ message: "User not found" });

  res.json({ message: "Status updated" });
});

// ++++++++++++++++++++

// Get all pending requests
app.get("/donation-requests", async (req, res) => {
  try {
    const requests = await db
      .collection("donationRequests")
      .find({ status: "pending" })
      .toArray();

    res.json(requests);
  } catch (error) {
    res.status(500).json({ message: "Server Error" });
  }
});

// Get Single Request Details
app.get("/donation-requests/:id", async (req, res) => {
  try {
    const id = req.params.id;
    const request = await db
      .collection("donationRequests")
      .findOne({ _id: new ObjectId(id) });

    if (!request)
      return res.status(404).json({ message: "Request not found" });

    res.json(request);
  } catch (error) {
    res.status(500).json({ message: "Server Error" });
  }
});


// Placeholder: Volunteer donation request creation
app.post("/api/donation-requests", verifyToken, requireRole("volunteer", "admin"), async (req, res) => {
  res.json({ message: "Donation request created (placeholder)" });
});