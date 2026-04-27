import express from "express";
import jwt from "jsonwebtoken";
import dotenv from "dotenv";
import fs from "fs";

const PRIVATE_KEY = fs.readFileSync("./private.key", "utf8");
const PUBLIC_KEY = fs.readFileSync("./public.key", "utf8");

dotenv.config();

const app = express();
app.use(express.json());

const SECRET = process.env.JWT_SECRET;

// Fake user (replace with DB later)
const user = {
  id: 1,
  username: "bala",
  password: "1234"
};


// ---------------- LOGIN (SIGN TOKEN) ----------------
app.post("/login", (req, res) => {
  const { username, password } = req.body;

  // basic validation
  if (!username || !password) {
    return res.status(400).json({ msg: "Missing credentials" });
  }

  // check user
  if (username !== user.username || password !== user.password) {
    return res.status(401).json({ msg: "Invalid credentials" });
  }

  // payload (DO NOT put sensitive data)
  const payload = {
    userId: user.id,
    role: "user"
  };

  // create token
  const token = jwt.sign(payload, PRIVATE_KEY, {
    algorithm: "RS256",
    expiresIn: "1m"
  });

  res.json({ token });
});


// ---------------- MIDDLEWARE (VERIFY TOKEN) ----------------
function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization;

  if (!authHeader) {
    return res.status(401).json({ msg: "No token provided" });
  }

  const token = authHeader.split(" ")[1];
 
  try {
    const decoded = jwt.verify(token, PUBLIC_KEY,{algorithms:["RS256"]});

    req.user = decoded; // attach payload
    next();
  } catch (err) {
    return res.status(403).json({ msg: "Invalid or expired token" });
  }
  console.log("HEADERS:", req.headers);
console.log("AUTH HEADER:", req.headers.authorization);
}


// ---------------- PROTECTED ROUTE ----------------
app.get("/profile", authMiddleware, (req, res) => {
  res.json({
    msg: "Protected data accessed",
    user: req.user
  });
});


// ---------------- BASIC ROOT ----------------
app.get("/", (req, res) => {
  res.send("JWT Auth Server Running");
});


// ---------------- START SERVER ----------------
app.listen(3001, () => {
  console.log("Server running on http://localhost:3001");
});