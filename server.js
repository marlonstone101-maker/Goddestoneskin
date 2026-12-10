"use strict";

require("dotenv").config();

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const hpp = require("hpp");
const rateLimit = require("express-rate-limit");
const multer = require("multer");

const app = express();
const PORT = Number(process.env.PORT) || 4000;
const IS_PROD = process.env.NODE_ENV === "production";

const ADMIN_PASSCODE = process.env.ADMIN_PASSCODE || "4047";
const ADMIN_TOKEN_SECRET =
  process.env.ADMIN_TOKEN_SECRET || crypto.randomBytes(32).toString("hex");
const TOKEN_TTL_SECONDS = 60 * 60 * 4;

const ALLOWED_ORIGINS = new Set(
  (
    process.env.ALLOWED_ORIGINS ||
    "http://127.0.0.1:5500,http://localhost:5500,https://godesstoneskincare.com"
  )
    .split(",")
    .map((origin) => origin.trim())
    .filter(Boolean)
);

const UPLOADS_DIR = path.join(__dirname, "uploads");
if (!fs.existsSync(UPLOADS_DIR)) fs.mkdirSync(UPLOADS_DIR, { recursive: true });

const JMD_TO_USD_RATE = 155;
const KINGSTON_JMD_BASE = 1000;
const PORTMORE_SPANISH_TOWN_JMD_BASE = 2000;
const OTHER_JAMAICA_USD_BASE = 10;
const WORLDWIDE_USD_BASE = 35;

const orders = new Map();

app.set("trust proxy", 1);
app.disable("x-powered-by");

app.use(
  helmet({
    crossOriginResourcePolicy: { policy: "cross-origin" },
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'unsafe-inline'", "https:"],
        scriptSrcAttr: ["'unsafe-inline'"],
        styleSrc: ["'self'", "'unsafe-inline'", "https:"],
        fontSrc: ["'self'", "data:", "https:"],
        imgSrc: ["'self'", "data:", "blob:", "https:"],
        mediaSrc: ["'self'", "data:", "blob:", "https:"],
        connectSrc: ["'self'", "https:", "http://localhost:3000", "http://127.0.0.1:3000"]
      }
    }
  })
);

app.use(
  cors({
    origin(origin, callback) {
      if (!origin || ALLOWED_ORIGINS.has(origin)) {
        return callback(null, true);
      }
      return callback(new Error("CORS origin not allowed"), false);
    },
    methods: ["GET", "POST", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization"],
    credentials: false,
    maxAge: 600
  })
);

const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 120,
  standardHeaders: true,
  legacyHeaders: false,
  message: { ok: false, error: "Too many requests. Please try again shortly." }
});

const adminAuthLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { ok: false, error: "Too many passcode attempts. Try again in 15 minutes." }
});

app.use("/api", apiLimiter);
app.use(express.json({ limit: "15mb", strict: true }));
app.use(express.urlencoded({ extended: true }));

app.use(express.static(__dirname));
app.use("/uploads", express.static(UPLOADS_DIR));

app.get("/", (_req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

const upload = multer({
  storage: multer.diskStorage({
    destination: (_req, _file, cb) => cb(null, UPLOADS_DIR),
    filename: (_req, file, cb) => {
      const ext = path.extname(file.originalname).toLowerCase() || ".jpg";
      cb(null, `${Date.now()}-${crypto.randomBytes(4).toString("hex")}${ext}`);
    }
  }),
  limits: { fileSize: 8 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    if (!file.mimetype.startsWith("image/")) {
      return cb(new Error("Only image files are allowed."));
    }
    cb(null, true);
  }
});

app.use((err, req, res, next) => {
  if (err?.type === "entity.parse.failed") {
    return res.status(400).json({ ok: false, error: "Invalid JSON payload." });
  }
  if (err?.message === "CORS origin not allowed") {
    return res.status(403).json({ ok: false, error: "Origin not permitted." });
  }
  return next(err);
});

function cleanText(value, maxLen = 300) {
  if (typeof value !== "string") return "";
  return value.replace(/[\u0000-\u001F\u007F]/g, "").trim().slice(0, maxLen);
}

function roundMoney(num) {
  return Math.round((Number(num) + Number.EPSILON) * 100) / 100;
}

function passcodesMatch(input, expected) {
  const a = Buffer.from(String(input), "utf8");
  const b = Buffer.from(String(expected), "utf8");
  return a.length > 0 && a.length === b.length && crypto.timingSafeEqual(a, b);
}

function signAdminToken() {
  const exp = Math.floor(Date.now() / 1000) + TOKEN_TTL_SECONDS;
  const payload = Buffer.from(JSON.stringify({ role: "admin", exp })).toString("base64url");
  const sig = crypto
    .createHmac("sha256", ADMIN_TOKEN_SECRET)
    .update(payload)
    .digest("base64url");
  return `${payload}.${sig}`;
}

function verifyAdminToken(token) {
  if (typeof token !== "string" || !token.includes(".")) return null;
  const [payload, sig] = token.split(".");
  if (!payload || !sig) return null;

  const expectedSig = crypto
    .createHmac("sha256", ADMIN_TOKEN_SECRET)
    .update(payload)
    .digest("base64url");

  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }

  try {
    const parsed = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    const now = Math.floor(Date.now() / 1000);
    if (parsed.role !== "admin" || typeof parsed.exp !== "number" || parsed.exp <= now) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function requireAdminAuth(req, res, next) {
  const match = (req.get("Authorization") || "").match(/^Bearer\s+(.+)$/i);
  const verified = verifyAdminToken(match ? match[1].trim() : "");
  if (!verified) {
    return res.status(401).json({ ok: false, error: "Unauthorized admin session." });
  }
  req.admin = verified;
  return next();
}

function calculateShippingUSD(zone, parish, qty) {
  const units = Math.max(1, Math.min(100, Number(qty) || 1));

  if (zone === "international") {
    return roundMoney(WORLDWIDE_USD_BASE * units);
  }
  if (zone === "jamaica_parish") {
    return roundMoney(OTHER_JAMAICA_USD_BASE * units);
  }
  if (parish === "St. Catherine (Portmore / Spanish Town)" || zone === "portmore_spanish_town") {
    return roundMoney(roundMoney(PORTMORE_SPANISH_TOWN_JMD_BASE / JMD_TO_USD_RATE) * units);
  }
  return roundMoney(roundMoney(KINGSTON_JMD_BASE / JMD_TO_USD_RATE) * units);
}

app.get("/api/health", (req, res) => {
  res.json({ ok: true, service: "godesstone-skincare-backend" });
});

app.post("/api/admin/auth", adminAuthLimiter, (req, res) => {
  const passcode = typeof req.body?.passcode === "string" ? req.body.passcode : "";
  if (!passcodesMatch(passcode, ADMIN_PASSCODE)) {
    return res.status(401).json({ ok: false, error: "Invalid owner passcode." });
  }
  return res.json({
    ok: true,
    token: signAdminToken(),
    expiresInSeconds: TOKEN_TTL_SECONDS
  });
});

app.get("/api/admin/session", requireAdminAuth, (req, res) => {
  res.json({ ok: true, role: req.admin.role, expiresAt: req.admin.exp });
});

app.post("/api/orders/prepare", (req, res) => {
  const customerName = cleanText(req.body?.customerName, 120);
  const customerPhone = cleanText(req.body?.customerPhone, 40);
  const address = cleanText(req.body?.address, 400);
  const zone = cleanText(req.body?.zone, 40) || "kingston";
  const parish = cleanText(req.body?.parish, 80) || "Kingston";
  const intlCountry = cleanText(req.body?.intlCountry, 120);
  const rawItems = Array.isArray(req.body?.items) ? req.body.items : [];
  const requestedShippingQty = Number(req.body?.shippingQty ?? 1);

  if (!customerName || !customerPhone || !address) {
    return res.status(400).json({
      ok: false,
      error: "Customer name, phone number, and delivery address are required."
    });
  }

  if (zone === "international" && !intlCountry) {
    return res.status(400).json({
      ok: false,
      error: "Country & State/Province is required for international shipping."
    });
  }

  if (rawItems.length === 0 || rawItems.length > 50) {
    return res.status(400).json({
      ok: false,
      error: "Order must contain between 1 and 50 items."
    });
  }

  const sanitizedItems = [];
  let subtotal = 0;
  let totalCartUnits = 0;

  for (const item of rawItems) {
    const itemName = cleanText(item?.name, 140);
    const qty = Math.floor(Number(item?.qty));
    const unitPrice = Number(item?.price);

    if (!itemName || !Number.isInteger(qty) || qty < 1 || qty > 100) {
      return res.status(400).json({ ok: false, error: "Invalid item quantity in order." });
    }
    if (!Number.isFinite(unitPrice) || unitPrice <= 0 || unitPrice > 10000) {
      return res.status(400).json({ ok: false, error: "Invalid item price in order." });
    }

    const lineTotal = roundMoney(unitPrice * qty);
    subtotal = roundMoney(subtotal + lineTotal);
    totalCartUnits += qty;

    sanitizedItems.push({
      id: cleanText(String(item?.id || ""), 64),
      name: itemName,
      qty,
      unitPrice: roundMoney(unitPrice),
      lineTotal
    });
  }

  const shippingQty = Math.max(
    1,
    Math.min(
      100,
      Number.isFinite(requestedShippingQty) && requestedShippingQty >= 1
        ? Math.floor(requestedShippingQty)
        : totalCartUnits
    )
  );
  const shipping = calculateShippingUSD(zone, parish, shippingQty);
  const total = roundMoney(subtotal + shipping);
  const orderId = "GT-" + crypto.randomInt(100000, 999999);
  const destination =
    zone === "international" ? `International (${intlCountry})` : `Jamaica — ${parish}`;

  const orderRecord = {
    orderId,
    customerName,
    customerPhone,
    destination,
    shippingQty,
    address,
    items: sanitizedItems,
    subtotal,
    shipping,
    total,
    status: "pending_wipay",
    createdAt: new Date().toISOString()
  };

  orders.set(orderId, orderRecord);
  return res.status(201).json({ ok: true, order: orderRecord });
});
app.use(express.static(__dirname));
app.use("/uploads", express.static(path.join(__dirname, "uploads")));

app.get("/", (_req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});
app.use((req, res) => {
  res.status(404).json({ ok: false, error: "Endpoint not found." });
});

app.use((err, req, res, next) => {
  console.error("Unhandled server error:", err);
  res.status(500).json({
    ok: false,
    error: IS_PROD ? "Internal server error." : err.message
  });
});

app.listen(PORT, () => {
  console.log(`Godesstone Skincare backend listening on port ${PORT}`);
});