const express = require("express");
const http = require("http");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const os = require("os");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const archiverPkg = require("archiver");
const AdmZip = require("adm-zip");
const mammoth = require("mammoth");
const { renderSpreadsheetHtmlTable } = require("./spreadsheetHelper");
function createZipArchive(options = { zlib: { level: 0 } }) {
  if (typeof archiverPkg === "function") {
    return archiverPkg("zip", options);
  }
  if (archiverPkg.ZipArchive) {
    return new archiverPkg.ZipArchive(options);
  }
  if (archiverPkg.create) {
    return archiverPkg.create("zip", options);
  }
  throw new Error("Cannot initialize ZIP archiver");
}
const { finished, pipeline } = require("stream/promises");
require("dotenv").config({ path: path.join(__dirname, ".env") });

const { generateCode, hashCode, legacyHashCode, isValidCodeFormat } = require("./codeGenerator");
const {
  initDatabase,
  findUserByEmail,
  findUserById,
  findUserWithSecretsById,
  createUser,
  updateUserProfile,
  markUserEmailVerified,
  saveDocument,
  findDocumentByHash,
  findDocumentById,
  updateDocument,
  updateDocumentAccessCode,
  deleteDocument,
  listRecentDocuments,
  listUserDocuments,
  findExpiredDocuments,
  findCleanableDocuments,
  deleteExpiredDocumentRecords,
  incrementViewCount,
  incrementDownloadCount,
  reserveDownload,
  releaseDownloadReservation,
  finalizeDownload,
  getDbStatus
} = require("./db");
const {
  sendAccessCodeOtpEmail,
  sendVerificationEmail,
  sendPinRecoveryOtpEmail,
} = require("./mailer");
const db = require("./db");
const authRoutes = require("./authRoutes");
const adminRoutes = require("./adminRoutes");
const onlineShareRoutes = require("./onlineShareRoutes");
const { initP2PSocketServer, getIceServersConfig } = require("./p2pSocketServer");
const { checkOtpRateLimit, resetOtpRateLimit, getOtpRateLimitStatus } = require("./otpRateLimiter");
const { encryptBuffer, decryptBuffer } = require("./cryptoAtRest");
const { scanFileForMalware, scanBufferForMalware } = require("./securityScanner");
const {
  revokeJti,
  isJtiRevoked,
  issueRefreshToken,
  rotateRefreshToken,
  revokeUserRefreshTokens,
  recordSessionEvent,
} = require("./sessionManager");
const {
  extractDocumentText,
  generateSummary,
  answerQuestion,
  generateQuiz,
  getGeminiApiKey,
  getGeminiStatus,
  textCache,
  summaryCache,
} = require("./aiService");
const {
  isB2Configured,
  isB2Connected,
  testB2Connection,
  uploadToB2,
  getFromB2,
  deleteFromB2,
  existsInB2,
  getPresignedDownloadUrl,
  B2_BUCKET,
} = require("./b2");

const app = express();
const PORT = process.env.PORT || 5000;
const HOST = process.env.HOST || "0.0.0.0";

// Disable server technology fingerprinting
app.disable("x-powered-by");

const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  if (process.env.NODE_ENV === "production") throw new Error("JWT_SECRET must be set to a random value of at least 32 characters.");
  console.warn("[Security] Set a unique JWT_SECRET (32+ characters) before deployment.");
}
const effectiveJwtSecret = JWT_SECRET || crypto.randomBytes(48).toString("hex");

// Trust reverse proxies (Northflank Ingress, Vercel, Cloudflare, etc.)
app.set("trust proxy", 1);

// Hardened security headers with Content Security Policy & framed viewer allowlisting
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'unsafe-inline'", "'wasm-unsafe-eval'"],
        styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
        fontSrc: ["'self'", "https://fonts.gstatic.com", "data:"],
        imgSrc: ["'self'", "data:", "blob:", "https:"],
        mediaSrc: ["'self'", "blob:", "data:", "https:"],
        connectSrc: ["'self'", "https:", "http://localhost:*", "ws:", "wss:"],
        frameAncestors: [
          "'self'",
          "https://secure-vault-delta-virid.vercel.app",
          "http://localhost:5173",
          "http://localhost:5174",
          "http://localhost:3000",
        ],
        objectSrc: ["'none'"],
      },
    },
    crossOriginResourcePolicy: { policy: "cross-origin" },
    frameguard: false, // Framing restricted securely via CSP frameAncestors for multi-origin support
    noSniff: true,
    referrerPolicy: { policy: "strict-origin-when-cross-origin" },
  })
);

// Additional defense-in-depth HTTP security headers
app.use((_req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-XSS-Protection", "1; mode=block");
  res.setHeader("Permissions-Policy", "camera=(self), microphone=(), geolocation=(), payment=()");
  res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload");
  next();
});

// CORS configuration with dynamic production Vercel & environment support
const configuredOrigins = [
  process.env.FRONTEND_URL,
  process.env.FRONTEND_ORIGIN,
  ...(process.env.CORS_ORIGINS ? process.env.CORS_ORIGINS.split(",") : []),
  "http://localhost:5173",
  "http://localhost:3000",
  "http://localhost:5174",
  "http://127.0.0.1:5173",
  "http://127.0.0.1:3000",
]
  .filter(Boolean)
  .map((o) => o.trim().replace(/\/+$/, ""));

const corsOriginCheck = function (origin, callback) {
  if (!origin) return callback(null, true);
  const cleanOrigin = origin.trim().replace(/\/+$/, "");

  // 1. Exact match against configured origins
  if (configuredOrigins.includes(cleanOrigin)) return callback(null, true);

  // 2. Allow Vercel preview or production deployments for this project
  try {
    const parsed = new URL(cleanOrigin);
    if (
      parsed.hostname.endsWith(".vercel.app") ||
      parsed.hostname === "localhost" ||
      parsed.hostname === "127.0.0.1" ||
      parsed.protocol === "capacitor:"
    ) {
      return callback(null, true);
    }
  } catch (_) {}

  return callback(null, false);
};

app.use(
  cors({
    origin: corsOriginCheck,
    credentials: true,
    methods: ["GET", "POST", "PUT", "DELETE", "OPTIONS", "HEAD", "PATCH"],
    allowedHeaders: [
      "Content-Type",
      "Authorization",
      "X-Requested-With",
      "Accept",
      "Origin",
      "X-Access-Code",
      "x-access-code",
    ],
  })
);

// Mount DocQevrilo DeepShield Web Application Firewall (WAF)
const { firewallMiddleware, getFirewallMetrics } = require("./firewall");
app.use(firewallMiddleware);

// Safe JSON & Form Body Parsing with payload limits to prevent ReDoS / memory exhaustion
app.use(express.json({ limit: "5mb" }));
app.use(express.urlencoded({ extended: true, limit: "5mb" }));

// Request ID tracking & security credential redaction
app.use((req, res, next) => {
  const reqId = req.headers["x-request-id"] || crypto.randomUUID();
  req.requestId = String(reqId).slice(0, 64);
  res.setHeader("X-Request-Id", req.requestId);
  if (req.url && (req.url.includes("ticket=") || req.url.includes("token=") || req.url.includes("accessCode="))) {
    req.sanitizedUrl = req.url.replace(
      /([?&](?:ticket|token|ownerToken|recipientToken|accessCode|password)=)[^&]*/gi,
      "$1[REDACTED]"
    );
  } else {
    req.sanitizedUrl = req.url;
  }
  next();
});

// Public Firewall Defense Status Endpoint
app.get("/api/firewall/status", (_req, res) => {
  const metrics = getFirewallMetrics();
  res.json({
    active: true,
    engine: metrics.engine,
    status: metrics.status,
    totalBlocked: metrics.totalAttacksBlocked,
    activeBans: metrics.activeBansCount,
    uptimeSeconds: metrics.uptimeSeconds,
  });
});

// Ensure private uploads & archives directories exist
const UPLOADS_DIR = path.join(__dirname, "uploads");
if (!fs.existsSync(UPLOADS_DIR)) {
  fs.mkdirSync(UPLOADS_DIR, { recursive: true });
}
const ARCHIVES_DIR = path.join(UPLOADS_DIR, "archives");
if (!fs.existsSync(ARCHIVES_DIR)) {
  fs.mkdirSync(ARCHIVES_DIR, { recursive: true });
}

// Temporary directory for staged uploads before archiving into ZIP
const TEMP_UPLOAD_DIR = path.join(os.tmpdir(), "secure-vault-uploads");
if (!fs.existsSync(TEMP_UPLOAD_DIR)) {
  fs.mkdirSync(TEMP_UPLOAD_DIR, { recursive: true });
}

const MAX_FILES = 20;
const MAX_FILE_SIZE = 250 * 1024 * 1024; // 250 MB per file
const MAX_TOTAL_SIZE = 1024 * 1024 * 1024; // 1 GB per upload

// Block dangerous executable and script file types to prevent server/client compromise
const BLOCKED_FILE_EXTENSIONS = new Set([
  ".exe", ".bat", ".cmd", ".sh", ".bash", ".php", ".phtml", ".php3", ".php4", ".php5",
  ".phps", ".jsp", ".asp", ".aspx", ".ps1", ".msi", ".vbs", ".vbe", ".wsf", ".wsh",
  ".scr", ".pif", ".com", ".hta", ".cpl", ".jar", ".cgi", ".dll", ".so"
]);

// Multer diskStorage using temporary directory
const storage = multer.diskStorage({
  destination: function (req, file, cb) {
    cb(null, TEMP_UPLOAD_DIR);
  },
  filename: function (req, file, cb) {
    cb(null, crypto.randomUUID());
  }
});

const upload = multer({
  storage: storage,
  limits: {
    fileSize: MAX_FILE_SIZE,
    files: MAX_FILES,
  },
  fileFilter: function (req, file, cb) {
    const ext = path.extname(file.originalname || "").toLowerCase();
    if (BLOCKED_FILE_EXTENSIONS.has(ext)) {
      return cb(new Error(`Files with extension '${ext}' cannot be uploaded for security reasons.`));
    }
    // Sanitize filename against null bytes and directory traversal characters
    file.originalname = path
      .basename(file.originalname.replace(/\\/g, "/"))
      .replace(/[\x00-\x1f\x7f]/g, "_");
    cb(null, true);
  }
});

function safeArchiveName(originalName, index) {
  const cleaned = path
    .basename(originalName.replace(/\\/g, "/"))
    .replace(/[\x00-\x1f\x7f]/g, "_")
    .replace(/^\.+$/, "file")
    .slice(0, 180) || "file";

  return `${String(index + 1).padStart(2, "0")}_${cleaned}`;
}

// Rate limiters
const accessLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    error: "Too many access attempts. Please wait a minute before trying again."
  }
});

const uploadLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    error: "Upload limit reached. Please wait a few minutes before uploading again."
  }
});

// Dedicated login rate limiter to protect against brute-force password guessing
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15-minute window
  max: 5, // 5 attempts per window per IP
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    error: "Too many login attempts from this IP address. Please wait 15 minutes before trying again."
  }
});

// Helper to extract JWT token strictly from Authorization header (mitigates URL token leakage)
const extractToken = (req) => {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith("Bearer ")) {
    const raw = authHeader.substring(7).trim();
    if (!raw || raw === "null" || raw === "undefined") {
      return null;
    }
    return raw;
  }
  return null;
};

// Generates a short-lived (15 minutes), single-document scoped ticket
function generateDocAccessTicket(userId, docId) {
  return jwt.sign(
    { purpose: "doc_access", docId: String(docId), userId: String(userId) },
    effectiveJwtSecret,
    { expiresIn: "15m" }
  );
}

// Verifies whether request has access to the owner's document via session JWT or scoped doc ticket
async function verifyOwnerDocAccess(req, doc) {
  if (!doc) return false;
  // 1. Authenticated session token from Authorization: Bearer <token>
  if (req.user && Number(req.user.id) === Number(doc.owner_id)) {
    return true;
  }
  // 2. Short-lived scoped document ticket via query param `ticket` (or transition param)
  const ticketParam = req.query && (req.query.ticket || req.query.token || req.query.auth_token);
  if (ticketParam) {
    try {
      const decoded = jwt.verify(ticketParam, effectiveJwtSecret);
      if (decoded.jti && (await isJtiRevoked(decoded.jti))) {
        return false;
      }
      // Valid scoped document ticket
      if (
        decoded.purpose === "doc_access" &&
        String(decoded.docId) === String(doc.id) &&
        Number(decoded.userId) === Number(doc.owner_id)
      ) {
        return true;
      }
      // Backwards-compatible fallback: verify owner identity matches
      if (decoded.id && Number(decoded.id) === Number(doc.owner_id)) {
        return true;
      }
    } catch (_) {}
  }
  return false;
}

// JWT Middleware
const optionalAuth = (req, res, next) => {
  const token = extractToken(req);
  if (token) {
    try {
      const decoded = jwt.verify(token, effectiveJwtSecret);
      req.user = decoded;
    } catch (_) {
      req.user = null;
    }
  } else {
    req.user = null;
  }
  next();
};

const requireAuth = async (req, res, next) => {
  const token = extractToken(req);
  if (!token) {
    return res.status(401).json({
      error: "You must be signed in to upload documents. Please create an account or sign in.",
      requireAuth: true
    });
  }
  try {
    const decoded = jwt.verify(token, effectiveJwtSecret);
    if (decoded.jti && (await isJtiRevoked(decoded.jti))) {
      return res.status(401).json({
        error: "This session has been revoked. Please sign in again.",
        requireAuth: true
      });
    }
    const account = await findUserById(decoded.id);
    if (!account || (account.status && account.status !== "active")) {
      return res.status(403).json({ error: "This account is suspended or no longer active." });
    }
    const accountTokenVersion = Number(account.token_version || 1);
    const tokenVersion = Number(decoded.tokenVersion || 1);
    if (tokenVersion !== accountTokenVersion) {
      return res.status(401).json({
        error: "Session invalidated due to security/password update. Please sign in again.",
        requireAuth: true
      });
    }
    req.user = {
      ...decoded,
      role: account.role || "user",
      tokenVersion: accountTokenVersion,
    };
    next();
  } catch (err) {
    return res.status(401).json({
      error: "Session expired or account verification failed. Please sign in again.",
      requireAuth: true
    });
  }
};

// Helper to parse expiry duration string or ISO date
function calculateExpiresAt(expiryOption) {
  if (!expiryOption || expiryOption === "never") {
    return null;
  }
  const now = new Date();
  const match =
    typeof expiryOption === "string" &&
    expiryOption
      .trim()
      .match(/^(\d+)\s*(m|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days|w|wk|wks|week|weeks|mo|month|months)$/i);

  if (match) {
    const val = parseInt(match[1], 10);
    const unit = match[2].toLowerCase();
    let ms = 0;
    if (unit.startsWith("mo")) {
      ms = val * 30 * 24 * 60 * 60 * 1000;
    } else if (unit.startsWith("w")) {
      ms = val * 7 * 24 * 60 * 60 * 1000;
    } else if (unit.startsWith("d")) {
      ms = val * 24 * 60 * 60 * 1000;
    } else if (unit.startsWith("h")) {
      ms = val * 60 * 60 * 1000;
    } else if (unit.startsWith("m")) {
      ms = val * 60 * 1000;
    }
    return new Date(now.getTime() + ms);
  } else if (!isNaN(Date.parse(expiryOption))) {
    return new Date(expiryOption);
  } else {
    return new Date(now.getTime() + 24 * 60 * 60 * 1000); // default 24h
  }
}

// Middleware allowing either multipart/form-data (single or multiple files) or JSON
const handleUploadOrText = (req, res, next) => {
  if (req.is("multipart/form-data")) {
    upload.any()(req, res, (err) => {
      if (err) {
        if (err.code === "LIMIT_FILE_SIZE") {
          return res.status(400).json({
            error: `File too large. Maximum size is ${Math.round(MAX_FILE_SIZE / (1024 * 1024))}MB per file.`
          });
        }
        if (err.code === "LIMIT_FILE_COUNT") {
          return res.status(400).json({
            error: `Too many files. Maximum ${MAX_FILES} files allowed per upload.`
          });
        }
        return res.status(400).json({ error: err.message || "File upload error" });
      }
      next();
    });
  } else {
    next();
  }
};

// --- ROOT & HEALTH ENDPOINTS (For Northflank, Cloud PaaS, & Monitoring) ---

// Root endpoint: returns active server info and links
app.get("/", (req, res) => {
  res.json({
    status: "online",
    service: "SECURE VAULT API",
    version: "1.0.0",
    frontend: process.env.FRONTEND_URL || "https://secure-vault-delta-virid.vercel.app",
    health: "/api/health",
    statusEndpoint: "/api/status"
  });
});

// Health check endpoints for Northflank probes (supports /health and /api/health)
app.get(["/health", "/api/health"], (req, res) => {
  res.json({ status: "ok" });
});

// Health & TiDB Connection & Backblaze B2 Storage Status
app.get("/api/status", (req, res) => {
  const dbStatus = getDbStatus();
  const b2Status = {
    isConfigured: isB2Configured(),
    isConnected: isB2Connected(),
    bucket: B2_BUCKET,
    endpoint: process.env.B2_ENDPOINT || null,
    region: process.env.B2_REGION || null,
  };
  res.json({
    status: "online",
    service: "SECURE VAULT API",
    time: new Date().toISOString(),
    database: dbStatus,
    storage: b2Status,
  });
});

// Public System Announcement Banner Endpoint
app.get("/api/announcement", (_req, res) => {
  const announcement = adminRoutes.getPlatformAnnouncement
    ? adminRoutes.getPlatformAnnouncement()
    : { active: false, message: "" };
  res.json({
    active: announcement.active,
    message: announcement.message,
    type: announcement.type,
    announcement,
  });
});

// --- AUTHENTICATION (TiDB Cloud) ---

// Mount Forgot Password & Reset Password Router
app.use("/api/auth", authRoutes);
app.use("/api/admin", adminRoutes.router);
app.use("/api/online-share", optionalAuth, onlineShareRoutes);

// Ephemeral P2P ICE/STUN/TURN discovery endpoint (no secrets exposed)
app.get("/api/p2p/ice-servers", optionalAuth, (_req, res) => {
  res.json({ success: true, iceServers: getIceServersConfig() });
});

function createOtpCode() {
  return crypto.randomInt(100000, 1000000).toString();
}

function hashOtpCode(code) {
  return crypto.createHash("sha256").update(code).digest("hex");
}

function getFrontendUrl(req) {
  let callerOrigin = null;
  if (req?.headers?.origin) {
    callerOrigin = req.headers.origin;
  } else if (req?.headers?.referer) {
    try {
      callerOrigin = new URL(req.headers.referer).origin;
    } catch (_) {}
  }
  return (
    callerOrigin ||
    process.env.FRONTEND_URL ||
    process.env.FRONTEND_ORIGIN ||
    "http://localhost:5173"
  );
}

async function issueAccountOtp(user, purpose, sendEmail, req = null) {
  const otpCode = createOtpCode();
  const expiresTimestamp = Date.now() + 10 * 60 * 1000;
  const expiresAt = new Date(expiresTimestamp)
    .toISOString()
    .slice(0, 19)
    .replace("T", " ");

  const pool = await db.getPool();
  if (pool) {
    await db.execute(
      "DELETE FROM account_otp_tokens WHERE user_id = ? AND purpose = ? AND used_at IS NULL",
      [user.id, purpose]
    );
    await db.execute(
      "INSERT INTO account_otp_tokens (user_id, email, purpose, otp_hash, expires_at) VALUES (?, ?, ?, ?, ?)",
      [user.id, user.email, purpose, hashOtpCode(otpCode), expiresAt]
    );
  } else {
    accountOtpMemory.set(`${user.id}:${purpose}`, {
      hash: hashOtpCode(otpCode),
      expiresAt: expiresTimestamp,
    });
  }

  console.log(`\n======================================================`);
  console.log(`[ACCOUNT OTP] Verification OTP dispatched for ${user.email} (${purpose}) (Expires in 10m)`);
  console.log(`======================================================\n`);

  const frontendUrl = getFrontendUrl(req);
  let actionUrl = "";
  if (purpose === "email_verification") {
    const url = new URL("/register", frontendUrl);
    url.searchParams.set("verify", user.email);
    url.searchParams.set("email", user.email);
    url.searchParams.set("otp", otpCode);
    url.searchParams.set("exp", String(expiresTimestamp));
    actionUrl = url.toString();
  }

  try {
    await sendEmail(user.email, otpCode, actionUrl, 10);
    return { success: true, emailSent: true, otpCode, expiresTimestamp };
  } catch (emailErr) {
    console.warn(`[Account OTP Email Warning] Could not deliver ${purpose} email to ${user.email}: ${emailErr.message}`);
    return { success: true, emailSent: false, error: emailErr.message, otpCode, expiresTimestamp };
  }
}

const accountOtpMemory = new Map();

async function consumeAccountOtp(userId, purpose, otpCode) {
  const pool = await db.getPool();
  if (!pool) {
    const key = `${userId}:${purpose}`;
    const record = accountOtpMemory.get(key);
    if (!record || record.expiresAt <= Date.now() || record.hash !== hashOtpCode(otpCode)) {
      return false;
    }
    accountOtpMemory.delete(key);
    return true;
  }
  const [rows] = await db.execute(
    `SELECT id FROM account_otp_tokens
     WHERE user_id = ? AND purpose = ? AND otp_hash = ?
       AND used_at IS NULL AND expires_at > UTC_TIMESTAMP()
     ORDER BY id DESC LIMIT 1`,
    [userId, purpose, hashOtpCode(otpCode)]
  );
  if (!rows || rows.length === 0) return false;
  await db.execute(
    "UPDATE account_otp_tokens SET used_at = UTC_TIMESTAMP() WHERE id = ?",
    [rows[0].id]
  );
  return true;
}

async function sendRegistrationVerification(user) {
  return issueAccountOtp(user, "email_verification", sendVerificationEmail);
}

app.post("/api/auth/verify-email", accessLimiter, async (req, res) => {
  const email = typeof req.body.email === "string" ? req.body.email.trim().toLowerCase() : "";
  const otp = typeof req.body.otp === "string" ? req.body.otp.trim() : "";
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !/^\d{6}$/.test(otp)) {
    return res.status(400).json({ error: "Enter a valid email address and 6-digit verification code." });
  }

  try {
    const user = await findUserByEmail(email);
    if (!user) return res.status(400).json({ error: "Invalid or expired verification code." });
    if (user.email_verified) return res.json({ success: true, message: "Email is already verified." });
    if (!(await consumeAccountOtp(user.id, "email_verification", otp))) {
      return res.status(400).json({ error: "Invalid or expired verification code." });
    }
    await markUserEmailVerified(user.id);
    return res.json({ success: true, message: "Email verified successfully. You can now sign in." });
  } catch (err) {
    console.error("[Email Verification Error]", err.message);
    return res.status(500).json({ error: "Unable to verify the email right now." });
  }
});

app.post("/api/auth/resend-verification", accessLimiter, async (req, res) => {
  const email = typeof req.body.email === "string" ? req.body.email.trim().toLowerCase() : "";
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ error: "Enter a valid email address." });
  }

  // 3-Attempt OTP limit with 20-minute hold on 4th attempt
  const rateLimitCheck = await checkOtpRateLimit(email, "email_verification", 3, 20);
  if (!rateLimitCheck.allowed) {
    return res.status(429).json({
      error: rateLimitCheck.message,
      locked: true,
      minutesRemaining: rateLimitCheck.minutesRemaining,
    });
  }

  try {
    const user = await findUserByEmail(email);
    if (!user || user.email_verified) {
      return res.json({ success: true, message: "If the account needs verification, a new code has been sent." });
    }
    const otpResult = await sendRegistrationVerification(user);
    return res.json({
      success: true,
      emailSent: otpResult.emailSent,
      message: otpResult.emailSent
        ? "A new verification code has been sent to your email."
        : "A new verification code has been generated.",
      attemptsRemaining: rateLimitCheck.attemptsRemaining,
    });
  } catch (err) {
    console.error("[Email Verification Request Error]", err.message);
    return res.status(500).json({
      error: "Unable to process verification code request right now.",
    });
  }
});

function signEmailVerificationProof(email, fullName = "") {
  return jwt.sign(
    {
      purpose: "email_verified_reg",
      email: String(email).trim().toLowerCase(),
      fullName: String(fullName || "").trim().slice(0, 120),
      jti: crypto.randomUUID(),
    },
    effectiveJwtSecret,
    { expiresIn: "15m" }
  );
}

async function verifyEmailVerificationProof(token, expectedEmail = null) {
  if (!token || typeof token !== "string") return null;
  try {
    const decoded = jwt.verify(token.trim(), effectiveJwtSecret);
    if (!decoded || decoded.purpose !== "email_verified_reg" || !decoded.email || !decoded.jti) {
      return null;
    }
    if (expectedEmail && decoded.email !== String(expectedEmail).trim().toLowerCase()) {
      return null;
    }
    if (await isJtiRevoked(decoded.jti)) {
      return null;
    }
    return decoded;
  } catch (_) {
    return null;
  }
}

function getSafeBackendOrigin(req) {
  if (process.env.BACKEND_PUBLIC_URL) {
    return String(process.env.BACKEND_PUBLIC_URL).trim().replace(/\/+$/, "");
  }
  const proto = (req.headers["x-forwarded-proto"] || req.protocol || "http").split(",")[0].trim();
  const host = (req.headers["x-forwarded-host"] || req.get("host") || `localhost:${PORT}`).split(",")[0].trim();
  return `${proto}://${host}`;
}

function isAllowedRedirectOrigin(originUrl) {
  try {
    const parsed = new URL(originUrl);
    if (
      parsed.hostname.endsWith(".vercel.app") ||
      parsed.hostname === "localhost" ||
      parsed.hostname === "127.0.0.1"
    ) {
      return true;
    }
    return configuredOrigins.includes(parsed.origin);
  } catch (_) {
    return false;
  }
}

// Inline Pre-Registration Email OTP & One-Click Link: Send
app.post("/api/auth/send-email-otp", async (req, res) => {
  try {
    const email = typeof req.body.email === "string" ? req.body.email.trim().toLowerCase() : "";
    const fullName = typeof req.body.fullName === "string" ? req.body.fullName.trim().slice(0, 120) : "";
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ error: "Please enter a valid email address." });
    }

    const existingUser = await findUserByEmail(email);
    if (existingUser && existingUser.email_verified) {
      return res.status(409).json({ error: "An account with this email already exists. Please sign in." });
    }

    // 3-Attempt limit with 20-minute hold on 4th attempt
    const rateLimitCheck = await checkOtpRateLimit(email, "email_verification", 3, 20);
    if (!rateLimitCheck.allowed) {
      return res.status(429).json({
        error: rateLimitCheck.message,
        locked: true,
        minutesRemaining: rateLimitCheck.minutesRemaining,
      });
    }

    const otpCode = createOtpCode();
    const linkToken = crypto.randomBytes(32).toString("hex");
    const linkTokenHash = hashOtpCode(linkToken);
    const expiresTimestamp = Date.now() + 10 * 60 * 1000;
    const expiresAt = new Date(expiresTimestamp).toISOString().slice(0, 19).replace("T", " ");
    const frontendUrl = getFrontendUrl(req);

    const pool = await db.getPool();
    if (pool) {
      await db.execute(
        "DELETE FROM account_otp_tokens WHERE email = ? AND purpose = 'email_verification' AND used_at IS NULL",
        [email]
      );
      await db.execute(
        "INSERT INTO account_otp_tokens (user_id, email, purpose, otp_hash, link_token_hash, full_name, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        [existingUser ? existingUser.id : 0, email, "email_verification", hashOtpCode(otpCode), linkTokenHash, fullName || null, expiresAt]
      );
    } else {
      accountOtpMemory.set(`reg:${email}:email_verification`, {
        email,
        fullName,
        frontendUrl,
        hash: hashOtpCode(otpCode),
        linkTokenHash,
        expiresAt: expiresTimestamp,
      });
      accountOtpMemory.set(`reg_link:${linkTokenHash}`, {
        email,
        fullName,
        frontendUrl,
        expiresAt: expiresTimestamp,
      });
    }

    const backendOrigin = getSafeBackendOrigin(req);
    const verifyUrl = new URL("/api/auth/verify-email-link", backendOrigin);
    verifyUrl.searchParams.set("token", linkToken);
    if (isAllowedRedirectOrigin(frontendUrl)) {
      verifyUrl.searchParams.set("redirect", frontendUrl);
    }

    console.log(`[INLINE REGISTRATION] Verification OTP & one-click link dispatched for ${email} (Expires in 10m)`);

    let emailSent = false;
    let emailErrorMsg = "";

    try {
      await sendVerificationEmail(email, otpCode, verifyUrl.toString(), 10);
      emailSent = true;
    } catch (emailErr) {
      console.warn("[Email Send Warning]:", emailErr.message);
      emailErrorMsg = emailErr.message || "";
    }

    if (!emailSent) {
      const isBrevoIpBlocked = emailErrorMsg.includes("authorised_ips");
      return res.status(502).json({
        error: isBrevoIpBlocked
          ? "Brevo IP authorization needed: add your server IP in https://app.brevo.com/security/authorised_ips"
          : `Could not deliver verification email: ${emailErrorMsg || "Please try again later."}`,
      });
    }

    return res.json({
      success: true,
      emailSent: true,
      message: `Verification email sent to ${email}. Click "Verify Email" in the email or enter the 6-digit OTP below.`,
      email,
      expiresInMinutes: 10,
      expiresTimestamp,
      attemptsRemaining: rateLimitCheck.attemptsRemaining,
    });
  } catch (err) {
    console.error("[Send Email OTP Error]", err.message);
    return res.status(500).json({ error: "Failed to send verification code." });
  }
});

// One-Click Email Verification Link Handler (validates token, consumes single-use, redirects to Step 3)
app.get("/api/auth/verify-email-link", async (req, res) => {
  const rawRedirect = typeof req.query.redirect === "string" ? req.query.redirect.trim() : "";
  const fallbackFrontend = getFrontendUrl(req);
  const targetOrigin = isAllowedRedirectOrigin(rawRedirect) ? rawRedirect.replace(/\/+$/, "") : fallbackFrontend;

  try {
    const token = typeof req.query.token === "string" ? req.query.token.trim() : "";
    if (!/^[a-f0-9]{64}$/i.test(token)) {
      return res.redirect(302, `${targetOrigin}/register?verifyError=invalid`);
    }

    const tokenHash = hashOtpCode(token);
    const pool = await db.getPool();
    let verifiedEmail = null;
    let verifiedName = "";

    if (pool) {
      const [rows] = await db.execute(
        `SELECT id, email, full_name FROM account_otp_tokens
         WHERE purpose = 'email_verification' AND link_token_hash = ?
           AND used_at IS NULL AND expires_at > UTC_TIMESTAMP()
         ORDER BY id DESC LIMIT 1`,
        [tokenHash]
      );
      if (rows && rows.length > 0) {
        const [upd] = await db.execute(
          "UPDATE account_otp_tokens SET used_at = UTC_TIMESTAMP() WHERE id = ? AND used_at IS NULL",
          [rows[0].id]
        );
        if (upd && upd.affectedRows > 0) {
          verifiedEmail = String(rows[0].email).trim().toLowerCase();
          verifiedName = rows[0].full_name || "";
        }
      }
    } else {
      const memKey = `reg_link:${tokenHash}`;
      const rec = accountOtpMemory.get(memKey);
      if (rec && rec.expiresAt > Date.now()) {
        accountOtpMemory.delete(memKey);
        accountOtpMemory.delete(`reg:${rec.email}:email_verification`);
        verifiedEmail = rec.email;
        verifiedName = rec.fullName || "";
      }
    }

    if (!verifiedEmail) {
      return res.redirect(302, `${targetOrigin}/register?verifyError=expired`);
    }

    resetOtpRateLimit(verifiedEmail, "email_verification");
    const verificationProof = signEmailVerificationProof(verifiedEmail, verifiedName);
    return res.redirect(302, `${targetOrigin}/register?verifiedToken=${encodeURIComponent(verificationProof)}`);
  } catch (err) {
    console.error("[Verify Email Link Error]", err.message);
    return res.redirect(302, `${targetOrigin}/register?verifyError=failed`);
  }
});

// Validate a verifiedToken from one-click redirect without consuming it yet
app.get("/api/auth/verify-session-status", async (req, res) => {
  try {
    const token = typeof req.query.token === "string" ? req.query.token.trim() : "";
    const decoded = await verifyEmailVerificationProof(token);
    if (!decoded) {
      return res.status(401).json({ valid: false, error: "Verification session expired or already used." });
    }
    return res.json({
      valid: true,
      email: decoded.email,
      fullName: decoded.fullName || "",
    });
  } catch (err) {
    return res.status(401).json({ valid: false, error: "Invalid verification session." });
  }
});

// Inline Pre-Registration Email OTP: Verify (Fallback)
app.post("/api/auth/verify-email-otp", async (req, res) => {
  try {
    const email = typeof req.body.email === "string" ? req.body.email.trim().toLowerCase() : "";
    const otp = typeof req.body.otp === "string" ? req.body.otp.trim() : "";

    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !/^\d{6}$/.test(otp)) {
      return res.status(400).json({ error: "Enter a valid email address and 6-digit verification code." });
    }

    const pool = await db.getPool();
    let isMatch = false;
    let verifiedName = "";

    if (pool) {
      const [rows] = await db.execute(
        `SELECT id, full_name FROM account_otp_tokens
         WHERE LOWER(email) = ? AND purpose = 'email_verification' AND otp_hash = ?
           AND used_at IS NULL AND expires_at > UTC_TIMESTAMP()
         ORDER BY id DESC LIMIT 1`,
        [email, hashOtpCode(otp)]
      );
      if (rows && rows.length > 0) {
        const [upd] = await db.execute(
          "UPDATE account_otp_tokens SET used_at = UTC_TIMESTAMP() WHERE id = ? AND used_at IS NULL",
          [rows[0].id]
        );
        if (upd && upd.affectedRows > 0) {
          isMatch = true;
          verifiedName = rows[0].full_name || "";
        }
      }
    } else {
      const key = `reg:${email}:email_verification`;
      const rec = accountOtpMemory.get(key);
      if (rec && rec.expiresAt > Date.now() && rec.hash === hashOtpCode(otp)) {
        accountOtpMemory.delete(key);
        if (rec.linkTokenHash) accountOtpMemory.delete(`reg_link:${rec.linkTokenHash}`);
        isMatch = true;
        verifiedName = rec.fullName || "";
      }
    }

    if (!isMatch) {
      return res.status(400).json({ error: "Invalid or expired 6-digit verification code." });
    }

    resetOtpRateLimit(email, "email_verification");
    const verificationProof = signEmailVerificationProof(email, verifiedName);

    return res.json({
      success: true,
      message: "Email verified successfully!",
      verificationProof,
      email,
      fullName: verifiedName,
    });
  } catch (err) {
    console.error("[Verify Email OTP Error]", err.message);
    return res.status(500).json({ error: "Verification failed. Please try again." });
  }
});

// 1. Register User
app.post("/api/auth/register", async (req, res) => {
  try {
    const { fullName, email, password, occupation, securityPin, verificationProof } = req.body;
    if (!fullName || typeof fullName !== "string" || fullName.trim().length < 2) {
      return res.status(400).json({ error: "Full name must be at least 2 characters." });
    }
    const cleanEmail = email ? email.trim().toLowerCase() : "";
    if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      return res.status(400).json({ error: "Please enter a valid email address." });
    }
    if (!password || password.length < 8) {
      return res.status(400).json({ error: "Password must be at least 8 characters long." });
    }
    if (securityPin) {
      const cleanPin = String(securityPin).trim();
      if (!/^\d{4}$/.test(cleanPin)) {
        return res.status(400).json({ error: "Security PIN must be exactly 4 digits (0-9)." });
      }
    }

    const verifiedPayload = await verifyEmailVerificationProof(verificationProof, cleanEmail);
    const isPreVerified = Boolean(verifiedPayload);

    const existingUser = await findUserByEmail(cleanEmail);
    if (existingUser) {
      if (existingUser.email_verified) {
        return res.status(409).json({ error: "An account with this email already exists. Please sign in." });
      }
    }

    // Require backend-confirmed email verification before creating an account
    if (!isPreVerified) {
      return res.status(400).json({
        error: "Please verify your email address before creating an account.",
        requiresInlineEmailVerification: true,
      });
    }

    // Consume single-use verification proof jti so it cannot be replayed
    await revokeJti(verifiedPayload.jti, verifiedPayload.exp);

    const password_hash = await bcrypt.hash(password, 10);
    const security_pin_hash = securityPin ? await bcrypt.hash(String(securityPin).trim(), 10) : null;
    const cleanOccupation = occupation && typeof occupation === "string" ? occupation.trim() : null;

    let userRecord = existingUser;
    if (!userRecord) {
      userRecord = await createUser({
        full_name: fullName,
        email: cleanEmail,
        password_hash,
        occupation: cleanOccupation,
        security_pin_hash,
      });
    }

    await markUserEmailVerified(userRecord.id);

    const token = jwt.sign(
      {
        id: userRecord.id,
        email: userRecord.email,
        name: userRecord.full_name,
        role: "user",
        tokenType: "user",
        tokenVersion: Number(userRecord.token_version || 1),
        jti: crypto.randomUUID(),
      },
      effectiveJwtSecret,
      { expiresIn: "7d" }
    );
    const refreshIssued = await issueRefreshToken(userRecord.id, Number(userRecord.token_version || 1));

    res.status(201).json({
      success: true,
      message: "Account created and email verified! Welcome to your vault.",
      token,
      refreshToken: refreshIssued.refreshToken,
      requiresEmailVerification: false,
      user: {
        id: userRecord.id,
        name: userRecord.full_name,
        email: userRecord.email,
        occupation: userRecord.occupation,
        has_security_pin: Boolean(security_pin_hash || userRecord.security_pin_hash),
        email_verified: true,
      }
    });
  } catch (err) {
    console.error("[Auth Register Error]", err);
    res.status(500).json({ error: "Unable to complete registration. Please try again." });
  }
});

// 2. Login User
app.post("/api/auth/login", loginLimiter, async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ error: "Email and password are required." });
    }

    const user = await findUserByEmail(email);
    if (!user) {
      return res.status(401).json({ error: "Invalid email or password." });
    }

    if (user.status && user.status !== "active") {
      return res.status(403).json({ error: "This account is currently suspended. Contact support." });
    }
    if (user.email_verified === false || user.email_verified === 0) {
      return res.status(403).json({
        error: "Please verify your email before signing in.",
        requiresEmailVerification: true,
        email: user.email,
      });
    }

    const isMatch = await bcrypt.compare(password, user.password_hash);
    if (!isMatch) {
      recordSessionEvent("FAILED_LOGIN", { email: user.email, ip: req.ip });
      return res.status(401).json({ error: "Invalid email or password." });
    }

    const userRole = user.role || "user";
    const tokenVersion = Number(user.token_version || 1);
    const token = jwt.sign(
      {
        id: user.id,
        email: user.email,
        name: user.full_name,
        role: userRole,
        tokenType: userRole === "admin" ? "admin" : "user",
        tokenVersion,
        jti: crypto.randomUUID(),
      },
      effectiveJwtSecret,
      { expiresIn: "7d" }
    );
    const refreshIssued = await issueRefreshToken(user.id, tokenVersion);

    if (userRole === "admin" && typeof db.recordAuditLog === "function") {
      try {
        await db.recordAuditLog(user.id, "admin.login", null, { source: "unified_login" }, req.ip);
      } catch (_) {}
    }

    res.json({
      success: true,
      token,
      refreshToken: refreshIssued.refreshToken,
      user: {
        id: user.id,
        name: user.full_name,
        email: user.email,
        occupation: user.occupation,
        has_security_pin: Boolean(user.security_pin_hash),
        role: userRole,
      }
    });
  } catch (err) {
    console.error("[Auth Login Error]", err);
    res.status(500).json({ error: "Unable to sign in. Please try again." });
  }
});

// 3. Current User Profile
app.get("/api/auth/me", requireAuth, async (req, res) => {
  try {
    const user = await findUserById(req.user.id);
    if (!user) {
      return res.status(404).json({ error: "User not found." });
    }
    res.json({
      success: true,
      user: {
        id: user.id,
        name: user.full_name,
        email: user.email,
        occupation: user.occupation,
        has_security_pin: Boolean(user.has_security_pin),
        email_verified: user.email_verified !== false && user.email_verified !== 0,
        role: user.role || "user",
      }
    });
  } catch (err) {
    res.status(500).json({ error: "Failed to retrieve user profile." });
  }
});

// 4. Update Profile & Security PIN
app.put("/api/auth/profile", requireAuth, async (req, res) => {
  try {
    const { fullName, occupation, newPin, currentPin, currentPassword, pinRecoveryOtp } = req.body;

    const user = await findUserWithSecretsById(req.user.id);
    if (!user) {
      return res.status(404).json({ error: "User account not found." });
    }

    let security_pin_hash = undefined;
    if (newPin !== undefined && newPin !== null && String(newPin).trim() !== "") {
      const cleanPin = String(newPin).trim();
      if (!/^\d{4}$/.test(cleanPin)) {
        return res.status(400).json({ error: "Security PIN must be exactly 4 digits (0-9)." });
      }

      // If user already has a PIN configured, require authorization!
      if (user.security_pin_hash) {
        let isAuthorized = false;

        // Method 1: Email OTP verification (Forgot PIN flow)
        if (pinRecoveryOtp && String(pinRecoveryOtp).trim()) {
          const otpCode = String(pinRecoveryOtp).trim();
          if (!/^\d{6}$/.test(otpCode)) {
            return res.status(400).json({ error: "Email recovery code must be exactly 6 digits." });
          }
          const validRecoveryOtp = await consumeAccountOtp(user.id, "pin_recovery", otpCode);
          if (!validRecoveryOtp) {
            return res.status(400).json({ error: "Invalid or expired PIN recovery code." });
          }
          resetOtpRateLimit(user.email, "pin_recovery");
          isAuthorized = true;
        }

        // Method 2: Current PIN or Password verification
        const credentialCandidate = (currentPin || currentPassword || "").toString().trim();
        if (!isAuthorized && credentialCandidate) {
          // Check against current PIN
          const isPinMatch = await bcrypt.compare(credentialCandidate, user.security_pin_hash);
          if (isPinMatch) {
            isAuthorized = true;
          } else {
            // Check against account password
            const isPasswordMatch = await bcrypt.compare(credentialCandidate, user.password_hash);
            if (isPasswordMatch) {
              isAuthorized = true;
            } else {
              return res.status(401).json({ error: "Incorrect current PIN or account password." });
            }
          }
        }

        if (!isAuthorized) {
          return res.status(400).json({
            error: "To change your Security PIN, enter your current PIN/password or verify via email code."
          });
        }
      }

      security_pin_hash = await bcrypt.hash(cleanPin, 10);
    }

    const updated = await updateUserProfile(user.id, {
      full_name: fullName,
      occupation,
      security_pin_hash,
    });

    res.json({
      success: true,
      message: "Profile updated successfully.",
      user: {
        id: updated.id,
        name: updated.full_name,
        email: updated.email,
        occupation: updated.occupation,
        has_security_pin: Boolean(updated.has_security_pin || security_pin_hash || user.security_pin_hash),
      },
    });
  } catch (err) {
    console.error("[Profile Update Error]", err);
    res.status(500).json({ error: err.message || "Failed to update profile." });
  }
});

app.get("/api/auth/pin-recovery-status", requireAuth, async (req, res) => {
  try {
    const user = await findUserById(req.user.id);
    if (!user) return res.status(404).json({ error: "User account not found." });
    const status = await getOtpRateLimitStatus(user.email, "pin_recovery");
    return res.json({ success: true, ...status });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

app.post("/api/auth/request-pin-recovery", requireAuth, accessLimiter, async (req, res) => {
  try {
    const user = await findUserWithSecretsById(req.user.id);
    if (!user) return res.status(404).json({ error: "User account not found." });
    if (user.email_verified === false || user.email_verified === 0) {
      return res.status(403).json({ error: "Verify your account email before recovering the Security PIN." });
    }

    // 3-Attempt OTP limit with 20-minute hold on 4th attempt
    const rateLimitCheck = await checkOtpRateLimit(user.email, "pin_recovery", 3, 20);
    if (!rateLimitCheck.allowed) {
      return res.status(429).json({
        error: rateLimitCheck.message,
        locked: true,
        minutesRemaining: rateLimitCheck.minutesRemaining,
      });
    }

    const otpResult = await issueAccountOtp(user, "pin_recovery", sendPinRecoveryOtpEmail);
    if (!otpResult.emailSent) {
      const isBrevoIpBlocked = (otpResult.error || "").includes("authorised_ips");
      return res.status(502).json({
        error: isBrevoIpBlocked
          ? "Brevo IP authorization needed: add your server IP in https://app.brevo.com/security/authorised_ips"
          : `Email delivery issue: ${otpResult.error || "Could not deliver PIN recovery code."}`,
      });
    }

    return res.json({
      success: true,
      emailSent: otpResult.emailSent,
      message: "A PIN recovery code has been sent to your account email.",
      attemptsRemaining: rateLimitCheck.attemptsRemaining,
    });
  } catch (err) {
    console.error("[PIN Recovery Email Error]", err.message);
    return res.status(500).json({
      error: err.code === "BREVO_NOT_CONFIGURED"
        ? "Email delivery is not configured. Add BREVO_API_KEY and BREVO_SENDER_EMAIL to the backend environment."
        : "Unable to process the PIN recovery request right now.",
    });
  }
});

// 5. Refresh Token Rotation (Layer 5)
app.post("/api/auth/refresh", accessLimiter, async (req, res) => {
  try {
    const rawRefresh = req.body && req.body.refreshToken;
    const rotated = await rotateRefreshToken(rawRefresh);
    if (!rotated.valid) {
      return res.status(401).json({ error: "Invalid or expired refresh token." });
    }

    const account = await findUserById(rotated.userId);
    if (!account || (account.status && account.status !== "active")) {
      return res.status(403).json({ error: "Account is suspended or unavailable." });
    }
    const accountTokenVersion = Number(account.token_version || 1);
    if (Number(rotated.tokenVersion) !== accountTokenVersion) {
      return res.status(401).json({ error: "Session invalidated due to password change." });
    }

    const userRole = account.role || "user";
    const accessToken = jwt.sign(
      {
        id: account.id,
        email: account.email,
        name: account.full_name,
        role: userRole,
        tokenType: userRole === "admin" ? "admin" : "user",
        tokenVersion: accountTokenVersion,
        jti: crypto.randomUUID(),
      },
      effectiveJwtSecret,
      { expiresIn: "7d" }
    );

    res.json({
      success: true,
      token: accessToken,
      refreshToken: rotated.refreshToken,
    });
  } catch (err) {
    console.error("[Auth Refresh Error]", err.message);
    res.status(500).json({ error: "Unable to refresh session." });
  }
});

// 6. Logout (revokes active JWT jti and refresh tokens)
app.post("/api/auth/logout", async (req, res) => {
  const token = extractToken(req);
  if (token) {
    try {
      const decoded = jwt.verify(token, effectiveJwtSecret);
      if (decoded.jti) await revokeJti(decoded.jti, decoded.exp);
      if (decoded.id) await revokeUserRefreshTokens(decoded.id);
    } catch (_) {}
  }
  res.json({ success: true, message: "Logged out and session revoked successfully." });
});

// --- DOCUMENT OPERATIONS ---

// 1. Upload Document(s) - Automatically zipped into a single archive stored in Backblaze B2 & TiDB Cloud
app.post("/api/documents/upload", uploadLimiter, requireAuth, handleUploadOrText, async (req, res) => {
  const files = req.files || (req.file ? [req.file] : []);
  const rawText = req.body && typeof req.body.text === "string" ? req.body.text : null;
  const hasText = rawText !== null && rawText.trim().length > 0;

  if (files.length === 0 && !hasText) {
    return res.status(400).json({ error: "Please select at least one file or enter text content to upload." });
  }

  let workDir = null;
  let storageKey = null;
  let uploadedToB2 = false;
  let databaseSaved = false;

  try {
    const totalSize = files.reduce((total, file) => total + (file.size || 0), 0);
    if (totalSize > MAX_TOTAL_SIZE) {
      return res.status(413).json({ error: "The total upload size cannot exceed 1 GB." });
    }

    workDir = fs.mkdtempSync(path.join(os.tmpdir(), "secure-vault-zip-"));
    const zipPath = path.join(workDir, "documents.zip");
    const archive = createZipArchive({ zlib: { level: 0 } });
    const output = fs.createWriteStream(zipPath);
    const outputDone = finished(output);

    archive.on("error", (error) => {
      output.destroy(error);
    });

    archive.pipe(output);

    let archiveName = "";
    let fileCount = 0;
    const customName = (req.body.name || req.body.title || req.body.document_name || "").trim();

    if (files.length > 0) {
      for (const file of files) {
        const scan = scanFileForMalware(file.path, file.originalname);
        if (!scan.safe) {
          recordSessionEvent("MALWARE_UPLOAD_BLOCKED", {
            userId: req.user?.id || null,
            fileName: file.originalname,
            threat: scan.threat,
            ip: req.ip,
          });
          return res.status(422).json({ error: scan.reason || "Uploaded file failed security scan." });
        }
      }
      fileCount = files.length;
      files.forEach((file, index) => {
        archive.file(file.path, {
          name: safeArchiveName(file.originalname, index),
        });
      });

      if (customName) {
        const cleanBase = path.basename(customName, path.extname(customName)).replace(/[/\\?%*:|"<>]/g, "_");
        archiveName = `${cleanBase || "archive"}.zip`;
      } else if (files.length === 1) {
        const base = path.basename(files[0].originalname, path.extname(files[0].originalname));
        archiveName = `${base}.zip`;
      } else {
        const docIdShort = crypto.randomBytes(4).toString("hex");
        archiveName = `secure-vault-${files.length}files-${docIdShort}.zip`;
      }
    } else if (hasText) {
      fileCount = 1;
      let title = customName || (req.body.title || "").trim();
      if (!title) {
        title = "Secure_Note.txt";
      } else if (!path.extname(title)) {
        title = `${title}.txt`;
      }
      archive.append(rawText, { name: path.basename(title) });
      const base = path.basename(title, path.extname(title));
      archiveName = `${base}.zip`;
    }

    await archive.finalize();
    await outputDone;

    const zipStats = fs.statSync(zipPath);
    const documentId = crypto.randomUUID();
    storageKey = `archives/${documentId}.zip`;

    // Layer 6: Encrypt ZIP archive with AES-256-GCM (unique 96-bit nonce + AAD) before saving to disk & B2
    const plainZipBuffer = fs.readFileSync(zipPath);
    const encryptedZipBuffer = encryptBuffer(plainZipBuffer, storageKey);

    // Save encrypted copy in local uploads directory as reliable disk fallback
    const localArchivePath = path.join(UPLOADS_DIR, storageKey);
    const localArchiveDir = path.dirname(localArchivePath);
    if (!fs.existsSync(localArchiveDir)) {
      fs.mkdirSync(localArchiveDir, { recursive: true });
    }
    fs.writeFileSync(localArchivePath, encryptedZipBuffer);

    // Upload encrypted ZIP to private Backblaze B2
    if (isB2Configured()) {
      try {
        await uploadToB2({
          key: storageKey,
          body: encryptedZipBuffer,
          contentType: "application/octet-stream",
          contentLength: encryptedZipBuffer.length,
        });
        uploadedToB2 = true;
        console.log(`[Backblaze B2] Stored AES-256-GCM encrypted archive '${storageKey}' (${encryptedZipBuffer.length} bytes)`);
      } catch (b2Err) {
        console.warn("[Backblaze B2 ZIP Upload Warning]", b2Err.message);
      }
    }

    const storageMode = (req.body.storage_mode || "online").toLowerCase();
    if (!["online", "temporary", "long_term"].includes(storageMode)) {
      return res.status(400).json({ error: "Invalid storage mode specified." });
    }

    let maxDownloads = null;
    if (
      req.body.max_downloads !== undefined &&
      req.body.max_downloads !== "unlimited" &&
      req.body.max_downloads !== "" &&
      req.body.max_downloads !== null
    ) {
      const parsedMax = parseInt(req.body.max_downloads, 10);
      if (!isNaN(parsedMax) && parsedMax > 0) {
        maxDownloads = parsedMax;
      }
    }

    const deleteAfterDownload =
      req.body.delete_after_download === true ||
      req.body.delete_after_download === "true" ||
      req.body.delete_after_download === 1 ||
      req.body.delete_after_download === "1";

    const expiryOption = req.body.expiry || "24h";
    const expiresAt = calculateExpiresAt(expiryOption);
    const ownerId = req.user ? req.user.id : null;

    let accessCode = "";
    let codeHash = "";
    let savedDoc = null;
    let attempts = 0;

    while (attempts < 5) {
      accessCode = generateCode();
      codeHash = hashCode(accessCode);

      try {
        savedDoc = await saveDocument({
          owner_id: ownerId,
          original_name: archiveName,
          mime_type: "application/zip",
          storage_key: storageKey,
          access_code_hash: codeHash,
          access_code: accessCode,
          file_size: zipStats.size,
          expires_at: expiresAt,
          file_count: fileCount,
          storage_mode: storageMode,
          max_downloads: maxDownloads,
          delete_after_download: deleteAfterDownload ? 1 : 0,
        });
        databaseSaved = true;
        break;
      } catch (err) {
        if (err.code === "ER_DUP_ENTRY") {
          attempts++;
          continue;
        }
        if (uploadedToB2) {
          await deleteFromB2({ key: storageKey });
        }
        throw err;
      }
    }

    if (!savedDoc) {
      if (uploadedToB2) {
        await deleteFromB2({ key: storageKey });
      }
      return res.status(500).json({ error: "Failed to allocate a unique access code. Please retry." });
    }

    res.status(201).json({
      success: true,
      message: "Files zipped and stored for online sharing.",
      access_code: accessCode,
      accessCode: accessCode,
      document: {
        id: savedDoc.id,
        owner_id: ownerId,
        original_name: archiveName,
        fileName: archiveName,
        mime_type: "application/zip",
        file_size: zipStats.size,
        zipSize: zipStats.size,
        originalSize: totalSize,
        file_count: fileCount,
        fileCount: fileCount,
        storage_mode: savedDoc.storage_mode,
        max_downloads: savedDoc.max_downloads,
        delete_after_download: Boolean(savedDoc.delete_after_download),
        download_count: 0,
        expires_at: expiresAt ? expiresAt.toISOString() : null,
        created_at: savedDoc.created_at,
        is_zip: true,
        storage_engine: uploadedToB2 ? "backblaze_b2" : "local_storage"
      }
    });
  } catch (err) {
    if (uploadedToB2 && !databaseSaved && storageKey) {
      try {
        await deleteFromB2({ key: storageKey });
      } catch (_) {}
    }
    console.error("Upload archive error:", err);
    res.status(500).json({ error: err.message || "Server error while processing upload." });
  } finally {
    // Delete individual temporary uploads and the temporary workDir ZIP
    files.forEach((f) => {
      if (f.path && fs.existsSync(f.path)) {
        try { fs.unlinkSync(f.path); } catch (_) {}
      }
    });
    if (workDir && fs.existsSync(workDir)) {
      try { fs.rmSync(workDir, { recursive: true, force: true }); } catch (_) {}
    }
  }
});

// Save Direct Text (Requires Authentication)
app.post("/api/documents/text", uploadLimiter, requireAuth, async (req, res) => {
  try {
    const { text, title, expiry } = req.body;
    if (!text || typeof text !== "string" || !text.trim()) {
      return res.status(400).json({ error: "Text content cannot be empty." });
    }

    let fileName = (title || "").trim();
    if (!fileName) {
      fileName = "Secure_Note.txt";
    } else if (!path.extname(fileName)) {
      fileName = `${fileName}.txt`;
    }
    const originalName = path.basename(fileName);
    const mimeType = "text/plain; charset=utf-8";
    const fileSize = Buffer.byteLength(text, "utf8");

    const randomKey = crypto.randomBytes(20).toString("hex") + ".txt";
    const filePath = path.join(UPLOADS_DIR, randomKey);
    const plainTextBuf = Buffer.from(text, "utf8");
    const textScan = scanBufferForMalware(plainTextBuf, originalName);
    if (!textScan.safe) {
      return res.status(422).json({ error: textScan.reason || "Secret text failed security scan." });
    }
    const encryptedTextBuf = encryptBuffer(plainTextBuf, randomKey);
    fs.writeFileSync(filePath, encryptedTextBuf);

    let uploadedToB2 = false;
    if (isB2Configured()) {
      try {
        await uploadToB2({
          key: randomKey,
          body: encryptedTextBuf,
          contentType: "application/octet-stream",
          contentLength: encryptedTextBuf.length,
        });
        uploadedToB2 = true;
        console.log(`[Backblaze B2] Stored AES-256-GCM encrypted secret note as '${randomKey}'`);
      } catch (b2Err) {
        console.warn("[Backblaze B2 Text Warning]", b2Err.message);
      }
    }

    const expiresAt = calculateExpiresAt(expiry || "24h");
    const ownerId = req.user ? req.user.id : null;

    let accessCode = "";
    let codeHash = "";
    let savedDoc = null;
    let attempts = 0;

    const storageMode = (req.body.storage_mode || "online").toLowerCase();
    let maxDownloads = null;
    if (
      req.body.max_downloads !== undefined &&
      req.body.max_downloads !== "unlimited" &&
      req.body.max_downloads !== "" &&
      req.body.max_downloads !== null
    ) {
      const parsedMax = parseInt(req.body.max_downloads, 10);
      if (!isNaN(parsedMax) && parsedMax > 0) {
        maxDownloads = parsedMax;
      }
    }
    const deleteAfterDownload =
      req.body.delete_after_download === true ||
      req.body.delete_after_download === "true" ||
      req.body.delete_after_download === 1 ||
      req.body.delete_after_download === "1";

    while (attempts < 5) {
      accessCode = generateCode();
      codeHash = hashCode(accessCode);

      try {
        savedDoc = await saveDocument({
          owner_id: ownerId,
          original_name: originalName,
          mime_type: mimeType,
          storage_key: randomKey,
          access_code_hash: codeHash,
          access_code: accessCode,
          file_size: fileSize,
          expires_at: expiresAt,
          storage_mode: storageMode,
          max_downloads: maxDownloads,
          delete_after_download: deleteAfterDownload ? 1 : 0
        });
        break;
      } catch (err) {
        if (err.code === "ER_DUP_ENTRY") {
          attempts++;
          continue;
        }
        if (uploadedToB2) {
          await deleteFromB2({ key: randomKey });
        }
        throw err;
      }
    }

    if (!savedDoc) {
      if (uploadedToB2) {
        await deleteFromB2({ key: randomKey });
      }
      return res.status(500).json({ error: "Failed to allocate a unique access code. Please retry." });
    }

    res.status(201).json({
      success: true,
      access_code: accessCode,
      document: {
        id: savedDoc.id,
        owner_id: ownerId,
        original_name: originalName,
        mime_type: mimeType,
        file_size: fileSize,
        expires_at: expiresAt ? expiresAt.toISOString() : null,
        created_at: savedDoc.created_at,
        is_text: true,
        storage_engine: uploadedToB2 ? "backblaze_b2" : "local_storage"
      }
    });
  } catch (err) {
    console.error("Text save error:", err);
    res.status(500).json({ error: "Server error while saving secret text." });
  }
});

// Helper for comprehensive MIME type resolution
function getMimeType(filename, defaultMime = "application/octet-stream") {
  if (!filename) return defaultMime;
  const ext = path.extname(filename).toLowerCase();
  const mimeMap = {
    // Documents
    ".pdf": "application/pdf",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".doc": "application/msword",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".xls": "application/vnd.ms-excel",
    ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ".ppt": "application/vnd.ms-powerpoint",
    ".odt": "application/vnd.oasis.opendocument.text",
    ".ods": "application/vnd.oasis.opendocument.spreadsheet",
    ".rtf": "application/rtf",
    // Images
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".svg": "image/svg+xml",
    ".bmp": "image/bmp",
    ".ico": "image/x-icon",
    ".avif": "image/avif",
    ".tiff": "image/tiff",
    ".tif": "image/tiff",
    // Text & Code
    ".txt": "text/plain; charset=utf-8",
    ".md": "text/markdown; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".csv": "text/csv; charset=utf-8",
    ".log": "text/plain; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".htm": "text/html; charset=utf-8",
    ".xml": "application/xml; charset=utf-8",
    ".js": "text/plain; charset=utf-8",
    ".mjs": "text/plain; charset=utf-8",
    ".cjs": "text/plain; charset=utf-8",
    ".ts": "text/plain; charset=utf-8",
    ".tsx": "text/plain; charset=utf-8",
    ".jsx": "text/plain; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".py": "text/plain; charset=utf-8",
    ".java": "text/plain; charset=utf-8",
    ".c": "text/plain; charset=utf-8",
    ".cpp": "text/plain; charset=utf-8",
    ".h": "text/plain; charset=utf-8",
    ".hpp": "text/plain; charset=utf-8",
    ".cs": "text/plain; charset=utf-8",
    ".sql": "text/plain; charset=utf-8",
    ".sh": "text/plain; charset=utf-8",
    ".bash": "text/plain; charset=utf-8",
    ".bat": "text/plain; charset=utf-8",
    ".ps1": "text/plain; charset=utf-8",
    ".yaml": "text/plain; charset=utf-8",
    ".yml": "text/plain; charset=utf-8",
    ".toml": "text/plain; charset=utf-8",
    ".ini": "text/plain; charset=utf-8",
    ".env": "text/plain; charset=utf-8",
    // Audio & Video
    ".mp3": "audio/mpeg",
    ".wav": "audio/wav",
    ".ogg": "audio/ogg",
    ".m4a": "audio/mp4",
    ".mp4": "video/mp4",
    ".webm": "video/webm",
    ".zip": "application/zip",
  };

  if (mimeMap[ext]) {
    return mimeMap[ext];
  }

  if (!defaultMime || defaultMime === "application/zip") {
    return "application/octet-stream";
  }
  return defaultMime;
}

function isBrowserNativelyViewable(filename) {
  if (!filename) return false;
  const ext = path.extname(filename).toLowerCase();
  return [
    ".pdf",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".bmp", ".ico", ".avif",
    ".mp3", ".wav", ".ogg", ".m4a",
    ".mp4", ".webm",
    ".html", ".htm"
  ].includes(ext);
}

function escapeHtml(str) {
  if (!str) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

function formatBytesServer(bytes) {
  if (!bytes || bytes === 0) return "0 Bytes";
  const k = 1024;
  const sizes = ["Bytes", "KB", "MB", "GB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + " " + sizes[i];
}

// In-Browser Document Viewer for DOCX, TXT, MD, Code
function renderDocumentViewerHtml({ filename, contentHtml, downloadUrl, isCode = false, codeLang = "" }) {
  const ext = path.extname(filename).toLowerCase();
  let icon = "📄";
  let typeLabel = "Document";
  if ([".docx", ".doc"].includes(ext)) {
    icon = "📘";
    typeLabel = "Word Document";
  } else if ([".xlsx", ".xls", ".csv"].includes(ext)) {
    icon = "📊";
    typeLabel = "Spreadsheet";
  } else if ([".txt", ".md", ".log"].includes(ext)) {
    icon = "📝";
    typeLabel = "Text Document";
  } else if ([".js", ".ts", ".py", ".java", ".c", ".cpp", ".css", ".html", ".json", ".sql", ".sh"].includes(ext)) {
    icon = "💻";
    typeLabel = `${ext.replace(".", "").toUpperCase()} Code`;
  }

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${escapeHtml(filename)} — Document Viewer</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    :root {
      --bg: #09090B;
      --card-bg: #121215;
      --paper-bg: #18181B;
      --border: #27272A;
      --text: #F4F4F5;
      --text-muted: #A1A1AA;
      --accent: #E11D2E;
      --accent-hover: #FF2E44;
      --doc-text: #E4E4E7;
      --doc-heading: #FFFFFF;
      --table-border: #3F3F46;
      --table-header-bg: #1F1F23;
    }
    body.paper-mode {
      --bg: #F4F4F5;
      --card-bg: #FFFFFF;
      --paper-bg: #FFFFFF;
      --border: #E4E4E7;
      --text: #18181B;
      --text-muted: #71717A;
      --doc-text: #27272A;
      --doc-heading: #09090B;
      --table-border: #D4D4D8;
      --table-header-bg: #F4F4F5;
    }
    body {
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
      line-height: 1.6;
      transition: background 0.2s, color 0.2s;
    }
    .top-bar {
      position: sticky;
      top: 0;
      z-index: 50;
      background: var(--card-bg);
      border-bottom: 1px solid var(--border);
      padding: 10px 16px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      backdrop-filter: blur(10px);
    }
    .file-meta {
      display: flex;
      align-items: center;
      gap: 10px;
      min-width: 0;
    }
    .file-icon {
      font-size: 20px;
      flex-shrink: 0;
    }
    .file-details {
      min-width: 0;
    }
    .file-title {
      font-size: 13px;
      font-weight: 600;
      color: var(--text);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .file-badge {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      font-size: 10px;
      font-weight: 500;
      color: var(--text-muted);
      margin-top: 1px;
    }
    .file-actions {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-shrink: 0;
    }
    .btn {
      padding: 6px 12px;
      border-radius: 8px;
      font-size: 11px;
      font-weight: 600;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      text-decoration: none;
      cursor: pointer;
      transition: all 0.15s ease;
      border: 1px solid transparent;
    }
    .btn-secondary {
      background: var(--paper-bg);
      border-color: var(--border);
      color: var(--text);
    }
    .btn-secondary:hover {
      border-color: #52525B;
    }
    .btn-primary {
      background: var(--accent);
      color: #FFFFFF;
    }
    .btn-primary:hover {
      background: var(--accent-hover);
    }
    .viewer-container {
      flex: 1;
      width: 100%;
      max-width: 900px;
      margin: 20px auto;
      padding: 0 16px;
    }
    .document-paper {
      background: var(--paper-bg);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 28px 24px;
      box-shadow: 0 4px 20px rgba(0, 0, 0, 0.25);
      color: var(--doc-text);
      font-size: 14px;
      overflow-wrap: break-word;
      word-wrap: break-word;
    }
    @media (min-width: 640px) {
      .document-paper { padding: 44px 48px; }
    }
    .document-paper h1, .document-paper h2, .document-paper h3, .document-paper h4, .document-paper h5, .document-paper h6 {
      color: var(--doc-heading);
      margin-top: 24px;
      margin-bottom: 12px;
      font-weight: 700;
      line-height: 1.3;
    }
    .document-paper h1:first-child, .document-paper h2:first-child { margin-top: 0; }
    .document-paper p {
      margin-bottom: 14px;
    }
    .document-paper ol, .document-paper ul {
      margin-bottom: 16px;
      padding-left: 24px;
    }
    .document-paper li {
      margin-bottom: 6px;
    }
    .document-paper strong, .document-paper b {
      color: var(--doc-heading);
      font-weight: 600;
    }
    .document-paper blockquote {
      border-left: 3px solid var(--accent);
      padding-left: 14px;
      margin: 16px 0;
      color: var(--text-muted);
      font-style: italic;
    }
    .document-paper table {
      width: 100%;
      border-collapse: collapse;
      margin: 18px 0;
      font-size: 13px;
    }
    .document-paper th, .document-paper td {
      border: 1px solid var(--table-border);
      padding: 8px 12px;
      text-align: left;
    }
    .document-paper th {
      background: var(--table-header-bg);
      font-weight: 600;
      color: var(--doc-heading);
    }
    .document-paper pre, .code-container {
      background: #0B0B0D;
      color: #E4E4E7;
      border: 1px solid #27272A;
      border-radius: 8px;
      padding: 16px;
      overflow-x: auto;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 12px;
      line-height: 1.5;
      margin: 16px 0;
      white-space: pre-wrap;
    }
    @media print {
      .top-bar { display: none !important; }
      body { background: #FFFFFF !important; color: #000000 !important; }
      .viewer-container { max-width: 100% !important; margin: 0 !important; padding: 0 !important; }
      .document-paper { border: none !important; box-shadow: none !important; padding: 0 !important; color: #000000 !important; background: transparent !important; }
      .document-paper h1, .document-paper h2, .document-paper h3, .document-paper strong { color: #000000 !important; }
    }
  </style>
</head>
<body>
  <div class="top-bar">
    <div class="file-meta">
      <span class="file-icon">${icon}</span>
      <div class="file-details">
        <div class="file-title" title="${escapeHtml(filename)}">${escapeHtml(filename)}</div>
        <div class="file-badge">${typeLabel} · In-Browser Native View</div>
      </div>
    </div>
    <div class="file-actions">
      <button type="button" class="btn btn-secondary" onclick="document.body.classList.toggle('paper-mode')" title="Toggle light/paper reading mode">
        🌗 Theme
      </button>
      <button type="button" class="btn btn-secondary" onclick="window.print()" title="Print or save as PDF">
        🖨️ Print
      </button>
      <a href="${downloadUrl}" class="btn btn-primary" title="Download original file">
        ⬇️ Download
      </a>
    </div>
  </div>

  <div class="viewer-container">
    <div class="document-paper">
      ${contentHtml}
    </div>
  </div>
</body>
</html>`;
}

// In-Browser Spreadsheet Viewer for XLSX, XLS
function renderSheetViewerHtml({ filename, sheetHtml, downloadUrl }) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${escapeHtml(filename)} — Spreadsheet Viewer</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: #09090B;
      color: #FAFAFA;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
    }
    .top-bar {
      position: sticky;
      top: 0;
      z-index: 50;
      background: #18181B;
      border-bottom: 1px solid #27272A;
      padding: 10px 16px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
    }
    .file-meta {
      display: flex;
      align-items: center;
      gap: 10px;
      min-width: 0;
    }
    .file-icon { font-size: 20px; }
    .file-title {
      font-size: 13px;
      font-weight: 600;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .file-badge { font-size: 10px; color: #A1A1AA; }
    .file-actions { display: flex; align-items: center; gap: 8px; }
    .btn {
      padding: 6px 12px;
      border-radius: 8px;
      font-size: 11px;
      font-weight: 600;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      text-decoration: none;
      cursor: pointer;
      border: 1px solid transparent;
    }
    .btn-secondary { background: #27272A; color: #FAFAFA; border-color: #3F3F46; }
    .btn-primary { background: #E11D2E; color: #FFFFFF; }
    .btn-primary:hover { background: #FF2E44; }
    .table-container {
      flex: 1;
      padding: 16px;
      overflow: auto;
    }
    table {
      border-collapse: collapse;
      width: 100%;
      min-width: 600px;
      background: #121215;
      border: 1px solid #27272A;
      border-radius: 8px;
      overflow: hidden;
      font-size: 12px;
    }
    th, td {
      border: 1px solid #27272A;
      padding: 8px 12px;
      text-align: left;
    }
    th {
      background: #1F1F23;
      font-weight: 600;
      color: #FFFFFF;
      position: sticky;
      top: 0;
    }
    tr:nth-child(even) td { background: #16161A; }
    tr:hover td { background: #222228; }
  </style>
</head>
<body>
  <div class="top-bar">
    <div class="file-meta">
      <span class="file-icon">📊</span>
      <div class="file-details">
        <div class="file-title" title="${escapeHtml(filename)}">${escapeHtml(filename)}</div>
        <div class="file-badge">Spreadsheet · In-Browser Table View</div>
      </div>
    </div>
    <div class="file-actions">
      <button type="button" class="btn btn-secondary" onclick="window.print()">🖨️ Print</button>
      <a href="${downloadUrl}" class="btn btn-primary">⬇️ Download</a>
    </div>
  </div>
  <div class="table-container">
    ${sheetHtml}
  </div>
</body>
</html>`;
}

// Fallback HTML for unviewable binary formats
function renderBinaryFallbackHtml({ filename, fileSize, downloadUrl }) {
  const sizeStr = formatBytesServer(fileSize || 0);
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${escapeHtml(filename)} — File Preview</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: #09090B;
      color: #FAFAFA;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
    }
    .card {
      background: #18181B;
      border: 1px solid #27272A;
      border-radius: 14px;
      max-width: 440px;
      width: 100%;
      padding: 32px 24px;
      text-align: center;
      box-shadow: 0 10px 30px rgba(0,0,0,0.5);
    }
    .icon { font-size: 48px; margin-bottom: 16px; }
    h2 { font-size: 16px; font-weight: 600; margin-bottom: 8px; word-break: break-all; }
    p { font-size: 12px; color: #A1A1AA; margin-bottom: 24px; line-height: 1.5; }
    .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      background: #E11D2E;
      color: #fff;
      padding: 10px 20px;
      border-radius: 8px;
      text-decoration: none;
      font-size: 13px;
      font-weight: 600;
      transition: background 0.15s;
    }
    .btn:hover { background: #FF2E44; }
  </style>
</head>
<body>
  <div class="card">
    <div class="icon">📦</div>
    <h2>${escapeHtml(filename)}</h2>
    <p>This binary archive (${sizeStr}) requires an external application on your device. Click below to download and open it.</p>
    <a href="${downloadUrl}" class="btn">⬇️ Download File (${sizeStr})</a>
  </div>
</body>
</html>`;
}

// Helper to send uncompressed file data to browser viewer without triggering unexpected download
async function sendFileToViewer(cleanName, data, downloadUrl, res) {
  const ext = path.extname(cleanName).toLowerCase();

  // 1. Word Documents (.docx, .doc)
  if ([".docx", ".doc"].includes(ext)) {
    try {
      const { value: html } = await mammoth.convertToHtml({ buffer: data });
      const content = html && html.trim() ? html : `<p><em>(Document appears to be empty or has no readable text content.)</em></p>`;
      res.setHeader("Content-Type", "text/html; charset=utf-8");
      res.setHeader("X-Content-Type-Options", "nosniff");
      return res.send(renderDocumentViewerHtml({ filename: cleanName, contentHtml: content, downloadUrl }));
    } catch (docxErr) {
      console.warn("[Mammoth Convert Warning]", docxErr.message);
      try {
        const docxZip = new AdmZip(data);
        const docXml = docxZip.getEntry("word/document.xml");
        if (docXml) {
          const rawXml = docXml.getData().toString("utf8");
          const plainText = rawXml.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
          res.setHeader("Content-Type", "text/html; charset=utf-8");
          res.setHeader("X-Content-Type-Options", "nosniff");
          return res.send(renderDocumentViewerHtml({
            filename: cleanName,
            contentHtml: `<div class="code-container">${escapeHtml(plainText)}</div>`,
            downloadUrl
          }));
        }
      } catch (_) {}
    }
  }

  // 2. Spreadsheets (.xlsx, .xls)
  if ([".xlsx", ".xls"].includes(ext)) {
    try {
      const tableHtml = await renderSpreadsheetHtmlTable(data);
      res.setHeader("Content-Type", "text/html; charset=utf-8");
      res.setHeader("X-Content-Type-Options", "nosniff");
      return res.send(renderSheetViewerHtml({ filename: cleanName, sheetHtml: tableHtml, downloadUrl }));
    } catch (sheetErr) {
      console.warn("[Spreadsheet Convert Warning]", sheetErr.message);
    }
  }

  // 3. Text and Source Code
  const isTextOrCode = [
    ".txt", ".md", ".json", ".log", ".csv", ".js", ".mjs", ".cjs", ".ts",
    ".jsx", ".tsx", ".py", ".java", ".c", ".cpp", ".h", ".hpp", ".cs",
    ".css", ".sql", ".sh", ".bash", ".bat", ".ps1", ".yaml", ".yml",
    ".toml", ".ini", ".env", ".xml"
  ].includes(ext);

  if (isTextOrCode) {
    const textContent = data.toString("utf8");
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("X-Content-Type-Options", "nosniff");
    return res.send(renderDocumentViewerHtml({
      filename: cleanName,
      contentHtml: `<pre class="code-container"><code>${escapeHtml(textContent)}</code></pre>`,
      downloadUrl,
      isCode: true,
      codeLang: ext.replace(".", "")
    }));
  }

  // 4. Native Browser Viewable (PDF, Images, Audio, Video, HTML)
  if (isBrowserNativelyViewable(cleanName)) {
    const mimeType = getMimeType(cleanName);
    const safeFilename = path.basename(cleanName).replace(/["\r\n]/g, "_");
    res.setHeader("Content-Type", mimeType);
    res.setHeader("Content-Disposition", `inline; filename="${safeFilename}"`);
    res.setHeader("Content-Length", String(data.length));
    res.setHeader("X-Content-Type-Options", "nosniff");
    return res.send(data);
  }

  // 5. Other binary formats (e.g. .exe, .bin, .iso, .zip)
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.setHeader("X-Content-Type-Options", "nosniff");
  return res.send(renderBinaryFallbackHtml({ filename: cleanName, fileSize: data.length, downloadUrl }));
}

// Render responsive HTML viewer for multi-file archives
function renderArchiveViewerHtml(doc, entries, codeParam, req = null) {
  const token = (req && req.query && (req.query.token || req.query.auth_token)) ? (req.query.token || req.query.auth_token) : "";
  const tokenQuery = token ? `&token=${encodeURIComponent(token)}` : "";
  const isOwnerRoute = (!codeParam || codeParam === "") && doc.id;

  const fileItemsHtml = entries
    .map((e) => {
      const cleanName = e.entryName.replace(/^(\d+_)+/, "");
      const ext = path.extname(cleanName).toLowerCase();
      let icon = "📄";
      if ([".pdf"].includes(ext)) icon = "📕";
      else if ([".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg"].includes(ext)) icon = "🖼️";
      else if ([".txt", ".md", ".json", ".log", ".csv", ".js", ".ts", ".html"].includes(ext)) icon = "📝";
      else if ([".mp3", ".wav", ".ogg"].includes(ext)) icon = "🎵";
      else if ([".mp4", ".webm"].includes(ext)) icon = "🎬";
      else if ([".zip", ".tar", ".gz"].includes(ext)) icon = "📦";

      const sizeStr = formatBytesServer(e.header ? e.header.size : 0);
      const viewFileUrl = isOwnerRoute
        ? `/api/documents/owner/${doc.id}/view?file=${encodeURIComponent(e.entryName)}${tokenQuery}`
        : `/api/documents/download/${codeParam}?action=view&file=${encodeURIComponent(e.entryName)}`;
      const downloadFileUrl = isOwnerRoute
        ? `/api/documents/owner/${doc.id}/download?file=${encodeURIComponent(e.entryName)}${tokenQuery}`
        : `/api/documents/download/${codeParam}?action=download&file=${encodeURIComponent(e.entryName)}`;

      return `
        <div class="file-item">
          <div class="file-info">
            <span class="file-icon">${icon}</span>
            <div class="file-details">
              <div class="file-name" title="${escapeHtml(cleanName)}">${escapeHtml(cleanName)}</div>
              <div class="file-size">${sizeStr}</div>
            </div>
          </div>
          <div class="file-actions">
            <a href="${viewFileUrl}" target="_blank" rel="noopener noreferrer" class="btn-view">
              👁️ View
            </a>
            <a href="${downloadFileUrl}" class="btn-dl">
              ⬇️ Download
            </a>
          </div>
        </div>
      `;
    })
    .join("");

  const dlAllUrl = isOwnerRoute
    ? `/api/documents/owner/${doc.id}/download?format=zip${token ? `&token=${encodeURIComponent(token)}` : ""}`
    : `/api/documents/download/${codeParam}?action=download`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${escapeHtml(doc.original_name)} — DocQevrilo</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background: #09090B;
      color: #FAFAFA;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
      align-items: center;
      padding: 12px;
    }
    @media (min-width: 640px) {
      body { padding: 24px 16px; }
    }
    .container {
      width: 100%;
      max-width: 760px;
      background: #18181B;
      border: 1px solid #27272A;
      border-radius: 14px;
      padding: 16px;
      box-shadow: 0 10px 30px rgba(0,0,0,0.5);
    }
    @media (min-width: 640px) {
      .container { padding: 24px; border-radius: 18px; }
    }
    .header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      border-bottom: 1px solid #27272A;
      padding-bottom: 14px;
      margin-bottom: 16px;
    }
    .title-box {
      display: flex;
      align-items: center;
      gap: 10px;
      min-width: 0;
      flex: 1;
    }
    .title-box span {
      font-size: 24px;
      line-height: 1;
      flex-shrink: 0;
    }
    .title-details {
      min-width: 0;
      flex: 1;
      overflow: hidden;
    }
    .title-details h1 {
      font-size: 15px;
      font-weight: 700;
      color: #fff;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .title-details p {
      font-size: 11px;
      color: #A1A1AA;
      margin-top: 2px;
    }
    .badge {
      background: rgba(225, 29, 46, 0.15);
      color: #E11D2E;
      border: 1px solid rgba(225, 29, 46, 0.3);
      padding: 4px 8px;
      border-radius: 999px;
      font-size: 10px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      flex-shrink: 0;
    }
    .file-item {
      background: #121215;
      border: 1px solid #27272A;
      border-radius: 10px;
      padding: 10px 12px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      margin-bottom: 10px;
      flex-wrap: wrap;
      transition: border-color 0.15s;
    }
    .file-item:hover {
      border-color: #3F3F46;
    }
    .file-info {
      display: flex;
      align-items: center;
      gap: 10px;
      min-width: 140px;
      flex: 1 1 160px;
      overflow: hidden;
    }
    .file-icon {
      font-size: 20px;
      line-height: 1;
      flex-shrink: 0;
    }
    .file-details {
      min-width: 0;
      flex: 1;
      overflow: hidden;
    }
    .file-name {
      font-weight: 600;
      color: #fff;
      font-size: 13px;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
      display: block;
    }
    .file-size {
      font-size: 11px;
      color: #A1A1AA;
      margin-top: 2px;
    }
    .file-actions {
      display: flex;
      align-items: center;
      gap: 6px;
      flex-shrink: 0;
      margin-left: auto;
    }
    .btn-view {
      background: #18181B;
      color: #FAFAFA;
      border: 1px solid #3F3F46;
      padding: 6px 12px;
      border-radius: 7px;
      text-decoration: none;
      font-size: 11px;
      font-weight: 600;
      display: inline-flex;
      align-items: center;
      gap: 5px;
      white-space: nowrap;
      transition: background 0.15s;
    }
    .btn-view:hover { background: #27272A; }
    .btn-dl {
      background: #E11D2E;
      color: #fff;
      border: none;
      padding: 6px 12px;
      border-radius: 7px;
      text-decoration: none;
      font-size: 11px;
      font-weight: 600;
      display: inline-flex;
      align-items: center;
      gap: 5px;
      white-space: nowrap;
      transition: background 0.15s;
    }
    .btn-dl:hover { background: #FF2E44; }
    .dl-all {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      width: 100%;
      background: #27272A;
      color: #fff;
      padding: 10px 16px;
      border-radius: 9px;
      text-decoration: none;
      font-size: 12px;
      font-weight: 600;
      margin-top: 12px;
      border: 1px solid #3F3F46;
      transition: background 0.2s;
    }
    .dl-all:hover { background: #3F3F46; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div class="title-box">
        <span>🗄️</span>
        <div class="title-details">
          <h1 title="${escapeHtml(doc.original_name)}">${escapeHtml(doc.original_name)}</h1>
          <p>${entries.length} ${entries.length === 1 ? 'file' : 'files'} in archive · Secure Stream</p>
        </div>
      </div>
      <span class="badge">DocQevrilo</span>
    </div>

    <div>
      ${fileItemsHtml}
    </div>

    <a href="${dlAllUrl}" class="dl-all">
      📦 Download Entire Archive as .ZIP
    </a>
  </div>
</body>
</html>`;
}

// Fetch document buffer from disk or Backblaze B2 and decrypt AES-256-GCM envelope
async function getDocumentBuffer(storageKey) {
  const filePath = path.join(UPLOADS_DIR, storageKey);
  if (fs.existsSync(filePath)) {
    const raw = fs.readFileSync(filePath);
    return decryptBuffer(raw, storageKey);
  }
  if (isB2Configured()) {
    try {
      const b2Object = await getFromB2({ key: storageKey });
      if (b2Object && b2Object.Body) {
        const chunks = [];
        for await (const chunk of b2Object.Body) {
          chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
        }
        const raw = Buffer.concat(chunks);
        return decryptBuffer(raw, storageKey);
      }
    } catch (b2Err) {
      console.warn("[Backblaze B2 Read Warning]", b2Err.message);
    }
  }
  throw new Error("Physical storage archive is missing.");
}

// Helper function for concurrency-safe streaming with reservation & download tracking
async function streamDocumentToResponse(doc, req, res) {
  const isViewAction = req.query.action === "view" || req.path.includes("/view");

  // Check expiration
  if (doc.expires_at && new Date() > new Date(doc.expires_at)) {
    purgeExpiredDocuments().catch(() => {});
    return res.status(410).json({ error: "This archive has expired and is no longer available." });
  }

  // If download action, check download limits & reserve download atomically
  if (!isViewAction) {
    const reserved = await reserveDownload(doc.id);
    if (!reserved) {
      if (doc.delete_after_download && (doc.download_count || 0) >= 1) {
        return res.status(410).json({
          error: "This archive was configured to delete after its first download and is no longer available."
        });
      }
      if (doc.max_downloads != null && (doc.download_count || 0) >= doc.max_downloads) {
        return res.status(410).json({
          error: `Maximum download limit (${doc.max_downloads} ${doc.max_downloads === 1 ? 'download' : 'downloads'}) has been reached for this archive.`
        });
      }
      return res.status(429).json({
        error: "Maximum simultaneous download capacity reached for this document. Please retry shortly."
      });
    }
  }

  let downloadCompleted = false;

  const cleanupOnClose = () => {
    if (!isViewAction && !downloadCompleted) {
      releaseDownloadReservation(doc.id).catch(() => {});
    }
  };
  res.on("close", cleanupOnClose);

  try {
    const buffer = await getDocumentBuffer(doc.storage_key);

    const isZip =
      (doc.storage_key && doc.storage_key.endsWith(".zip")) ||
      (buffer.length >= 4 && buffer[0] === 0x50 && buffer[1] === 0x4b);

    if (isZip) {
      let zip;
      try {
        zip = new AdmZip(buffer);
      } catch (zipErr) {
        console.warn("[AdmZip Parse Warning]", zipErr.message);
      }

      const entries = zip ? zip.getEntries().filter((e) => !e.isDirectory) : [];

      const codeParam = encodeURIComponent(req.params.access_code || req.query.code || doc.access_code || "");
      const token = (req.query && (req.query.token || req.query.auth_token)) ? (req.query.token || req.query.auth_token) : "";
      const tokenQuery = token ? `&token=${encodeURIComponent(token)}` : "";
      const isOwnerRoute = req.path.includes("/owner/") || (!codeParam && doc.id);

      const getFileDownloadUrl = (entryName = null) => {
        if (isOwnerRoute) {
          return `/api/documents/owner/${doc.id}/download?${entryName ? `file=${encodeURIComponent(entryName)}&` : ""}action=download${tokenQuery}`;
        }
        return `/api/documents/download/${codeParam}?action=download${entryName ? `&file=${encodeURIComponent(entryName)}` : ""}`;
      };

      // 1. User wants to view or download a specific file from the archive
      const requestedFile = req.query.file;
      if (requestedFile && entries.length > 0) {
        const targetEntry = entries.find(
          (e) =>
            e.entryName === requestedFile ||
            e.entryName.replace(/^(\d+_)+/, "") === requestedFile
        );
        if (targetEntry) {
          const cleanName = targetEntry.entryName.replace(/^(\d+_)+/, "");
          const data = targetEntry.getData();

          if (!isViewAction) {
            const mimeType = getMimeType(cleanName);
            res.setHeader("Content-Type", mimeType);
            res.setHeader(
              "Content-Disposition",
              `attachment; filename="${cleanName}"; filename*=UTF-8''${encodeURIComponent(cleanName)}`
            );
            res.setHeader("Content-Length", String(data.length));
            res.setHeader("X-Content-Type-Options", "nosniff");
            downloadCompleted = true;
            res.removeListener("close", cleanupOnClose);
            await finalizeDownload(doc.id);
            if (doc.delete_after_download) {
              setImmediate(() => { purgeExpiredDocuments().catch(() => {}); });
            }
            return res.send(data);
          } else {
            await incrementViewCount(doc.id);
            const downloadUrl = getFileDownloadUrl(targetEntry.entryName);
            return await sendFileToViewer(cleanName, data, downloadUrl, res);
          }
        }
      }

      // 2. Single-file archive (e.g. uploaded single PDF, image, text note, docx, etc.)
      if (entries.length === 1) {
        const entry = entries[0];
        const cleanName = entry.entryName.replace(/^(\d+_)+/, "");
        const data = entry.getData();

        if (isViewAction) {
          await incrementViewCount(doc.id);
          const downloadUrl = getFileDownloadUrl(entry.entryName);
          return await sendFileToViewer(cleanName, data, downloadUrl, res);
        } else {
          // Download action
          downloadCompleted = true;
          res.removeListener("close", cleanupOnClose);
          await finalizeDownload(doc.id);
          if (doc.delete_after_download) {
            setImmediate(() => { purgeExpiredDocuments().catch(() => {}); });
          }

          // If raw ZIP was not explicitly requested, download the real uncompressed file
          if (req.query.format !== "zip") {
            const mimeType = getMimeType(cleanName, doc.mime_type || "application/octet-stream");
            res.setHeader("Content-Type", mimeType);
            res.setHeader(
              "Content-Disposition",
              `attachment; filename="${cleanName}"; filename*=UTF-8''${encodeURIComponent(cleanName)}`
            );
            res.setHeader("Content-Length", String(data.length));
            return res.send(data);
          }
        }
      }

      // 3. Multi-file archive view: Render interactive file browser page
      if (entries.length > 1 && isViewAction) {
        await incrementViewCount(doc.id);
        const codeParamStr = encodeURIComponent(req.params.access_code || req.query.code || "");
        res.setHeader("Content-Type", "text/html; charset=utf-8");
        return res.send(renderArchiveViewerHtml(doc, entries, codeParamStr, req));
      }
    }

    // Default streaming for raw storage or full archive download
    const safeFilename = path.basename(doc.original_name).replace(/["\r\n]/g, "_");
    const codeParam = encodeURIComponent(req.params.access_code || req.query.code || doc.access_code || "");
    const token = (req.query && (req.query.token || req.query.auth_token)) ? (req.query.token || req.query.auth_token) : "";
    const tokenQuery = token ? `&token=${encodeURIComponent(token)}` : "";
    const isOwnerRoute = req.path.includes("/owner/") || (!codeParam && doc.id);
    const downloadUrl = isOwnerRoute
      ? `/api/documents/owner/${doc.id}/download?action=download${tokenQuery}`
      : `/api/documents/download/${codeParam}?action=download`;

    if (isViewAction) {
      await incrementViewCount(doc.id);
      return await sendFileToViewer(doc.original_name, buffer, downloadUrl, res);
    } else {
      downloadCompleted = true;
      res.removeListener("close", cleanupOnClose);
      await finalizeDownload(doc.id);
      if (doc.delete_after_download) {
        setImmediate(() => { purgeExpiredDocuments().catch(() => {}); });
      }
      const mimeType = doc.mime_type || getMimeType(doc.original_name);
      res.setHeader("Content-Type", mimeType);
      res.setHeader("X-Content-Type-Options", "nosniff");
      res.setHeader(
        "Content-Disposition",
        `attachment; filename="${safeFilename}"; filename*=UTF-8''${encodeURIComponent(safeFilename)}`
      );
      res.setHeader("Content-Length", String(buffer.length));
      return res.send(buffer);
    }
  } catch (err) {
    if (!isViewAction && !downloadCompleted) {
      await releaseDownloadReservation(doc.id).catch(() => {});
    }
    if (res.headersSent) {
      res.destroy(err);
      return;
    }
    console.error("Stream error:", err);
    res.status(500).json({ error: "Server error during file transfer: " + err.message });
  }
}

// Validate Access Code & Retrieve Document Info
app.post("/api/documents/access", accessLimiter, async (req, res) => {
  try {
    const { access_code } = req.body;

    if (!access_code || typeof access_code !== "string") {
      return res.status(400).json({ error: "Please enter an access code." });
    }

    const trimmedCode = access_code.trim();

    // Try HMAC hash first, then legacy SHA-256 hash
    // Check if this is a Live Online Share code
    const cleanUpperCode = String(trimmedCode).toUpperCase();
    const isLiveOnline = onlineShareRoutes && typeof onlineShareRoutes.isOwnerOnline === "function"
      ? onlineShareRoutes.isOwnerOnline(cleanUpperCode)
      : false;
    const onlineCodeHash = crypto.createHash("sha256").update(cleanUpperCode).digest("hex");
    let dbOnlineShare = null;
    try {
      if (typeof db.findOnlineShareByHash === "function") {
        dbOnlineShare = await db.findOnlineShareByHash(onlineCodeHash);
      } else if (typeof db.findOnlineShareByCodeHash === "function") {
        dbOnlineShare = await db.findOnlineShareByCodeHash(onlineCodeHash);
      }
    } catch (e) {
      console.warn("[Access Check DB Online Share Warning]", e.message);
    }

    if (isLiveOnline) {
      const activeSession = onlineShareRoutes && typeof onlineShareRoutes.getSessionByCode === "function"
        ? onlineShareRoutes.getSessionByCode(cleanUpperCode)
        : null;
      if (activeSession) {
        activeSession.viewCount = (activeSession.viewCount || 0) + 1;
        try {
          if (typeof db.incrementOnlineShareViewCount === "function") {
            await db.incrementOnlineShareViewCount(activeSession.id);
          }
        } catch (_) {}
      }
      return res.json({
        isOnlineLiveShare: true,
        access_code: cleanUpperCode,
        message: "Live P2P session active! The owner is currently online.",
      });
    }

    if (dbOnlineShare) {
      const shareStatus = dbOnlineShare.session_status || dbOnlineShare.status;
      if (shareStatus === "active") {
        return res.json({
          isOnlineLiveShare: true,
          access_code: cleanUpperCode,
          message: "Live P2P session active!",
        });
      }
      return res.status(410).json({
        error: "This shared file is no longer available. The owner has ended the sharing session or turned offline.",
      });
    }

    let doc = await findDocumentByHash(hashCode(trimmedCode));
    if (!doc) {
      doc = await findDocumentByHash(legacyHashCode(trimmedCode));
    }
    if (!doc && /^[a-f0-9]{64}$/i.test(trimmedCode)) {
      doc = await findDocumentByHash(trimmedCode);
    }

    if (!doc) {
      return res.status(404).json({
        error: "Document not found. Please check your access code."
      });
    }

    // Check expiration
    if (doc.expires_at && new Date() > new Date(doc.expires_at)) {
      purgeExpiredDocuments().catch(() => {});
      return res.status(410).json({
        error: "This document has expired and was automatically deleted."
      });
    }

    // Check delete_after_download
    if (doc.delete_after_download && (doc.download_count || 0) >= 1) {
      return res.status(410).json({
        error: "This archive was configured to delete after its first download and is no longer available."
      });
    }

    // Check max_downloads limit
    if (doc.max_downloads != null && (doc.download_count || 0) >= doc.max_downloads) {
      return res.status(410).json({
        error: `Maximum download limit (${doc.max_downloads} downloads) has been reached for this archive.`
      });
    }

    let isText = false;
    let textPreview = null;
    let singleFileName = doc.original_name;
    let singleFileMime = doc.mime_type;
    let fileCount = doc.file_count || 1;

    try {
      const buffer = await getDocumentBuffer(doc.storage_key);
      const isZip =
        (doc.storage_key && doc.storage_key.endsWith(".zip")) ||
        (buffer.length >= 4 && buffer[0] === 0x50 && buffer[1] === 0x4b);

      if (isZip) {
        const zip = new AdmZip(buffer);
        const entries = zip.getEntries().filter((e) => !e.isDirectory);
        fileCount = entries.length;
        if (entries.length === 1) {
          const entry = entries[0];
          singleFileName = entry.entryName.replace(/^(\d+_)+/, "");
          singleFileMime = getMimeType(singleFileName);
          if (
            singleFileName.toLowerCase().endsWith(".txt") ||
            (singleFileMime && singleFileMime.includes("text/"))
          ) {
            isText = true;
            textPreview = entry.getData().toString("utf8");
          }
        }
      } else {
        const isTxtExt = path.extname(doc.original_name).toLowerCase() === ".txt";
        const isTextMime = doc.mime_type && doc.mime_type.includes("text/plain");
        if (isTxtExt || isTextMime) {
          isText = true;
          textPreview = buffer.toString("utf8");
        }
      }
    } catch (readErr) {
      console.warn("[Access Buffer Inspection Warning]", readErr.message);
    }

    // Track view count
    await incrementViewCount(doc.id);

    const encodedCode = encodeURIComponent(trimmedCode);

    res.json({
      success: true,
      document: {
        id: doc.id,
        original_name: singleFileName,
        archive_name: doc.original_name,
        mime_type: singleFileMime,
        file_size: doc.file_size,
        file_count: fileCount,
        storage_mode: doc.storage_mode || "online",
        max_downloads: doc.max_downloads,
        download_count: doc.download_count || 0,
        active_downloads: doc.active_downloads || 0,
        delete_after_download: Boolean(doc.delete_after_download),
        expires_at: doc.expires_at,
        created_at: doc.created_at,
        view_count: (doc.view_count || 0) + 1,
        is_text: isText,
        text_content: textPreview,
        enteredCode: trimmedCode,
        download_url: `/api/documents/download/${encodedCode}?action=download`,
        view_url: `/api/documents/view/${encodedCode}`
      }
    });
  } catch (err) {
    console.error("Access error:", err);
    res.status(500).json({ error: "Server error while validating access code." });
  }
});

// Common handler for document download and in-browser view
async function handleDownloadOrView(req, res) {
  try {
    let rawCode = req.params.access_code;
    if (!rawCode || rawCode === "undefined" || rawCode === "null") {
      rawCode = req.query.code;
    }

    if (!rawCode || typeof rawCode !== "string") {
      return res.status(400).json({ error: "Access code is required." });
    }

    const trimmed = rawCode.trim();
    let doc = null;

    if (isValidCodeFormat(trimmed)) {
      doc = await findDocumentByHash(hashCode(trimmed));
      if (!doc) {
        doc = await findDocumentByHash(legacyHashCode(trimmed));
      }
    } else if (/^[a-f0-9]{64}$/i.test(trimmed)) {
      doc = await findDocumentByHash(trimmed);
    }

    // Check if rawCode is actually a numeric document ID
    if (!doc && /^\d+$/.test(trimmed)) {
      const byId = await findDocumentById(trimmed);
      if (byId) {
        let authorized = false;
        if (req.user && byId.owner_id && Number(req.user.id) === Number(byId.owner_id)) {
          authorized = true;
        } else if (req.query.code) {
          const qc = req.query.code.trim();
          if (hashCode(qc) === byId.access_code_hash || legacyHashCode(qc) === byId.access_code_hash) {
            authorized = true;
          }
        } else if (!byId.access_code_hash) {
          authorized = true;
        }
        if (authorized) {
          doc = byId;
        }
      }
    }

    // Fallback search if regex check didn't match
    if (!doc) {
      doc = await findDocumentByHash(hashCode(trimmed));
      if (!doc) {
        doc = await findDocumentByHash(legacyHashCode(trimmed));
      }
    }

    // Check query param code if still not found
    if (!doc && req.query.code) {
      const qTrimmed = req.query.code.trim();
      doc = await findDocumentByHash(hashCode(qTrimmed));
      if (!doc) {
        doc = await findDocumentByHash(legacyHashCode(qTrimmed));
      }
    }

    if (!doc) {
      return res.status(404).json({ error: "Document not found. Please check your access code." });
    }

    await streamDocumentToResponse(doc, req, res);
  } catch (err) {
    if (res.headersSent) {
      res.destroy(err);
      return;
    }
    console.error("Download/View error:", err);
    res.status(500).json({ error: "Server error during file download/view." });
  }
}

// Routes for both download and view
app.get("/api/documents/download/:access_code", optionalAuth, handleDownloadOrView);
app.get("/api/documents/download", optionalAuth, handleDownloadOrView);
app.get("/api/documents/view/:access_code", optionalAuth, handleDownloadOrView);
app.get("/api/documents/view", optionalAuth, handleDownloadOrView);

// Dedicated owner direct download and view routes (no access code required for owner; authenticated via Bearer token or short-lived ticket)
app.get("/api/documents/owner/:id/view", optionalAuth, async (req, res) => {
  try {
    const doc = await findDocumentById(req.params.id);
    if (!doc) {
      return res.status(404).json({ error: "Document not found." });
    }
    if (!(await verifyOwnerDocAccess(req, doc))) {
      return res.status(403).json({ error: "Unauthorized access to document." });
    }
    req.query.action = "view";
    await streamDocumentToResponse(doc, req, res);
  } catch (err) {
    if (res.headersSent) {
      res.destroy(err);
      return;
    }
    console.error("Owner view error:", err);
    res.status(500).json({ error: "Server error during file view." });
  }
});

app.get("/api/documents/owner/:id/download", optionalAuth, async (req, res) => {
  try {
    const doc = await findDocumentById(req.params.id);
    if (!doc) {
      return res.status(404).json({ error: "Document not found." });
    }
    if (!(await verifyOwnerDocAccess(req, doc))) {
      return res.status(403).json({ error: "Unauthorized access to document." });
    }
    req.query.action = "download";
    await streamDocumentToResponse(doc, req, res);
  } catch (err) {
    if (res.headersSent) {
      res.destroy(err);
      return;
    }
    console.error("Owner download error:", err);
    res.status(500).json({ error: "Server error during file download." });
  }
});

// Direct Retrieve Endpoint via POST (Matching Step 9 of Architecture Guide)
app.post("/api/documents/retrieve", accessLimiter, async (req, res) => {
  try {
    const { code } = req.body || {};
    if (!code || typeof code !== "string" || !isValidCodeFormat(code.trim())) {
      return res.status(404).json({ message: "Document not found or expired." });
    }

    const trimmed = code.trim();
    let doc = await findDocumentByHash(hashCode(trimmed));
    if (!doc) {
      doc = await findDocumentByHash(legacyHashCode(trimmed));
    }

    if (!doc) {
      return res.status(404).json({ message: "Document not found or expired." });
    }

    await streamDocumentToResponse(doc, req, res);
  } catch (err) {
    if (res.headersSent) {
      res.destroy(err);
      return;
    }
    console.error("Retrieve error:", err);
    res.status(500).json({ message: "An internal server error occurred." });
  }
});

// Edit / Update Document (Requires Authentication)
app.put("/api/documents/:id", requireAuth, async (req, res) => {
  try {
    const docId = req.params.id;
    const doc = await findDocumentById(docId);
    if (!doc) {
      return res.status(404).json({ error: "Document not found." });
    }
    if (doc.owner_id && Number(doc.owner_id) !== Number(req.user.id)) {
      return res.status(403).json({ error: "You do not have permission to edit this document." });
    }

    const { name, title, expiry, text, storage_mode, max_downloads, delete_after_download } = req.body;
    let newName = (name || title || "").trim();
    if (newName) {
      const originalExt = path.extname(doc.original_name);
      if (originalExt && !path.extname(newName)) {
        newName = `${newName}${originalExt}`;
      }
    } else {
      newName = doc.original_name;
    }

    let newExpiresAt = doc.expires_at;
    if (expiry !== undefined) {
      newExpiresAt = calculateExpiresAt(expiry);
    }

    let newFileSize = doc.file_size;
    const isTextDoc = (doc.mime_type && doc.mime_type.includes("text")) || doc.original_name.endsWith(".txt");
    if (isTextDoc && typeof text === "string") {
      newFileSize = Buffer.byteLength(text, "utf8");
      const filePath = path.join(UPLOADS_DIR, doc.storage_key);
      try {
        fs.writeFileSync(filePath, text, "utf8");
      } catch (fsErr) {
        console.warn("[Local File Update Warning]", fsErr.message);
      }
      if (isB2Configured()) {
        try {
          await uploadToB2({
            key: doc.storage_key,
            body: Buffer.from(text, "utf8"),
            contentType: doc.mime_type || "text/plain; charset=utf-8",
            contentLength: newFileSize,
          });
        } catch (b2Err) {
          console.warn("[B2 File Update Warning]", b2Err.message);
        }
      }
    }

    const updated = await updateDocument(doc.id, req.user.id, {
      original_name: newName,
      expires_at: newExpiresAt,
      file_size: newFileSize,
      storage_mode: storage_mode,
      max_downloads: max_downloads,
      delete_after_download: delete_after_download,
    });

    res.json({
      success: true,
      message: "Document updated successfully.",
      document: updated,
    });
  } catch (err) {
    console.error("Update document error:", err);
    res.status(500).json({ error: "Failed to update document." });
  }
});

// Map to store temporary 6-digit OTPs for Access Code security verification: Map<userId, { codeHash: string, expiresAt: number, action: string, docId: number }>
const accessCodeOtps = new Map();

// Helper to verify 2FA credentials (Password + PIN or Password + OTP)
async function verifyUserForCodeAction(userId, docId, body = {}) {
  const { password, method, pin, securityPin, otp } = body;
  if (!password || typeof password !== "string") {
    const err = new Error("Your account login password is required.");
    err.status = 401;
    throw err;
  }

  const user = await findUserWithSecretsById(userId);
  if (!user) {
    const err = new Error("User account not found.");
    err.status = 404;
    throw err;
  }

  const isPasswordValid = await bcrypt.compare(password, user.password_hash);
  if (!isPasswordValid) {
    const err = new Error("Incorrect account login password.");
    err.status = 401;
    throw err;
  }

  const rawPin = pin || securityPin;
  const cleanPin = rawPin && typeof rawPin === "string" ? rawPin.trim() : "";
  const cleanOtp = otp && typeof otp === "string" ? otp.trim() : "";
  const resolvedMethod = method || (cleanPin ? "pin" : cleanOtp ? "otp" : "");

  if (resolvedMethod === "pin") {
    if (!cleanPin || !/^\d{4}$/.test(cleanPin)) {
      const err = new Error("Please enter your valid 4-digit Security PIN.");
      err.status = 400;
      throw err;
    }
    if (!user.security_pin_hash) {
      const err = new Error("No 4-digit Security PIN is configured on your profile. Please use Email OTP or set your PIN in Profile.");
      err.status = 400;
      throw err;
    }
    const isPinValid = await bcrypt.compare(cleanPin, user.security_pin_hash);
    if (!isPinValid) {
      const err = new Error("Incorrect 4-digit Security PIN.");
      err.status = 401;
      throw err;
    }
  } else if (resolvedMethod === "otp") {
    if (!cleanOtp || !/^\d{6}$/.test(cleanOtp)) {
      const err = new Error("Please enter the 6-digit OTP sent to your email.");
      err.status = 400;
      throw err;
    }
    const record = accessCodeOtps.get(userId);
    if (!record || Date.now() > record.expiresAt) {
      const err = new Error("Verification OTP has expired or was not requested. Please click 'Send OTP' to receive a new code.");
      err.status = 400;
      throw err;
    }
    const inputHash = crypto.createHash("sha256").update(cleanOtp).digest("hex");
    if (inputHash !== record.codeHash) {
      const err = new Error("Invalid 6-digit OTP code.");
      err.status = 401;
      throw err;
    }
    // Invalidate consumed OTP
    accessCodeOtps.delete(userId);
  } else {
    const err = new Error("Invalid verification method. Please select 4-Digit Security PIN or Email OTP.");
    err.status = 400;
    throw err;
  }

  return user;
}

// Request Email OTP for revealing or regenerating access code
app.post("/api/documents/request-code-otp", requireAuth, accessLimiter, async (req, res) => {
  try {
    const { docId, action } = req.body;
    if (!docId) {
      return res.status(400).json({ error: "Document ID is required." });
    }
    const doc = await findDocumentById(docId);
    if (!doc) {
      return res.status(404).json({ error: "Document not found." });
    }
    if (doc.owner_id && Number(doc.owner_id) !== Number(req.user.id)) {
      return res.status(403).json({ error: "Unauthorized access to document." });
    }

    const otpCode = createOtpCode();
    const codeHash = crypto.createHash("sha256").update(otpCode).digest("hex");

    accessCodeOtps.set(req.user.id, {
      codeHash,
      expiresAt: Date.now() + 10 * 60 * 1000,
      action: action || "reveal",
      docId: doc.id,
    });

    console.log(`\n======================================================`);
    console.log(`[DOCUMENT 2FA OTP] Security OTP dispatched for ${req.user.email} (${action || 'reveal'})`);
    console.log(`======================================================\n`);

    try {
      await sendAccessCodeOtpEmail(req.user.email, otpCode, doc.original_name, action || "reveal");
    } catch (mailErr) {
      console.warn("[Send Access Code OTP Mail Warning]:", mailErr.message);
      const isLocalDev = process.env.NODE_ENV !== "production" && !process.env.RENDER;
      if (isLocalDev) {
        return res.json({
          success: true,
          emailSent: false,
          devOtp: otpCode,
          message: `[Dev Mode] Brevo IP blocked. Code: ${otpCode} (also in terminal).`,
        });
      }
      throw mailErr;
    }

    res.json({
      success: true,
      message: `A 6-digit verification OTP has been sent to ${req.user.email}.`,
    });
  } catch (err) {
    console.error("[Request Code OTP Error]", err);
    res.status(500).json({ error: err.message || "Failed to send verification OTP." });
  }
});

// Verify credentials and reveal access code
app.post("/api/documents/:id/verify-and-reveal", requireAuth, accessLimiter, async (req, res) => {
  try {
    const docId = req.params.id;
    const doc = await findDocumentById(docId);
    if (!doc) {
      return res.status(404).json({ error: "Document not found." });
    }
    if (doc.owner_id && Number(doc.owner_id) !== Number(req.user.id)) {
      return res.status(403).json({ error: "Unauthorized access to document." });
    }

    await verifyUserForCodeAction(req.user.id, doc.id, req.body);

    res.json({
      success: true,
      access_code: doc.access_code,
    });
  } catch (err) {
    res.status(err.status || 400).json({ error: err.message || "Verification failed." });
  }
});

// Regenerate Document Access Code (Requires Password + PIN or Password + OTP)
app.post("/api/documents/:id/regenerate-code", requireAuth, accessLimiter, async (req, res) => {
  try {
    const docId = req.params.id;
    const doc = await findDocumentById(docId);
    if (!doc) {
      return res.status(404).json({ error: "Document not found." });
    }
    if (!doc.owner_id || Number(doc.owner_id) !== Number(req.user.id)) {
      return res.status(403).json({ error: "You do not have permission to regenerate code for this document." });
    }

    await verifyUserForCodeAction(req.user.id, doc.id, req.body);

    const newCode = generateCode();
    const newHash = hashCode(newCode);

    await updateDocumentAccessCode(doc.id, newCode, newHash);

    res.json({
      success: true,
      message: "Access code regenerated successfully.",
      access_code: newCode,
    });
  } catch (err) {
    res.status(err.status || 400).json({ error: err.message || "Failed to regenerate access code." });
  }
});

// Delete Document (Requires Authentication)
app.delete("/api/documents/:id", requireAuth, async (req, res) => {
  try {
    const docId = req.params.id;
    const doc = await findDocumentById(docId);
    if (!doc) {
      return res.status(404).json({ error: "Document not found." });
    }
    if (doc.owner_id && Number(doc.owner_id) !== Number(req.user.id)) {
      return res.status(403).json({ error: "You do not have permission to delete this document." });
    }

    if (doc.active_downloads > 0) {
      return res.status(409).json({
        error: "Document currently has an active download in progress. Please retry in a few moments."
      });
    }

    // Delete from Backblaze B2
    if (isB2Configured()) {
      try {
        await deleteFromB2({ key: doc.storage_key });
      } catch (b2Err) {
        if (b2Err.name !== "NoSuchKey" && b2Err.$metadata?.httpStatusCode !== 404) {
          console.warn("[B2 Delete Warning]", b2Err.message);
        }
      }
    }

    // Delete local storage file if exists
    const filePath = path.join(UPLOADS_DIR, doc.storage_key);
    if (fs.existsSync(filePath)) {
      try {
        fs.unlinkSync(filePath);
      } catch (fsErr) {
        console.warn("[Local File Delete Warning]", fsErr.message);
      }
    }

    // Delete from TiDB Cloud
    await deleteDocument(doc.id, req.user.id);

    res.json({
      success: true,
      message: "Document deleted successfully.",
      id: doc.id,
    });
  } catch (err) {
    console.error("Delete document error:", err);
    res.status(500).json({ error: "Failed to delete document." });
  }
});

// Automatic Cleanup: Purge expired documents from TiDB Cloud, Backblaze B2, and disk
let isPurging = false;
async function purgeExpiredDocuments() {
  if (isPurging) return 0;
  isPurging = true;
  try {
    const cleanableDocs = await findCleanableDocuments();
    if (!cleanableDocs || cleanableDocs.length === 0) return 0;

    console.log(`[Auto-Purge] Found ${cleanableDocs.length} cleanable document(s). Processing...`);

    for (const doc of cleanableDocs) {
      // 1. Delete physical file from Backblaze B2
      if (isB2Configured() && doc.storage_key) {
        try {
          await deleteFromB2({ key: doc.storage_key });
          console.log(`[Auto-Purge] Deleted B2 object: ${doc.storage_key}`);
        } catch (b2Err) {
          if (b2Err.name !== "NoSuchKey" && b2Err.$metadata?.httpStatusCode !== 404) {
            console.warn(`[Auto-Purge B2 Warning] ${doc.storage_key}:`, b2Err.message);
          }
        }
      }

      // 2. Delete local storage file if present
      if (doc.storage_key) {
        const filePath = path.join(UPLOADS_DIR, doc.storage_key);
        if (fs.existsSync(filePath)) {
          try {
            fs.unlinkSync(filePath);
          } catch (_) {}
        }
      }
    }

    // 3. Purge records from database
    const expiredIds = cleanableDocs.map((d) => d.id);
    await deleteExpiredDocumentRecords(expiredIds);
    console.log(`[Auto-Purge] Successfully deleted ${expiredIds.length} document record(s) from database.`);
    return expiredIds.length;
  } catch (err) {
    console.error("[Auto-Purge Error]", err);
    return 0;
  } finally {
    isPurging = false;
  }
}

app.set("purgeExpiredDocuments", purgeExpiredDocuments);

// GET /api/documents/mine - List the authenticated user's documents and Online Sharing status
app.get("/api/documents/mine", requireAuth, async (req, res) => {
  try {
    await purgeExpiredDocuments();
    const docs = await listUserDocuments(req.user.id, 50);

    let onlineShares = [];
    try {
      if (typeof db.listActiveOnlineSharesByOwner === "function") {
        const rawShares = await db.listActiveOnlineSharesByOwner(req.user.id);
        onlineShares = rawShares.map((s) => ({
          id: `online_${s.id}`,
          online_share_id: s.id,
          original_name: s.file_name,
          file_size: s.file_size,
          mime_type: s.mime_type,
          storage_mode: "online",
          session_status: s.session_status,
          view_count: s.view_count || 0,
          download_count: s.download_count || 0,
          max_downloads: s.max_downloads === "unlimited" || !s.max_downloads ? null : Number(s.max_downloads),
          delete_after_download: Boolean(s.delete_after_download),
          created_at: s.created_at,
          expires_at: s.expires_at,
          is_online_live: true,
        }));
      }
    } catch (e) {
      console.warn("[List Mine Online Shares Warning]", e.message);
    }

    // Provide short-lived (15m), single-document scoped tickets (mitigates session token exposure in URLs)
    const enrichedDocs = docs.map((doc) => {
      const codeParam = doc.access_code ? encodeURIComponent(doc.access_code) : "";
      const docTicket = generateDocAccessTicket(req.user.id, doc.id);
      const ticketParam = `ticket=${encodeURIComponent(docTicket)}`;
      return {
        ...doc,
        view_url: doc.access_code
          ? `/api/documents/view/${codeParam}`
          : `/api/documents/owner/${doc.id}/view?${ticketParam}`,
        download_url: doc.access_code
          ? `/api/documents/download/${codeParam}?action=download`
          : `/api/documents/owner/${doc.id}/download?${ticketParam}`,
        owner_view_url: `/api/documents/owner/${doc.id}/view?${ticketParam}`,
        owner_download_url: `/api/documents/owner/${doc.id}/download?${ticketParam}`
      };
    });
    res.json({
      success: true,
      documents: [...onlineShares, ...enrichedDocs]
    });
  } catch (err) {
    console.error("List mine error:", err);
    res.status(500).json({ error: "Failed to list user documents." });
  }
});

// GET /api/documents/status/:id - Return safe document status without exposing credentials
app.get("/api/documents/status/:id", requireAuth, async (req, res) => {
  try {
    const doc = await findDocumentById(req.params.id);
    if (!doc) {
      return res.status(404).json({ error: "Document not found." });
    }
    if (doc.owner_id && Number(doc.owner_id) !== Number(req.user.id)) {
      return res.status(403).json({ error: "Unauthorized access to document status." });
    }

    res.json({
      success: true,
      document: {
        id: doc.id,
        fileName: doc.original_name,
        fileCount: doc.file_count,
        fileSize: doc.file_size,
        storageMode: doc.storage_mode,
        downloadCount: doc.download_count,
        maxDownloads: doc.max_downloads,
        activeDownloads: doc.active_downloads,
        deleteAfterDownload: Boolean(doc.delete_after_download),
        expiresAt: doc.expires_at,
        createdAt: doc.created_at,
        status: doc.status,
      }
    });
  } catch (err) {
    console.error("Status error:", err);
    res.status(500).json({ error: "Failed to retrieve document status." });
  }
});

// Recent Documents list (Strictly private to the authenticated owner)
app.get("/api/documents/recent", optionalAuth, async (req, res) => {
  try {
    if (!req.user) {
      return res.json({
        success: true,
        documents: []
      });
    }

    // Automatically purge expired documents first
    await purgeExpiredDocuments();

    const docs = await listUserDocuments(req.user.id, 50);
    const enrichedDocs = docs.map((doc) => {
      const codeParam = doc.access_code ? encodeURIComponent(doc.access_code) : "";
      const docTicket = generateDocAccessTicket(req.user.id, doc.id);
      const ticketParam = `ticket=${encodeURIComponent(docTicket)}`;
      return {
        ...doc,
        view_url: doc.access_code
          ? `/api/documents/view/${codeParam}`
          : `/api/documents/owner/${doc.id}/view?${ticketParam}`,
        download_url: doc.access_code
          ? `/api/documents/download/${codeParam}?action=download`
          : `/api/documents/owner/${doc.id}/download?${ticketParam}`,
        owner_view_url: `/api/documents/owner/${doc.id}/view?${ticketParam}`,
        owner_download_url: `/api/documents/owner/${doc.id}/download?${ticketParam}`
      };
    });
    res.json({
      success: true,
      documents: enrichedDocs
    });
  } catch (err) {
    console.error("List error:", err);
    res.status(500).json({ error: "Failed to list recent documents." });
  }
});

// ---------------------------------------------------------------------------
// DOCQEVRILO AI ASSISTANT ROUTES (Powered by Google Gemini API & @google/genai)
// ---------------------------------------------------------------------------

// Helper: Authorize document access for AI operations (owner or valid access code)
async function resolveDocumentForAi(docId, req) {
  const doc = await findDocumentById(docId);
  if (!doc) {
    const err = new Error("Document not found.");
    err.status = 404;
    throw err;
  }

  // Check expiration
  if (doc.expires_at && new Date() > new Date(doc.expires_at)) {
    const err = new Error("This document has expired and is no longer available.");
    err.status = 410;
    throw err;
  }

  const isOwner = req.user && doc.owner_id && Number(req.user.id) === Number(doc.owner_id);
  const providedCode = req.headers["x-access-code"] || req.query.code || req.body?.access_code;
  const isCodeValid =
    providedCode &&
    (hashCode(providedCode.trim()) === doc.access_code_hash ||
      legacyHashCode(providedCode.trim()) === doc.access_code_hash);

  if (!isOwner && !isCodeValid) {
    const err = new Error("Unauthorized to access this document for AI analysis. Please provide valid access credentials.");
    err.status = 403;
    throw err;
  }

  return doc;
}

// Helper: Retrieve and extract document text buffer
async function getDocumentExtractedText(doc, refresh = false) {
  if (!refresh && textCache.has(doc.id)) {
    return textCache.get(doc.id);
  }

  const buffer = await getDocumentBuffer(doc.storage_key);
  const extracted = await extractDocumentText(buffer, doc.original_name, doc.mime_type);
  textCache.set(doc.id, extracted);
  return extracted;
}

// AI Status & Configuration Check
app.get("/api/ai/status", optionalAuth, (req, res) => {
  res.json(getGeminiStatus());
});

// Optional: Configure or update GEMINI_API_KEY from frontend
app.post("/api/ai/config", requireAuth, async (req, res) => {
  try {
    const { apiKey } = req.body;
    if (!apiKey || typeof apiKey !== "string" || apiKey.trim().length < 10) {
      return res.status(400).json({ error: "Please enter a valid Google Gemini API Key." });
    }

    process.env.GEMINI_API_KEY = apiKey.trim();
    res.json({
      success: true,
      message: "Google Gemini API Key configured successfully.",
      status: getGeminiStatus(),
    });
  } catch (err) {
    res.status(500).json({ error: err.message || "Failed to configure Google Gemini API Key." });
  }
});

// 1. AI Document Summarizer with Exact Bullet Count & Complete PDF Coverage
app.post("/api/ai/documents/:id/summary", optionalAuth, accessLimiter, async (req, res) => {
  try {
    const doc = await resolveDocumentForAi(req.params.id, req);
    const mode = req.body?.mode || req.query?.mode || "simple_learning";
    const bulletCount = parseInt(
      req.body?.bulletCount || req.body?.bullet_count || req.query?.bullets || req.query?.count || 80,
      10
    );
    const refresh = Boolean(req.body?.refresh || req.query?.refresh);

    if (refresh) {
      for (const k of summaryCache.keys()) {
        if (k.startsWith(`${doc.id}_`)) summaryCache.delete(k);
      }
      textCache.delete(doc.id);
    }

    const { fullText, chunks, totalPages } = await getDocumentExtractedText(doc, refresh);

    if (!fullText || !fullText.trim()) {
      return res.status(400).json({
        error: "This document contains no readable text to summarize.",
      });
    }

    const summaryResult = await generateSummary(
      doc.id,
      fullText,
      doc.original_name,
      { mode, bulletCount, chunks, totalPages },
      refresh,
      chunks,
      totalPages
    );

    res.json({
      success: true,
      documentName: doc.original_name,
      ...summaryResult,
    });
  } catch (err) {
    console.error("[AI Summary Error]", err);
    res.status(err.status || 500).json({ error: err.message || "Failed to generate AI summary." });
  }
});

// 2. Ask AI - Context-Aware Q&A with Citations
app.post("/api/ai/documents/:id/chat", optionalAuth, accessLimiter, async (req, res) => {
  try {
    const doc = await resolveDocumentForAi(req.params.id, req);
    const { question, history } = req.body;

    if (!question || typeof question !== "string" || !question.trim()) {
      return res.status(400).json({ error: "Please enter a question to ask the AI." });
    }

    const { fullText, chunks } = await getDocumentExtractedText(doc);
    if (!fullText || !fullText.trim()) {
      return res.status(400).json({
        error: "This document contains no readable text for answering questions.",
      });
    }

    const answerResult = await answerQuestion(doc.id, fullText, chunks, question.trim(), history || []);
    res.json({
      success: true,
      documentName: doc.original_name,
      ...answerResult,
    });
  } catch (err) {
    console.error("[AI Chat Error]", err);
    res.status(err.status || 500).json({ error: err.message || "Failed to answer question." });
  }
});

// 3. AI Quiz Generator - Customizable MCQs
app.post("/api/ai/documents/:id/quiz", optionalAuth, accessLimiter, async (req, res) => {
  try {
    const doc = await resolveDocumentForAi(req.params.id, req);
    const { topic, difficulty, questionCount } = req.body || {};

    const { fullText } = await getDocumentExtractedText(doc);
    if (!fullText || !fullText.trim()) {
      return res.status(400).json({
        error: "This document contains no readable text to generate quiz questions from.",
      });
    }

    const refresh = Boolean(req.body?.refresh || req.query?.refresh);
    const quizResult = await generateQuiz(doc.id, fullText, {
      topic: topic || "All Topics",
      difficulty: difficulty || "medium",
      questionCount: questionCount || 5,
      refresh,
    });

    res.json({
      success: true,
      documentName: doc.original_name,
      ...quizResult,
    });
  } catch (err) {
    console.error("[AI Quiz Error]", err);
    res.status(err.status || 500).json({ error: err.message || "Failed to generate quiz." });
  }
});

// Serve frontend static build if present (for single-server / VPS / PaaS deployment)
const FRONTEND_DIST = path.join(__dirname, "../frontend/dist");
if (fs.existsSync(FRONTEND_DIST)) {
  app.use(express.static(FRONTEND_DIST));
  app.use((req, res, next) => {
    if (req.path.startsWith("/api")) {
      return next();
    }
    res.sendFile(path.join(FRONTEND_DIST, "index.html"));
  });
}

// 404 handler for unmatched API routes or unhandled requests
app.use((req, res) => {
  res.status(404).json({
    success: false,
    message: `Route not found: ${req.method} ${req.originalUrl}`,
  });
});

// Centralized error handler (never leaks internal stack traces)
app.use((err, req, res, _next) => {
  console.error(`[Server Error][${req.requestId || "no-id"}]`, err.message);
  const status = err.status && Number.isInteger(err.status) ? err.status : 500;
  res.status(status).json({
    success: false,
    error: status >= 500 ? "An internal server error occurred." : err.message || "Request failed.",
    requestId: req.requestId,
  });
});

// Start Server & Connect TiDB Cloud & Backblaze B2
async function startServer() {
  await initDatabase();
  await adminRoutes.bootstrapAdmin();
  await testB2Connection();

  // Run initial auto-purge of any expired documents
  await purgeExpiredDocuments();

  // Continuously auto-purge expired documents every 30 seconds
  setInterval(async () => {
    try {
      await purgeExpiredDocuments();
    } catch (e) {
      console.error("[Auto-Purge Cron Error]", e.message);
    }
  }, 30 * 1000);

  const httpServer = http.createServer(app);
  initP2PSocketServer(httpServer, {
    corsOriginCheck,
    jwtSecret: effectiveJwtSecret,
  });

  httpServer.listen(PORT, HOST, () => {
    console.log(`[Secure Vault Backend] Running on http://${HOST}:${PORT} (Socket.IO P2P Signaling Active)`);
  });
}

startServer();

module.exports = app;
