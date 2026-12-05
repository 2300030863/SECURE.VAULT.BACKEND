const mysql = require("mysql2/promise");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
require("dotenv").config();

let pool = null;
let isTiDBConnected = false;
let dbMode = "uninitialized";

// Local storage fallback paths (strictly for local development / testing)
const LOCAL_DB_FILE = path.join(__dirname, "local_documents.json");
const LOCAL_USERS_FILE = path.join(__dirname, "local_users.json");
const LOCAL_AUDIT_FILE = path.join(__dirname, "local_audit_logs.json");
const LOCAL_OTP_LIMITS_FILE = path.join(__dirname, "local_otp_rate_limits.json");
const LOCAL_ONLINE_SHARES_FILE = path.join(__dirname, "local_online_shares.json");
const LOCAL_SESSIONS_FILE = path.join(__dirname, "local_sessions.json");

// ---------------------------------------------------------------------------
// Local JSON Fallback Helpers (Development Only)
// ---------------------------------------------------------------------------
function loadLocalDocs() {
  try {
    if (fs.existsSync(LOCAL_DB_FILE)) {
      const data = fs.readFileSync(LOCAL_DB_FILE, "utf8");
      return JSON.parse(data);
    }
  } catch (err) {
    console.error("[Local DB Fallback] Error reading documents file:", err.message);
  }
  return [];
}

function saveLocalDocs(docs) {
  try {
    fs.writeFileSync(LOCAL_DB_FILE, JSON.stringify(docs, null, 2), "utf8");
  } catch (err) {
    console.error("[Local DB Fallback] Error writing documents file:", err.message);
  }
}

function loadLocalUsers() {
  try {
    if (fs.existsSync(LOCAL_USERS_FILE)) {
      const data = fs.readFileSync(LOCAL_USERS_FILE, "utf8");
      return JSON.parse(data);
    }
  } catch (err) {
    console.error("[Local DB Fallback] Error reading users file:", err.message);
  }
  return [];
}

function saveLocalUsers(users) {
  try {
    fs.writeFileSync(LOCAL_USERS_FILE, JSON.stringify(users, null, 2), "utf8");
  } catch (err) {
    console.error("[Local DB Fallback] Error writing users file:", err.message);
  }
}

function loadLocalAuditLogs() {
  try {
    if (fs.existsSync(LOCAL_AUDIT_FILE)) {
      const data = fs.readFileSync(LOCAL_AUDIT_FILE, "utf8");
      return JSON.parse(data);
    }
  } catch (err) {
    console.error("[Local DB Fallback] Error reading audit file:", err.message);
  }
  return [];
}

function saveLocalAuditLogs(logs) {
  try {
    fs.writeFileSync(LOCAL_AUDIT_FILE, JSON.stringify(logs, null, 2), "utf8");
  } catch (err) {
    console.error("[Local DB Fallback] Error writing audit file:", err.message);
  }
}

function loadLocalOtpLimits() {
  try {
    if (fs.existsSync(LOCAL_OTP_LIMITS_FILE)) {
      const data = fs.readFileSync(LOCAL_OTP_LIMITS_FILE, "utf8");
      return JSON.parse(data);
    }
  } catch (err) {
    console.error("[Local DB Fallback] Error reading OTP rate limits file:", err.message);
  }
  return {};
}

function saveLocalOtpLimits(data) {
  try {
    fs.writeFileSync(LOCAL_OTP_LIMITS_FILE, JSON.stringify(data, null, 2), "utf8");
  } catch (err) {
    console.error("[Local DB Fallback] Error writing OTP rate limits file:", err.message);
  }
}

function loadLocalOnlineShares() {
  try {
    if (fs.existsSync(LOCAL_ONLINE_SHARES_FILE)) {
      const data = fs.readFileSync(LOCAL_ONLINE_SHARES_FILE, "utf8");
      return JSON.parse(data);
    }
  } catch (err) {
    console.error("[Local DB Fallback] Error reading online shares file:", err.message);
  }
  return [];
}

function saveLocalOnlineShares(shares) {
  try {
    fs.writeFileSync(LOCAL_ONLINE_SHARES_FILE, JSON.stringify(shares, null, 2), "utf8");
  } catch (err) {
    console.error("[Local DB Fallback] Error writing online shares file:", err.message);
  }
}

// ---------------------------------------------------------------------------
// Safe Additive Schema Migration Helpers
// Handles idempotency by inspecting specific MySQL error codes (1060, 1061)
// rather than blindly swallowing real database or network errors.
// ---------------------------------------------------------------------------
async function safeAddColumn(targetPool, tableName, columnName, columnDefinition) {
  try {
    await targetPool.query(`ALTER TABLE ${tableName} ADD COLUMN ${columnName} ${columnDefinition};`);
    console.log(`[TiDB Migration] Added column '${columnName}' to '${tableName}'.`);
    return true;
  } catch (err) {
    // 1060 = ER_DUP_FIELDNAME (column already exists)
    if (err.errno === 1060 || err.code === "ER_DUP_FIELDNAME") {
      return false;
    }
    console.error(`[TiDB Migration Error] Failed adding column '${columnName}' to '${tableName}':`, err.message);
    throw err;
  }
}

async function safeAddIndex(targetPool, tableName, indexName, indexDefinition) {
  try {
    await targetPool.query(`ALTER TABLE ${tableName} ADD INDEX ${indexName} ${indexDefinition};`);
    console.log(`[TiDB Migration] Added index '${indexName}' to '${tableName}'.`);
    return true;
  } catch (err) {
    // 1061 = ER_DUP_KEYNAME (index already exists)
    if (err.errno === 1061 || err.code === "ER_DUP_KEYNAME") {
      return false;
    }
    console.error(`[TiDB Migration Error] Failed adding index '${indexName}' to '${tableName}':`, err.message);
    throw err;
  }
}

// ---------------------------------------------------------------------------
// Database Initialization
// ---------------------------------------------------------------------------
async function initDatabase() {
  const isProduction = process.env.NODE_ENV === "production";
  const host = process.env.TIDB_HOST;
  const user = process.env.TIDB_USER;
  const password = process.env.TIDB_PASSWORD;
  const database = process.env.TIDB_DATABASE || "test";
  const port = parseInt(process.env.TIDB_PORT || "4000", 10);
  const caCertPath = process.env.TIDB_CA_PATH;

  if (isProduction && (!host || !user || !password)) {
    const errorMsg =
      "[TiDB Fatal] Missing required TiDB credentials (TIDB_HOST, TIDB_USER, TIDB_PASSWORD) in production environment. " +
      "Refusing to fall back to volatile local JSON storage on Render.";
    console.error(errorMsg);
    throw new Error(errorMsg);
  }

  if (host && user) {
    try {
      console.log(`[TiDB] Connecting to TiDB Cloud cluster at ${host}:${port} (${database})...`);

      const sslConfig = {
        minVersion: "TLSv1.2",
        rejectUnauthorized: true,
      };

      if (caCertPath && fs.existsSync(caCertPath)) {
        sslConfig.ca = fs.readFileSync(caCertPath);
      }

      pool = mysql.createPool({
        host,
        port,
        user,
        password,
        database,
        ssl: sslConfig,
        waitForConnections: true,
        connectionLimit: parseInt(process.env.TIDB_CONNECTION_LIMIT || "10", 10),
        queueLimit: 0,
        enableKeepAlive: true,
        keepAliveInitialDelay: 10000,
        connectTimeout: 15000,
      });

      pool.on("error", (err) => {
        console.error("[TiDB Pool Error]", err.message);
      });

      // Verify connection
      const connection = await pool.getConnection();
      console.log(`[TiDB] Successfully connected to TiDB Cloud cluster (${database})!`);
      connection.release();

      // 1. Users Table
      await pool.query(`
        CREATE TABLE IF NOT EXISTS users (
          id BIGINT AUTO_INCREMENT PRIMARY KEY,
          full_name VARCHAR(255) NOT NULL,
          email VARCHAR(255) NOT NULL UNIQUE,
          password_hash VARCHAR(255) NOT NULL,
          occupation VARCHAR(100) NULL,
          security_pin_hash VARCHAR(255) NULL,
          email_verified TINYINT(1) NOT NULL DEFAULT 1,
          role VARCHAR(20) NOT NULL DEFAULT 'user',
          status VARCHAR(20) NOT NULL DEFAULT 'active',
          created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
      `);

      await safeAddColumn(pool, "users", "occupation", "VARCHAR(100) NULL");
      await safeAddColumn(pool, "users", "security_pin_hash", "VARCHAR(255) NULL");
      await safeAddColumn(pool, "users", "email_verified", "TINYINT(1) NOT NULL DEFAULT 1");
      await safeAddColumn(pool, "users", "role", "VARCHAR(20) NOT NULL DEFAULT 'user'");
      await safeAddColumn(pool, "users", "status", "VARCHAR(20) NOT NULL DEFAULT 'active'");
      await safeAddColumn(pool, "users", "token_version", "INT NOT NULL DEFAULT 1");
      await pool.query(`CREATE TABLE IF NOT EXISTS admin_audit_logs (
        id BIGINT AUTO_INCREMENT PRIMARY KEY,
        admin_id BIGINT NOT NULL,
        action VARCHAR(100) NOT NULL,
        target_user_id BIGINT NULL,
        details JSON NULL,
        ip_address VARCHAR(64) NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX idx_admin_audit_created (created_at),
        INDEX idx_admin_audit_target (target_user_id)
      )`);

      await pool.query(`
        CREATE TABLE IF NOT EXISTS account_otp_tokens (
          id BIGINT AUTO_INCREMENT PRIMARY KEY,
          user_id BIGINT NOT NULL,
          email VARCHAR(255) NOT NULL,
          purpose VARCHAR(40) NOT NULL,
          otp_hash CHAR(64) NOT NULL,
          link_token_hash CHAR(64) NULL,
          full_name VARCHAR(255) NULL,
          expires_at DATETIME NOT NULL,
          used_at DATETIME NULL,
          created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
          INDEX idx_account_otp_lookup (user_id, purpose, used_at),
          INDEX idx_account_otp_expiry (expires_at),
          INDEX idx_account_link_token (link_token_hash)
        );
      `);
      await safeAddColumn(pool, "account_otp_tokens", "link_token_hash", "CHAR(64) NULL");
      await safeAddColumn(pool, "account_otp_tokens", "full_name", "VARCHAR(255) NULL");
      await safeAddIndex(pool, "account_otp_tokens", "idx_account_link_token", "(link_token_hash)");

      // 2. Documents Table (Metadata for Backblaze B2 objects)
      // Plain-text access codes are NEVER stored here; only access_code_hash is used for lookups.
      await pool.query(`
        CREATE TABLE IF NOT EXISTS documents (
          id BIGINT AUTO_INCREMENT PRIMARY KEY,
          owner_id BIGINT NULL,
          original_name VARCHAR(255) NOT NULL,
          mime_type VARCHAR(100) DEFAULT 'application/octet-stream',
          storage_key VARCHAR(500) NOT NULL,
          access_code_hash CHAR(64) NOT NULL UNIQUE,
          access_code VARCHAR(50) NULL,
          file_size BIGINT NOT NULL,
          file_count INT NOT NULL DEFAULT 1,
          storage_mode VARCHAR(32) NOT NULL DEFAULT 'online',
          view_count INT DEFAULT 0,
          download_count INT DEFAULT 0,
          max_downloads INT NULL DEFAULT NULL,
          active_downloads INT NOT NULL DEFAULT 0,
          delete_after_download TINYINT(1) NOT NULL DEFAULT 0,
          expires_at DATETIME NULL,
          created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
          INDEX idx_owner (owner_id),
          INDEX idx_code_hash (access_code_hash),
          INDEX idx_expires (expires_at),
          INDEX idx_storage_mode (storage_mode)
        );
      `);

      // Additive column migrations for pre-existing tables
      await safeAddColumn(pool, "documents", "owner_id", "BIGINT NULL");
      await safeAddColumn(pool, "documents", "access_code", "VARCHAR(50) NULL");
      await safeAddColumn(pool, "documents", "view_count", "INT DEFAULT 0");
      await safeAddColumn(pool, "documents", "download_count", "INT DEFAULT 0");
      await safeAddColumn(pool, "documents", "file_count", "INT NOT NULL DEFAULT 1");
      await safeAddColumn(pool, "documents", "storage_mode", "VARCHAR(32) NOT NULL DEFAULT 'online'");
      await safeAddColumn(pool, "documents", "max_downloads", "INT NULL DEFAULT NULL");
      await safeAddColumn(pool, "documents", "active_downloads", "INT NOT NULL DEFAULT 0");
      await safeAddColumn(pool, "documents", "delete_after_download", "TINYINT(1) NOT NULL DEFAULT 0");
      await safeAddIndex(pool, "documents", "idx_expires", "(expires_at)");
      await safeAddIndex(pool, "documents", "idx_storage_mode", "(storage_mode)");

      // 3. Password Reset Tokens Table (with attempt tracking, token hash, and hashed OTP)
      await pool.query(`
        CREATE TABLE IF NOT EXISTS password_reset_tokens (
          id BIGINT AUTO_INCREMENT PRIMARY KEY,
          user_id BIGINT NOT NULL,
          email VARCHAR(255) NULL,
          token_hash CHAR(64) NOT NULL UNIQUE,
          otp_hash CHAR(64) NULL,
          otp_code VARCHAR(10) NULL,
          attempt_count INT NOT NULL DEFAULT 0,
          expires_at DATETIME NOT NULL,
          used_at DATETIME NULL,
          created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
          INDEX idx_reset_user (user_id),
          INDEX idx_reset_expiry (expires_at),
          INDEX idx_reset_otp (email, otp_code),
          INDEX idx_reset_otp_hash (email, otp_hash),
          INDEX idx_reset_token_hash (token_hash)
        );
      `);

      await safeAddColumn(pool, "password_reset_tokens", "otp_hash", "CHAR(64) NULL");
      await safeAddColumn(pool, "password_reset_tokens", "otp_code", "VARCHAR(10) NULL");
      await safeAddColumn(pool, "password_reset_tokens", "email", "VARCHAR(255) NULL");
      await safeAddColumn(pool, "password_reset_tokens", "attempt_count", "INT NOT NULL DEFAULT 0");
      await safeAddIndex(pool, "password_reset_tokens", "idx_reset_otp_hash", "(email, otp_hash)");
      await safeAddIndex(pool, "password_reset_tokens", "idx_reset_token_hash", "(token_hash)");

      // 4. Persistent OTP Rate Limiting Table (survives restarts)
      await pool.query(`
        CREATE TABLE IF NOT EXISTS otp_rate_limits (
          id BIGINT AUTO_INCREMENT PRIMARY KEY,
          rate_key VARCHAR(191) NOT NULL UNIQUE,
          attempts INT NOT NULL DEFAULT 0,
          first_attempt_at BIGINT NOT NULL,
          locked_until BIGINT NOT NULL DEFAULT 0,
          updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
          INDEX idx_rate_key (rate_key)
        );
      `);

      // 5. Online Temporary Sharing Sessions Table
      // Plain-text access codes and actual file contents are NEVER stored here;
      // only metadata and access_code_hash are used for presence & verification.
      await pool.query(`
        CREATE TABLE IF NOT EXISTS online_shares (
          id BIGINT AUTO_INCREMENT PRIMARY KEY,
          owner_id BIGINT NULL,
          access_code_hash CHAR(64) NOT NULL UNIQUE,
          file_name VARCHAR(255) NOT NULL,
          file_size BIGINT NOT NULL,
          mime_type VARCHAR(120) DEFAULT 'application/octet-stream',
          session_status VARCHAR(20) NOT NULL DEFAULT 'active',
          view_count INT NOT NULL DEFAULT 0,
          download_count INT NOT NULL DEFAULT 0,
          max_downloads VARCHAR(20) DEFAULT 'unlimited',
          delete_after_download BOOLEAN DEFAULT FALSE,
          created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
          last_heartbeat TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
          expires_at DATETIME NOT NULL,
          ended_at DATETIME NULL,
          INDEX idx_online_code_hash (access_code_hash),
          INDEX idx_online_owner (owner_id, session_status),
          INDEX idx_online_heartbeat (last_heartbeat),
          INDEX idx_online_status (session_status)
        );
      `);

      try { await pool.query("ALTER TABLE online_shares MODIFY owner_id BIGINT NULL"); } catch (_) {}
      await safeAddColumn(pool, "online_shares", "session_status", "VARCHAR(20) NOT NULL DEFAULT 'active'");
      await safeAddColumn(pool, "online_shares", "view_count", "INT NOT NULL DEFAULT 0");
      await safeAddColumn(pool, "online_shares", "download_count", "INT NOT NULL DEFAULT 0");
      await safeAddColumn(pool, "online_shares", "max_downloads", "VARCHAR(20) DEFAULT 'unlimited'");
      await safeAddColumn(pool, "online_shares", "delete_after_download", "BOOLEAN DEFAULT FALSE");
      await safeAddColumn(pool, "online_shares", "last_heartbeat", "TIMESTAMP DEFAULT CURRENT_TIMESTAMP");
      await safeAddColumn(pool, "online_shares", "expires_at", "DATETIME NOT NULL");
      await safeAddColumn(pool, "online_shares", "ended_at", "DATETIME NULL");
      await safeAddColumn(pool, "online_shares", "reserved_slots", "INT NOT NULL DEFAULT 0");
      await safeAddColumn(pool, "online_shares", "owner_token_hash", "CHAR(64) NULL");
      await safeAddIndex(pool, "online_shares", "idx_online_code_hash", "(access_code_hash)");
      await safeAddIndex(pool, "online_shares", "idx_online_owner", "(owner_id, session_status)");
      await safeAddIndex(pool, "online_shares", "idx_online_heartbeat", "(last_heartbeat)");

      await pool.query(`
        CREATE TABLE IF NOT EXISTS online_share_recipients (
          id BIGINT AUTO_INCREMENT PRIMARY KEY,
          session_id BIGINT NOT NULL,
          recipient_id VARCHAR(64) NOT NULL,
          recipient_token_hash CHAR(64) NOT NULL,
          status VARCHAR(30) NOT NULL DEFAULT 'connected',
          bytes_transferred BIGINT NOT NULL DEFAULT 0,
          download_completed BOOLEAN NOT NULL DEFAULT FALSE,
          reservation_id VARCHAR(64) NULL,
          lease_version INT NOT NULL DEFAULT 0,
          lease_expires_at BIGINT NOT NULL DEFAULT 0,
          connected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
          last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
          completed_at DATETIME NULL,
          INDEX idx_osr_session (session_id),
          INDEX idx_osr_recipient (recipient_id),
          INDEX idx_osr_status (status)
        );
      `);

      await safeAddColumn(pool, "online_share_recipients", "reservation_id", "VARCHAR(64) NULL");
      await safeAddColumn(pool, "online_share_recipients", "lease_version", "INT NOT NULL DEFAULT 0");
      await safeAddColumn(pool, "online_share_recipients", "lease_expires_at", "BIGINT NOT NULL DEFAULT 0");

      await pool.query(`
        CREATE TABLE IF NOT EXISTS online_share_tickets (
          ticket VARCHAR(128) PRIMARY KEY,
          session_id BIGINT NOT NULL,
          token VARCHAR(256) NOT NULL,
          role VARCHAR(32) NOT NULL,
          recipient_id VARCHAR(128) NULL,
          expires_at BIGINT NOT NULL,
          created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
          INDEX idx_ost_expires (expires_at)
        );
      `);

      await pool.query(`
        CREATE TABLE IF NOT EXISTS revoked_jtis (
          jti VARCHAR(128) PRIMARY KEY,
          expires_at BIGINT NOT NULL,
          created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
          INDEX idx_rj_expires (expires_at)
        );
      `);

      await pool.query(`
        CREATE TABLE IF NOT EXISTS refresh_tokens (
          token_hash CHAR(64) PRIMARY KEY,
          user_id BIGINT NOT NULL,
          family_id VARCHAR(64) NOT NULL,
          token_version INT NOT NULL DEFAULT 1,
          expires_at BIGINT NOT NULL,
          used TINYINT(1) NOT NULL DEFAULT 0,
          revoked TINYINT(1) NOT NULL DEFAULT 0,
          created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
          INDEX idx_rt_user (user_id),
          INDEX idx_rt_family (family_id),
          INDEX idx_rt_expires (expires_at)
        );
      `);

      isTiDBConnected = true;
      dbMode = "tidb_cloud";
      console.log("[TiDB] Schema migrations completed and verified.");
      return;
    } catch (err) {
      if (isProduction) {
        console.error("[TiDB Fatal] Connection to TiDB Cloud failed in production mode:", err);
        pool = null;
        isTiDBConnected = false;
        dbMode = "failed";
        throw err;
      }
      console.warn(`[TiDB Warning] Could not connect to TiDB Cloud: ${err.message}`);
      console.warn("[TiDB] Development mode: falling back to local file storage.");
      pool = null;
      isTiDBConnected = false;
      dbMode = "local_fallback";
    }
  } else {
    if (isProduction) {
      throw new Error("[TiDB Fatal] Production mode requires TIDB_HOST and TIDB_USER to be set.");
    }
    console.log("[TiDB] Operating in local development database mode (JSON fallback).");
    isTiDBConnected = false;
    dbMode = "local_dev";
  }

  // Ensure local files exist for development
  if (!fs.existsSync(LOCAL_DB_FILE)) saveLocalDocs([]);
  if (!fs.existsSync(LOCAL_USERS_FILE)) saveLocalUsers([]);
  if (!fs.existsSync(LOCAL_AUDIT_FILE)) saveLocalAuditLogs([]);
  if (!fs.existsSync(LOCAL_OTP_LIMITS_FILE)) saveLocalOtpLimits({});
}

// ---------------------------------------------------------------------------
// User Operations
// ---------------------------------------------------------------------------
async function findUserByEmail(email) {
  const normalizedEmail = email.toLowerCase().trim();
  if (isTiDBConnected && pool) {
    const [rows] = await pool.query(
      `SELECT id, full_name, email, password_hash, occupation, security_pin_hash, email_verified, role, status, created_at FROM users WHERE LOWER(email) = ? LIMIT 1`,
      [normalizedEmail]
    );
    return rows[0] || null;
  } else {
    const users = loadLocalUsers();
    return users.find((u) => u.email === normalizedEmail) || null;
  }
}

async function findUserById(id) {
  if (isTiDBConnected && pool) {
    const [rows] = await pool.query(
      `SELECT id, full_name, email, occupation, email_verified, role, status, (security_pin_hash IS NOT NULL) AS has_security_pin, created_at FROM users WHERE id = ? LIMIT 1`,
      [id]
    );
    if (!rows[0]) return null;
    return {
      ...rows[0],
      has_security_pin: Boolean(rows[0].has_security_pin),
    };
  } else {
    const users = loadLocalUsers();
    const user = users.find((u) => u.id === Number(id));
    if (!user) return null;
    const { password_hash, security_pin_hash, ...safeUser } = user;
    return {
      ...safeUser,
      has_security_pin: Boolean(security_pin_hash),
    };
  }
}

async function findUserWithSecretsById(id) {
  if (isTiDBConnected && pool) {
    const [rows] = await pool.query(
      `SELECT id, full_name, email, password_hash, occupation, security_pin_hash, email_verified, created_at FROM users WHERE id = ? LIMIT 1`,
      [id]
    );
    return rows[0] || null;
  } else {
    const users = loadLocalUsers();
    return users.find((u) => u.id === Number(id)) || null;
  }
}

async function createUser({ full_name, email, password_hash, occupation = null, security_pin_hash = null }) {
  const normalizedEmail = email.toLowerCase().trim();
  const cleanOccupation = occupation && typeof occupation === "string" ? occupation.trim() : null;
  if (isTiDBConnected && pool) {
    const [result] = await pool.query(
      `INSERT INTO users (full_name, email, password_hash, occupation, security_pin_hash, email_verified) VALUES (?, ?, ?, ?, ?, 0)`,
      [full_name.trim(), normalizedEmail, password_hash, cleanOccupation, security_pin_hash]
    );
    return {
      id: result.insertId,
      full_name: full_name.trim(),
      email: normalizedEmail,
      occupation: cleanOccupation,
      has_security_pin: Boolean(security_pin_hash),
      email_verified: false,
      created_at: new Date().toISOString(),
    };
  } else {
    const users = loadLocalUsers();
    if (users.some((u) => u.email === normalizedEmail)) {
      const err = new Error("Email already registered");
      err.code = "ER_DUP_ENTRY";
      throw err;
    }
    const newUser = {
      id: users.length ? Math.max(...users.map((u) => u.id || 0)) + 1 : 1,
      full_name: full_name.trim(),
      email: normalizedEmail,
      password_hash,
      occupation: cleanOccupation,
      security_pin_hash,
      email_verified: false,
      role: "user",
      status: "active",
      created_at: new Date().toISOString(),
    };
    users.push(newUser);
    saveLocalUsers(users);
    const { password_hash: _, security_pin_hash: __, ...safeUser } = newUser;
    return {
      ...safeUser,
      has_security_pin: Boolean(security_pin_hash),
    };
  }
}

async function updateUserProfile(id, { full_name, occupation, security_pin_hash }) {
  const updates = [];
  const params = [];
  if (full_name && typeof full_name === "string" && full_name.trim()) {
    updates.push("full_name = ?");
    params.push(full_name.trim());
  }
  if (occupation !== undefined) {
    updates.push("occupation = ?");
    params.push(occupation && typeof occupation === "string" ? occupation.trim() : null);
  }
  if (security_pin_hash) {
    updates.push("security_pin_hash = ?");
    params.push(security_pin_hash);
  }
  if (updates.length > 0) {
    params.push(id);
    if (isTiDBConnected && pool) {
      await pool.query(`UPDATE users SET ${updates.join(", ")} WHERE id = ?`, params);
    } else {
      let users = loadLocalUsers();
      users = users.map((u) => {
        if (u.id === Number(id)) {
          return {
            ...u,
            ...(full_name ? { full_name: full_name.trim() } : {}),
            ...(occupation !== undefined ? { occupation: occupation ? occupation.trim() : null } : {}),
            ...(security_pin_hash ? { security_pin_hash } : {}),
          };
        }
        return u;
      });
      saveLocalUsers(users);
    }
  }
  return await findUserById(id);
}

async function markUserEmailVerified(id) {
  if (isTiDBConnected && pool) {
    await pool.query("UPDATE users SET email_verified = 1 WHERE id = ?", [id]);
    return;
  }
  const users = loadLocalUsers().map((user) =>
    user.id === Number(id) ? { ...user, email_verified: true } : user
  );
  saveLocalUsers(users);
}

// ---------------------------------------------------------------------------
// Document Status Enrichment
// ---------------------------------------------------------------------------
function enrichDocumentStatus(doc, now = new Date()) {
  const isExpired = Boolean(doc.expires_at && new Date(doc.expires_at) <= now);
  const isLimitReached = Boolean(
    doc.max_downloads != null && doc.max_downloads > 0 && (doc.download_count || 0) >= doc.max_downloads
  );
  const isDownloadedAndPendingDelete = Boolean(
    doc.delete_after_download && (doc.download_count || 0) >= 1
  );

  let status = "active";
  if (isExpired) {
    status = "expired";
  } else if (isLimitReached) {
    status = "limit_reached";
  } else if (isDownloadedAndPendingDelete) {
    status = "deleted_after_download";
  }

  return {
    ...doc,
    access_code: doc.access_code || null,
    status,
    is_expired: isExpired,
    is_limit_reached: isLimitReached,
    is_downloaded_and_pending_delete: isDownloadedAndPendingDelete,
  };
}

// ---------------------------------------------------------------------------
// Document Operations
// ---------------------------------------------------------------------------

/**
 * Saves a document's metadata to the database.
 * Notice: Plaintext access codes are not persisted to the database.
 * The access_code column is explicitly set to NULL, and verification is done
 * purely using access_code_hash.
 */
async function saveDocument({
  owner_id = null,
  original_name,
  mime_type,
  storage_key,
  access_code_hash,
  access_code = null, // Ignored for DB persistence to prevent plain-text storage leaks
  file_size,
  expires_at,
  file_count = 1,
  storage_mode = "online",
  max_downloads = null,
  delete_after_download = 0,
}) {
  const normStorageMode = storage_mode || "online";
  const normMaxDownloads = max_downloads && Number(max_downloads) > 0 ? Number(max_downloads) : null;
  const normDeleteAfterDownload = delete_after_download ? 1 : 0;

  if (isTiDBConnected && pool) {
    const [result] = await pool.query(
      `INSERT INTO documents
        (owner_id, original_name, mime_type, storage_key, access_code_hash, access_code,
         file_size, expires_at, file_count, storage_mode, max_downloads, active_downloads, delete_after_download)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`,
      [
        owner_id,
        original_name,
        mime_type || "application/zip",
        storage_key,
        access_code_hash,
        access_code || null,
        file_size,
        expires_at || null,
        file_count || 1,
        normStorageMode,
        normMaxDownloads,
        normDeleteAfterDownload,
      ]
    );

    return {
      id: result.insertId,
      owner_id,
      original_name,
      mime_type,
      storage_key,
      access_code_hash,
      access_code: access_code || null,
      file_size,
      file_count: file_count || 1,
      storage_mode: normStorageMode,
      max_downloads: normMaxDownloads,
      active_downloads: 0,
      delete_after_download: normDeleteAfterDownload,
      download_count: 0,
      expires_at,
      created_at: new Date().toISOString(),
    };
  } else {
    const docs = loadLocalDocs();
    if (docs.some((d) => d.access_code_hash === access_code_hash)) {
      const err = new Error("Duplicate access code hash");
      err.code = "ER_DUP_ENTRY";
      throw err;
    }
    const newDoc = {
      id: docs.length ? Math.max(...docs.map((d) => d.id || 0)) + 1 : 1,
      owner_id: owner_id ? Number(owner_id) : null,
      original_name,
      mime_type: mime_type || "application/zip",
      storage_key,
      access_code_hash,
      access_code: access_code || null,
      file_size,
      file_count: file_count || 1,
      storage_mode: normStorageMode,
      max_downloads: normMaxDownloads,
      active_downloads: 0,
      delete_after_download: normDeleteAfterDownload,
      download_count: 0,
      view_count: 0,
      expires_at: expires_at ? new Date(expires_at).toISOString() : null,
      created_at: new Date().toISOString(),
    };
    docs.unshift(newDoc);
    saveLocalDocs(docs);
    return newDoc;
  }
}

async function findDocumentByHash(access_code_hash) {
  if (isTiDBConnected && pool) {
    const [rows] = await pool.query(
      `SELECT id, owner_id, original_name, mime_type, storage_key, access_code_hash,
              NULL AS access_code, file_size, expires_at, created_at,
              COALESCE(view_count, 0) AS view_count,
              COALESCE(download_count, 0) AS download_count,
              COALESCE(file_count, 1) AS file_count,
              COALESCE(storage_mode, 'online') AS storage_mode,
              max_downloads,
              COALESCE(active_downloads, 0) AS active_downloads,
              COALESCE(delete_after_download, 0) AS delete_after_download
       FROM documents
       WHERE access_code_hash = ?
       LIMIT 1`,
      [access_code_hash]
    );
    return rows[0] ? enrichDocumentStatus(rows[0]) : null;
  } else {
    const docs = loadLocalDocs();
    const doc = docs.find((d) => d.access_code_hash === access_code_hash);
    if (!doc) return null;
    return enrichDocumentStatus({
      ...doc,
      view_count: doc.view_count || 0,
      download_count: doc.download_count || 0,
      file_count: doc.file_count || 1,
      storage_mode: doc.storage_mode || "online",
      max_downloads: doc.max_downloads !== undefined ? doc.max_downloads : null,
      active_downloads: doc.active_downloads || 0,
      delete_after_download: doc.delete_after_download ? 1 : 0,
    });
  }
}

async function findDocumentById(id) {
  if (isTiDBConnected && pool) {
    const [rows] = await pool.query(
      `SELECT id, owner_id, original_name, mime_type, storage_key, access_code_hash,
              access_code, file_size, expires_at, created_at,
              COALESCE(view_count, 0) AS view_count,
              COALESCE(download_count, 0) AS download_count,
              COALESCE(file_count, 1) AS file_count,
              COALESCE(storage_mode, 'online') AS storage_mode,
              max_downloads,
              COALESCE(active_downloads, 0) AS active_downloads,
              COALESCE(delete_after_download, 0) AS delete_after_download
       FROM documents
       WHERE id = ?
       LIMIT 1`,
      [id]
    );
    return rows[0] ? enrichDocumentStatus(rows[0]) : null;
  } else {
    const docs = loadLocalDocs();
    const doc = docs.find((d) => d.id === Number(id));
    if (!doc) return null;
    return enrichDocumentStatus({
      ...doc,
      view_count: doc.view_count || 0,
      download_count: doc.download_count || 0,
      file_count: doc.file_count || 1,
      storage_mode: doc.storage_mode || "online",
      max_downloads: doc.max_downloads !== undefined ? doc.max_downloads : null,
      active_downloads: doc.active_downloads || 0,
      delete_after_download: doc.delete_after_download ? 1 : 0,
    });
  }
}

// ---------------------------------------------------------------------------
// Atomic Download Protection & Reservation
// ---------------------------------------------------------------------------

/**
 * Atomically reserves a download slot for document `id`.
 * Validates expiration, active concurrent slots, and max_downloads.
 * Returns true if a slot was successfully reserved; false otherwise.
 */
async function reserveDownload(id) {
  const now = new Date();
  if (isTiDBConnected && pool) {
    const [result] = await pool.query(
      `UPDATE documents
       SET active_downloads = active_downloads + 1
       WHERE id = ?
         AND (expires_at IS NULL OR expires_at > ?)
         AND (max_downloads IS NULL OR (download_count + active_downloads) < max_downloads)
         AND (delete_after_download = 0 OR download_count = 0)`,
      [id, now]
    );
    return result.affectedRows > 0;
  } else {
    const docs = loadLocalDocs();
    const doc = docs.find((d) => d.id === Number(id));
    if (!doc) return false;
    if (doc.expires_at && new Date(doc.expires_at) <= now) return false;
    const currentActive = doc.active_downloads || 0;
    const currentDownloads = doc.download_count || 0;
    if (
      doc.max_downloads !== null &&
      doc.max_downloads !== undefined &&
      currentDownloads + currentActive >= doc.max_downloads
    ) {
      return false;
    }
    if (doc.delete_after_download && currentDownloads > 0) return false;
    doc.active_downloads = currentActive + 1;
    saveLocalDocs(docs);
    return true;
  }
}

/**
 * Releases an active download slot if a download fails, times out, or is cancelled.
 */
async function releaseDownloadReservation(id) {
  if (!id) return false;
  if (isTiDBConnected && pool) {
    try {
      const [result] = await pool.query(
        `UPDATE documents SET active_downloads = GREATEST(active_downloads - 1, 0) WHERE id = ? AND active_downloads > 0`,
        [id]
      );
      return result.affectedRows > 0;
    } catch (e) {
      console.warn("[TiDB Release Download Reservation Warning]", e.message);
      return false;
    }
  } else {
    const docs = loadLocalDocs();
    const doc = docs.find((d) => d.id === Number(id));
    if (doc && (doc.active_downloads || 0) > 0) {
      doc.active_downloads = Math.max(0, doc.active_downloads - 1);
      saveLocalDocs(docs);
      return true;
    }
    return false;
  }
}

/**
 * Finalizes a successfully completed download.
 * Atomically decrements active_downloads and increments download_count.
 * Throws an explicit error if no active reservation was present to finalize.
 */
async function finalizeDownload(id) {
  if (!id) {
    throw new Error("Document ID is required to finalize download.");
  }

  if (isTiDBConnected && pool) {
    const [result] = await pool.query(
      `UPDATE documents
       SET download_count = download_count + 1,
           active_downloads = GREATEST(active_downloads - 1, 0)
       WHERE id = ? AND active_downloads > 0`,
      [id]
    );

    if (result.affectedRows === 0) {
      throw new Error(`[Download Finalize Error] No active reservation found to finalize for document ${id}.`);
    }
    return true;
  } else {
    const docs = loadLocalDocs();
    const doc = docs.find((d) => d.id === Number(id));
    if (!doc || (doc.active_downloads || 0) <= 0) {
      throw new Error(`[Download Finalize Error] No active reservation found to finalize for document ${id}.`);
    }
    doc.download_count = (doc.download_count || 0) + 1;
    doc.active_downloads = Math.max(0, doc.active_downloads - 1);
    saveLocalDocs(docs);
    return true;
  }
}

// ---------------------------------------------------------------------------
// Expiration, Cleanup & Backblaze B2 Coordination
//
// DESIGN CONTRACT:
// 1. findCleanableDocuments() identifies eligible documents (active_downloads = 0).
// 2. The worker / caller must delete the physical objects from Backblaze B2 first.
// 3. deleteExpiredDocumentRecords() is called ONLY AFTER B2 deletion succeeds or
//    is reliably queued, avoiding orphaned objects in B2.
// ---------------------------------------------------------------------------

async function findCleanableDocuments() {
  const now = new Date();
  if (isTiDBConnected && pool) {
    const [rows] = await pool.query(
      `SELECT id, owner_id, storage_key, original_name, NULL AS access_code, expires_at,
              storage_mode, download_count, max_downloads, delete_after_download
       FROM documents
       WHERE active_downloads = 0
         AND (
           (expires_at IS NOT NULL AND expires_at <= ?)
           OR (max_downloads IS NOT NULL AND max_downloads > 0 AND download_count >= max_downloads)
           OR (delete_after_download = 1 AND download_count >= 1)
         )`,
      [now]
    );
    return rows;
  } else {
    const docs = loadLocalDocs();
    return docs
      .filter((d) => {
        if ((d.active_downloads || 0) > 0) return false;
        const isExpired = d.expires_at && new Date(d.expires_at) <= now;
        const isLimitReached = d.max_downloads != null && d.max_downloads > 0 && (d.download_count || 0) >= d.max_downloads;
        const isDeleteAfter = d.delete_after_download && (d.download_count || 0) >= 1;
        return isExpired || isLimitReached || isDeleteAfter;
      })
      .map((d) => ({
        ...d,
        access_code: null,
      }));
  }
}

async function findExpiredDocuments() {
  return await findCleanableDocuments();
}

async function deleteExpiredDocumentRecords(ids) {
  if (!ids || ids.length === 0) return 0;
  if (isTiDBConnected && pool) {
    const [result] = await pool.query(
      `DELETE FROM documents WHERE id IN (?) AND active_downloads = 0`,
      [ids]
    );
    return result.affectedRows;
  } else {
    let docs = loadLocalDocs();
    const initialLen = docs.length;
    const idSet = new Set(ids.map(Number));
    docs = docs.filter((d) => !(idSet.has(Number(d.id)) && (d.active_downloads || 0) === 0));
    saveLocalDocs(docs);
    return initialLen - docs.length;
  }
}

// ---------------------------------------------------------------------------
// Document Querying & User Listings
// ---------------------------------------------------------------------------
async function listUserDocuments(owner_id, limit = 50) {
  const now = new Date();
  const safeLimit = Math.max(1, Math.min(100, parseInt(limit, 10) || 50));

  if (isTiDBConnected && pool) {
    const [rows] = await pool.query(
      `SELECT id, owner_id, original_name, mime_type, access_code, file_size, expires_at, created_at,
              COALESCE(view_count, 0) AS view_count,
              COALESCE(download_count, 0) AS download_count,
              COALESCE(file_count, 1) AS file_count,
              COALESCE(storage_mode, 'online') AS storage_mode,
              max_downloads,
              COALESCE(active_downloads, 0) AS active_downloads,
              COALESCE(delete_after_download, 0) AS delete_after_download
       FROM documents
       WHERE owner_id = ?
       ORDER BY created_at DESC
       LIMIT ?`,
      [owner_id, safeLimit]
    );
    return rows.map((doc) => enrichDocumentStatus(doc, now));
  } else {
    let docs = loadLocalDocs();
    docs = docs.filter((d) => d.owner_id === Number(owner_id));
    return docs.slice(0, safeLimit).map((d) => enrichDocumentStatus(d, now));
  }
}

async function listRecentDocuments(limit = 10, owner_id = null) {
  if (owner_id) {
    return await listUserDocuments(owner_id, limit);
  }
  const now = new Date();
  const safeLimit = Math.max(1, Math.min(50, parseInt(limit, 10) || 10));

  if (isTiDBConnected && pool) {
    const [rows] = await pool.query(
      `SELECT id, owner_id, original_name, mime_type, NULL AS access_code, file_size, expires_at, created_at,
              COALESCE(view_count, 0) AS view_count,
              COALESCE(download_count, 0) AS download_count,
              COALESCE(file_count, 1) AS file_count,
              COALESCE(storage_mode, 'online') AS storage_mode,
              max_downloads,
              COALESCE(active_downloads, 0) AS active_downloads,
              COALESCE(delete_after_download, 0) AS delete_after_download
       FROM documents
       WHERE (expires_at IS NULL OR expires_at > ?)
       ORDER BY created_at DESC
       LIMIT ?`,
      [now, safeLimit]
    );
    return rows.map((d) => enrichDocumentStatus(d, now));
  } else {
    let docs = loadLocalDocs();
    docs = docs.filter((d) => !d.expires_at || new Date(d.expires_at) > now);
    return docs.slice(0, safeLimit).map((d) => enrichDocumentStatus(d, now));
  }
}

async function incrementViewCount(id) {
  if (!id) return;
  if (isTiDBConnected && pool) {
    try {
      await pool.query(
        `UPDATE documents SET view_count = COALESCE(view_count, 0) + 1 WHERE id = ?`,
        [id]
      );
    } catch (e) {
      console.warn("[TiDB Increment View Warning]", e.message);
    }
  } else {
    const docs = loadLocalDocs();
    const doc = docs.find((d) => d.id === Number(id));
    if (doc) {
      doc.view_count = (doc.view_count || 0) + 1;
      saveLocalDocs(docs);
    }
  }
}

async function incrementDownloadCount(id) {
  if (!id) return false;
  if (isTiDBConnected && pool) {
    const [result] = await pool.query(
      `UPDATE documents SET download_count = download_count + 1 WHERE id = ?`,
      [id]
    );
    return result.affectedRows > 0;
  } else {
    const docs = loadLocalDocs();
    const doc = docs.find((d) => d.id === Number(id));
    if (doc) {
      doc.download_count = (doc.download_count || 0) + 1;
      saveLocalDocs(docs);
      return true;
    }
    return false;
  }
}

async function updateDocument(
  id,
  owner_id,
  { original_name, expires_at, file_size, storage_mode, max_downloads, delete_after_download }
) {
  if (isTiDBConnected && pool) {
    const fields = [];
    const params = [];
    if (original_name !== undefined) {
      fields.push("original_name = ?");
      params.push(original_name);
    }
    if (expires_at !== undefined) {
      fields.push("expires_at = ?");
      params.push(expires_at);
    }
    if (file_size !== undefined) {
      fields.push("file_size = ?");
      params.push(file_size);
    }
    if (storage_mode !== undefined) {
      fields.push("storage_mode = ?");
      params.push(storage_mode);
    }
    if (max_downloads !== undefined) {
      fields.push("max_downloads = ?");
      const normMax =
        max_downloads === "unlimited" || max_downloads === "" || max_downloads === null
          ? null
          : Number(max_downloads);
      params.push(normMax);
    }
    if (delete_after_download !== undefined) {
      fields.push("delete_after_download = ?");
      params.push(delete_after_download ? 1 : 0);
    }
    if (fields.length === 0) return await findDocumentById(id);

    params.push(id);
    params.push(owner_id);

    await pool.query(
      `UPDATE documents SET ${fields.join(", ")} WHERE id = ? AND owner_id = ?`,
      params
    );
    return await findDocumentById(id);
  } else {
    const docs = loadLocalDocs();
    const index = docs.findIndex((d) => d.id === Number(id) && d.owner_id === Number(owner_id));
    if (index === -1) return null;
    if (original_name !== undefined) docs[index].original_name = original_name;
    if (expires_at !== undefined) docs[index].expires_at = expires_at ? new Date(expires_at).toISOString() : null;
    if (file_size !== undefined) docs[index].file_size = file_size;
    if (storage_mode !== undefined) docs[index].storage_mode = storage_mode;
    if (max_downloads !== undefined) {
      docs[index].max_downloads =
        max_downloads === "unlimited" || max_downloads === "" || max_downloads === null
          ? null
          : Number(max_downloads);
    }
    if (delete_after_download !== undefined) docs[index].delete_after_download = delete_after_download ? 1 : 0;
    saveLocalDocs(docs);
    return enrichDocumentStatus(docs[index]);
  }
}

async function deleteDocument(id, owner_id) {
  if (isTiDBConnected && pool) {
    const [result] = await pool.query(
      `DELETE FROM documents WHERE id = ? AND owner_id = ? AND active_downloads = 0`,
      [id, owner_id]
    );
    return result.affectedRows > 0;
  } else {
    let docs = loadLocalDocs();
    const initialLen = docs.length;
    docs = docs.filter(
      (d) => !(d.id === Number(id) && d.owner_id === Number(owner_id) && (d.active_downloads || 0) === 0)
    );
    saveLocalDocs(docs);
    return docs.length < initialLen;
  }
}

function getDbStatus() {
  return {
    isTiDBConnected,
    dbMode,
    host: process.env.TIDB_HOST || null,
    database: process.env.TIDB_DATABASE || null,
  };
}

async function getPool() {
  if (!pool && !isTiDBConnected) {
    await initDatabase();
  }
  return pool;
}

async function execute(...args) {
  const p = await getPool();
  if (p) return p.execute(...args);
  throw new Error("TiDB Cloud database pool is not available");
}

async function query(...args) {
  const p = await getPool();
  if (p) return p.query(...args);
  throw new Error("TiDB Cloud database pool is not available");
}

async function getConnection() {
  const p = await getPool();
  if (p) return p.getConnection();
  throw new Error("TiDB Cloud database pool is not available");
}

async function updateDocumentAccessCode(id, newCode, newHash) {
  if (isTiDBConnected && pool) {
    await pool.query(
      `UPDATE documents SET access_code = ?, access_code_hash = ? WHERE id = ?`,
      [newCode, newHash, id]
    );
  } else {
    let docs = loadLocalDocs();
    docs = docs.map((d) => (Number(d.id) === Number(id) ? { ...d, access_code: newCode, access_code_hash: newHash } : d));
    saveLocalDocs(docs);
  }
}

// ---------------------------------------------------------------------------
// Admin Management Operations (Dual-Mode: TiDB Cloud + Local JSON Fallback)
// ---------------------------------------------------------------------------

async function forceDeleteDocument(id) {
  if (isTiDBConnected && pool) {
    const [result] = await pool.query(`DELETE FROM documents WHERE id = ?`, [id]);
    return result.affectedRows > 0;
  } else {
    let docs = loadLocalDocs();
    const initialLen = docs.length;
    docs = docs.filter((d) => Number(d.id) !== Number(id));
    saveLocalDocs(docs);
    return docs.length < initialLen;
  }
}

async function deleteUser(id) {
  if (isTiDBConnected && pool) {
    await pool.query(`DELETE FROM documents WHERE owner_id = ?`, [id]);
    await pool.query(`DELETE FROM admin_audit_logs WHERE target_user_id = ?`, [id]);
    const [result] = await pool.query(`DELETE FROM users WHERE id = ?`, [id]);
    return result.affectedRows > 0;
  } else {
    let users = loadLocalUsers();
    const initialLen = users.length;
    users = users.filter((u) => Number(u.id) !== Number(id));
    saveLocalUsers(users);

    let docs = loadLocalDocs();
    docs = docs.filter((d) => Number(d.owner_id) !== Number(id));
    saveLocalDocs(docs);

    let logs = loadLocalAuditLogs();
    logs = logs.filter((l) => Number(l.target_user_id) !== Number(id));
    saveLocalAuditLogs(logs);

    return users.length < initialLen;
  }
}

async function updateUserStatus(id, status) {
  if (isTiDBConnected && pool) {
    const [result] = await pool.query(`UPDATE users SET status = ? WHERE id = ?`, [status, id]);
    return result.affectedRows > 0;
  } else {
    let users = loadLocalUsers();
    let updated = false;
    users = users.map((u) => {
      if (Number(u.id) === Number(id)) {
        updated = true;
        return { ...u, status };
      }
      return u;
    });
    saveLocalUsers(users);
    return updated;
  }
}

async function updateUserRole(id, role) {
  if (isTiDBConnected && pool) {
    const [result] = await pool.query(`UPDATE users SET role = ? WHERE id = ?`, [role, id]);
    return result.affectedRows > 0;
  } else {
    let users = loadLocalUsers();
    let updated = false;
    users = users.map((u) => {
      if (Number(u.id) === Number(id)) {
        updated = true;
        return { ...u, role };
      }
      return u;
    });
    saveLocalUsers(users);
    return updated;
  }
}

async function updateUserPassword(id, passwordHash) {
  if (isTiDBConnected && pool) {
    const [result] = await pool.query(
      `UPDATE users SET password_hash = ?, token_version = COALESCE(token_version, 1) + 1 WHERE id = ?`,
      [passwordHash, id]
    );
    return result.affectedRows > 0;
  } else {
    let users = loadLocalUsers();
    let updated = false;
    users = users.map((u) => {
      if (Number(u.id) === Number(id)) {
        updated = true;
        return { ...u, password_hash: passwordHash, token_version: (Number(u.token_version) || 1) + 1 };
      }
      return u;
    });
    saveLocalUsers(users);
    return updated;
  }
}

async function getAllUsersAdmin({ search = "", status = null, role = null, limit = 50, offset = 0 } = {}) {
  if (isTiDBConnected && pool) {
    const clauses = [];
    const params = [];
    if (search) {
      clauses.push("(full_name LIKE ? OR email LIKE ?)");
      params.push(`%${search}%`, `%${search}%`);
    }
    if (status) {
      clauses.push("status = ?");
      params.push(status);
    }
    if (role) {
      clauses.push("role = ?");
      params.push(role);
    }
    const where = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";
    const [users] = await pool.query(
      `SELECT id, full_name, email, occupation, role, status, email_verified, created_at FROM users ${where} ORDER BY created_at DESC LIMIT ? OFFSET ?`,
      [...params, limit, offset]
    );
    return users;
  } else {
    let users = loadLocalUsers();
    if (search) {
      const q = search.toLowerCase();
      users = users.filter(
        (u) =>
          (u.full_name && u.full_name.toLowerCase().includes(q)) ||
          (u.email && u.email.toLowerCase().includes(q))
      );
    }
    if (status) {
      users = users.filter((u) => (u.status || "active") === status);
    }
    if (role) {
      users = users.filter((u) => (u.role || "user") === role);
    }
    return users.slice(offset, offset + limit).map((u) => ({
      id: u.id,
      full_name: u.full_name,
      email: u.email,
      occupation: u.occupation || null,
      role: u.role || "user",
      status: u.status || "active",
      email_verified: Boolean(u.email_verified),
      created_at: u.created_at || new Date().toISOString(),
    }));
  }
}

async function getAllDocumentsAdmin({ search = "", storage_mode = null, limit = 50 } = {}) {
  if (isTiDBConnected && pool) {
    const clauses = [];
    const params = [];
    if (search) {
      clauses.push("(d.original_name LIKE ? OR u.email LIKE ?)");
      params.push(`%${search}%`, `%${search}%`);
    }
    if (storage_mode) {
      clauses.push("d.storage_mode = ?");
      params.push(storage_mode);
    }
    const where = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";
    const [documents] = await pool.query(
      `SELECT d.id, d.original_name, d.mime_type, d.file_size, d.file_count, d.storage_mode,
              d.view_count, d.download_count, d.max_downloads, d.expires_at, d.created_at,
              d.storage_key, u.email AS owner_email
       FROM documents d LEFT JOIN users u ON u.id = d.owner_id
       ${where}
       ORDER BY d.created_at DESC LIMIT ?`,
      [...params, limit]
    );
    return documents;
  } else {
    let docs = loadLocalDocs();
    const users = loadLocalUsers();
    if (search) {
      const q = search.toLowerCase();
      docs = docs.filter(
        (d) =>
          (d.original_name && d.original_name.toLowerCase().includes(q)) ||
          (d.mime_type && d.mime_type.toLowerCase().includes(q))
      );
    }
    if (storage_mode) {
      docs = docs.filter((d) => (d.storage_mode || "online") === storage_mode);
    }
    return docs.slice(0, limit).map((d) => {
      const owner = users.find((u) => Number(u.id) === Number(d.owner_id));
      return {
        id: d.id,
        original_name: d.original_name,
        mime_type: d.mime_type || "application/octet-stream",
        file_size: d.file_size || 0,
        file_count: d.file_count || 1,
        storage_mode: d.storage_mode || "online",
        view_count: d.view_count || 0,
        download_count: d.download_count || 0,
        max_downloads: d.max_downloads || null,
        expires_at: d.expires_at || null,
        created_at: d.created_at || new Date().toISOString(),
        storage_key: d.storage_key || null,
        owner_email: owner ? owner.email : "Anonymous / legacy",
      };
    });
  }
}

async function getAdminOverview() {
  if (isTiDBConnected && pool) {
    const [[users]] = await pool.query(
      "SELECT COUNT(*) AS total, SUM(status = 'active') AS active, SUM(status <> 'active') AS suspended, SUM(role = 'admin') AS admins FROM users"
    );
    const [[documents]] = await pool.query(
      "SELECT COUNT(*) AS total, COALESCE(SUM(file_size), 0) AS bytes, COALESCE(SUM(view_count), 0) AS views, COALESCE(SUM(download_count), 0) AS downloads FROM documents"
    );
    const [[recent]] = await pool.query(
      "SELECT COUNT(*) AS total FROM users WHERE created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)"
    );
    return {
      users: {
        total: Number(users?.total || 0),
        active: Number(users?.active || 0),
        suspended: Number(users?.suspended || 0),
        admins: Number(users?.admins || 0),
        new30Days: Number(recent?.total || 0),
      },
      documents: {
        total: Number(documents?.total || 0),
        storageBytes: Number(documents?.bytes || 0),
        totalViews: Number(documents?.views || 0),
        totalDownloads: Number(documents?.downloads || 0),
      },
    };
  } else {
    const users = loadLocalUsers();
    const docs = loadLocalDocs();
    const now = Date.now();
    const thirtyDaysAgo = now - 30 * 24 * 60 * 60 * 1000;
    const new30Days = users.filter((u) => u.created_at && new Date(u.created_at).getTime() >= thirtyDaysAgo).length;

    const storageBytes = docs.reduce((acc, d) => acc + (Number(d.file_size) || 0), 0);
    const totalViews = docs.reduce((acc, d) => acc + (Number(d.view_count) || 0), 0);
    const totalDownloads = docs.reduce((acc, d) => acc + (Number(d.download_count) || 0), 0);

    return {
      users: {
        total: users.length,
        active: users.filter((u) => (u.status || "active") === "active").length,
        suspended: users.filter((u) => u.status === "suspended").length,
        admins: users.filter((u) => u.role === "admin").length,
        new30Days,
      },
      documents: {
        total: docs.length,
        storageBytes,
        totalViews,
        totalDownloads,
      },
    };
  }
}

async function recordAuditLog(adminId, action, targetUserId, details, ip) {
  if (isTiDBConnected && pool) {
    try {
      await pool.query(
        "INSERT INTO admin_audit_logs (admin_id, action, target_user_id, details, ip_address) VALUES (?, ?, ?, ?, ?)",
        [adminId, action, targetUserId || null, JSON.stringify(details || {}), String(ip || "").slice(0, 64)]
      );
      return;
    } catch (e) {
      console.error("[Audit Log Error]", e.message);
    }
  }
  const logs = loadLocalAuditLogs();
  const users = loadLocalUsers();
  const admin = users.find((u) => Number(u.id) === Number(adminId));
  logs.unshift({
    id: logs.length ? Math.max(...logs.map((l) => l.id || 0)) + 1 : 1,
    admin_id: adminId,
    admin_email: admin ? admin.email : "admin@docqevrilo.com",
    admin_email: admin ? admin.email : (process.env.ADMIN_EMAIL || "siveshkommalapati9652@gmail.com"),
    action,
    target_user_id: targetUserId || null,
    details: details || {},
    ip_address: String(ip || "").slice(0, 64),
    created_at: new Date().toISOString(),
  });
  if (logs.length > 500) logs.length = 500;
  saveLocalAuditLogs(logs);
}

async function getAuditLogs(limit = 50) {
  if (isTiDBConnected && pool) {
    const [logs] = await pool.query(
      `SELECT l.id, l.action, l.target_user_id, l.details, l.ip_address, l.created_at, u.email AS admin_email
       FROM admin_audit_logs l JOIN users u ON u.id = l.admin_id
       ORDER BY l.created_at DESC LIMIT ?`,
      [limit]
    );
    return logs;
  } else {
    const logs = loadLocalAuditLogs();
    const users = loadLocalUsers();
    return logs.slice(0, limit).map((l) => {
      const admin = users.find((u) => Number(u.id) === Number(l.admin_id));
      return {
        ...l,
        admin_email: l.admin_email || (admin ? admin.email : "admin@docqevrilo.com"),
        admin_email: l.admin_email || (admin ? admin.email : (process.env.ADMIN_EMAIL || "siveshkommalapati9652@gmail.com")),
      };
    });
  }
}

async function clearAuditLogs() {
  if (isTiDBConnected && pool) {
    await pool.query("DELETE FROM admin_audit_logs");
  } else {
    saveLocalAuditLogs([]);
  }
  return true;
}

// ---------------------------------------------------------------------------
// Persistent OTP Rate Limit Storage (TiDB Cloud / Local Fallback)
// ---------------------------------------------------------------------------
async function getOtpRateLimitRecord(key) {
  if (isTiDBConnected && pool) {
    try {
      const [rows] = await pool.query(
        `SELECT rate_key, attempts, first_attempt_at, locked_until FROM otp_rate_limits WHERE rate_key = ? LIMIT 1`,
        [key]
      );
      if (rows && rows[0]) {
        return {
          attempts: Number(rows[0].attempts || 0),
          firstAttemptAt: Number(rows[0].first_attempt_at || 0),
          lockedUntil: Number(rows[0].locked_until || 0),
        };
      }
      return null;
    } catch (err) {
      console.warn("[TiDB OTP Rate Limit Read Warning]:", err.message);
    }
  }
  const store = loadLocalOtpLimits();
  return store[key] || null;
}

async function saveOtpRateLimitRecord(key, attempts, firstAttemptAt, lockedUntil) {
  if (isTiDBConnected && pool) {
    try {
      await pool.query(
        `INSERT INTO otp_rate_limits (rate_key, attempts, first_attempt_at, locked_until)
         VALUES (?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE attempts = VALUES(attempts), first_attempt_at = VALUES(first_attempt_at), locked_until = VALUES(locked_until)`,
        [key, attempts, firstAttemptAt, lockedUntil]
      );
      return;
    } catch (err) {
      console.warn("[TiDB OTP Rate Limit Save Warning]:", err.message);
    }
  }
  const store = loadLocalOtpLimits();
  store[key] = { attempts, firstAttemptAt, lockedUntil };
  saveLocalOtpLimits(store);
}

async function removeOtpRateLimitRecord(key) {
  if (isTiDBConnected && pool) {
    try {
      await pool.query(`DELETE FROM otp_rate_limits WHERE rate_key = ?`, [key]);
      return;
    } catch (err) {
      console.warn("[TiDB OTP Rate Limit Delete Warning]:", err.message);
    }
  }
  const store = loadLocalOtpLimits();
  delete store[key];
  saveLocalOtpLimits(store);
}

// ---------------------------------------------------------------------------
// Online Temporary Sharing Sessions Operations
// Zero file content is stored; only metadata, presence timestamps, and hashed codes.
// ---------------------------------------------------------------------------

async function createOnlineShare({
  owner_id,
  access_code_hash,
  owner_token_hash = null,
  file_name,
  file_size,
  mime_type = "application/octet-stream",
  expires_at,
  max_downloads = "unlimited",
  delete_after_download = false,
}) {
  const normMime = mime_type || "application/octet-stream";
  const now = new Date();
  const expDate = expires_at instanceof Date ? expires_at : new Date(expires_at);
  const maxDlVal = max_downloads === "unlimited" || max_downloads == null ? "unlimited" : String(max_downloads);
  const delAfterVal = Boolean(delete_after_download);

  if (isTiDBConnected && pool) {
    const [result] = await pool.query(
      `INSERT INTO online_shares
        (owner_id, access_code_hash, owner_token_hash, file_name, file_size, mime_type, session_status, view_count, download_count, max_downloads, delete_after_download, created_at, last_heartbeat, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, 'active', 0, 0, ?, ?, NOW(), NOW(), ?)`,
      [owner_id || null, access_code_hash, owner_token_hash || null, file_name, file_size, normMime, maxDlVal, delAfterVal, expDate]
    );
    return {
      id: result.insertId,
      owner_id,
      owner_token_hash,
      file_name,
      file_size,
      mime_type: normMime,
      session_status: "active",
      view_count: 0,
      download_count: 0,
      max_downloads: maxDlVal,
      delete_after_download: delAfterVal,
      created_at: now.toISOString(),
      last_heartbeat: now.toISOString(),
      expires_at: expDate.toISOString(),
    };
  }

  const shares = loadLocalOnlineShares();
  const newShare = {
    id: Date.now(),
    owner_id: owner_id || null,
    access_code_hash,
    owner_token_hash,
    file_name,
    file_size,
    mime_type: normMime,
    session_status: "active",
    view_count: 0,
    download_count: 0,
    max_downloads: maxDlVal,
    delete_after_download: delAfterVal,
    created_at: now.toISOString(),
    last_heartbeat: now.toISOString(),
    expires_at: expDate.toISOString(),
    ended_at: null,
  };
  shares.push(newShare);
  saveLocalOnlineShares(shares);
  return newShare;
}

async function findOnlineShareByHash(codeHash) {
  if (isTiDBConnected && pool) {
    const [rows] = await pool.query(
      `SELECT id, owner_id, owner_token_hash, file_name, file_size, mime_type, session_status, view_count, download_count, max_downloads, delete_after_download, created_at, last_heartbeat, expires_at, ended_at
       FROM online_shares
       WHERE access_code_hash = ?
       ORDER BY id DESC LIMIT 1`,
      [codeHash]
    );
    return rows[0] || null;
  }
  const shares = loadLocalOnlineShares();
  return shares.find((s) => s.access_code_hash === codeHash) || null;
}

async function findOnlineShareById(id) {
  if (isTiDBConnected && pool) {
    const [rows] = await pool.query(
      `SELECT id, owner_id, owner_token_hash, file_name, file_size, mime_type, session_status, view_count, download_count, max_downloads, delete_after_download, created_at, last_heartbeat, expires_at, ended_at
       FROM online_shares
       WHERE id = ? LIMIT 1`,
      [id]
    );
    return rows[0] || null;
  }
  const shares = loadLocalOnlineShares();
  return shares.find((s) => Number(s.id) === Number(id)) || null;
}

async function incrementOnlineShareViewCount(id) {
  if (!id) return;
  if (isTiDBConnected && pool) {
    try {
      await pool.query(
        `UPDATE online_shares SET view_count = COALESCE(view_count, 0) + 1 WHERE id = ?`,
        [id]
      );
    } catch (_) {}
    return;
  }
  const shares = loadLocalOnlineShares();
  const share = shares.find((s) => Number(s.id) === Number(id));
  if (share) {
    share.view_count = (share.view_count || 0) + 1;
    saveLocalOnlineShares(shares);
  }
}

async function incrementOnlineShareDownloadCount(id) {
  if (!id) return;
  if (isTiDBConnected && pool) {
    try {
      await pool.query(
        `UPDATE online_shares SET download_count = COALESCE(download_count, 0) + 1 WHERE id = ?`,
        [id]
      );
    } catch (_) {}
    return;
  }
  const shares = loadLocalOnlineShares();
  const share = shares.find((s) => Number(s.id) === Number(id));
  if (share) {
    share.download_count = (share.download_count || 0) + 1;
    saveLocalOnlineShares(shares);
  }
}

async function updateOnlineShareHeartbeat(id) {
  if (isTiDBConnected && pool) {
    await pool.query(
      `UPDATE online_shares
       SET last_heartbeat = NOW()
       WHERE id = ? AND session_status = 'active'`,
      [id]
    );
    return;
  }
  const shares = loadLocalOnlineShares();
  const share = shares.find((s) => Number(s.id) === Number(id));
  if (share && share.session_status === "active") {
    share.last_heartbeat = new Date().toISOString();
    saveLocalOnlineShares(shares);
  }
}

async function endOnlineShare(id, ownerId = null) {
  if (isTiDBConnected && pool) {
    const queryStr = ownerId
      ? `UPDATE online_shares SET session_status = 'ended', ended_at = NOW() WHERE id = ? AND owner_id = ?`
      : `UPDATE online_shares SET session_status = 'ended', ended_at = NOW() WHERE id = ?`;
    const params = ownerId ? [id, ownerId] : [id];
    await pool.query(queryStr, params);
    return;
  }
  const shares = loadLocalOnlineShares();
  const share = shares.find((s) => Number(s.id) === Number(id) && (!ownerId || Number(s.owner_id) === Number(ownerId)));
  if (share) {
    share.session_status = "ended";
    share.ended_at = new Date().toISOString();
    saveLocalOnlineShares(shares);
  }
}

async function markExpiredOnlineShares() {
  if (isTiDBConnected && pool) {
    const [result] = await pool.query(
      `UPDATE online_shares
       SET session_status = 'offline', ended_at = NOW()
       WHERE session_status = 'active'
         AND (last_heartbeat < (NOW() - INTERVAL 30 SECOND) OR expires_at < NOW())`
    );
    // Also clean up expired SSE tickets
    try {
      await pool.query(`DELETE FROM online_share_tickets WHERE expires_at <= ?`, [Date.now()]);
    } catch (_) {}
    return result.affectedRows || 0;
  }
  const shares = loadLocalOnlineShares();
  const now = Date.now();
  let count = 0;
  shares.forEach((s) => {
    if (s.session_status === "active") {
      const hbTime = new Date(s.last_heartbeat).getTime();
      const expTime = new Date(s.expires_at).getTime();
      if (now - hbTime > 30000 || now >= expTime) {
        s.session_status = "offline";
        s.ended_at = new Date().toISOString();
        count++;
      }
    }
  });
  if (count > 0) saveLocalOnlineShares(shares);
  return count;
}

async function getOnlineShareRecipients(sessionId) {
  if (isTiDBConnected && pool) {
    try {
      const [rows] = await pool.query(
        `SELECT recipient_id, recipient_token_hash, status, bytes_transferred, download_completed, reservation_id, lease_version, lease_expires_at
         FROM online_share_recipients
         WHERE session_id = ?`,
        [sessionId]
      );
      return rows || [];
    } catch (_) {
      return [];
    }
  }
  const shares = loadLocalOnlineShares();
  const share = shares.find((s) => Number(s.id) === Number(sessionId));
  return (share && share.recipients) ? share.recipients : [];
}

async function listActiveOnlineSharesByOwner(ownerId) {
  if (isTiDBConnected && pool) {
    const [rows] = await pool.query(
      `SELECT id, file_name, file_size, mime_type, session_status, view_count, download_count, max_downloads, delete_after_download, created_at, last_heartbeat, expires_at
       FROM online_shares
       WHERE owner_id = ? AND session_status = 'active' AND last_heartbeat >= (NOW() - INTERVAL 30 SECOND)
       ORDER BY id DESC`,
      [ownerId]
    );
    return rows;
  }
  const shares = loadLocalOnlineShares();
  const now = Date.now();
  return shares.filter((s) => {
    if (Number(s.owner_id) !== Number(ownerId) || s.session_status !== "active") return false;
    const hbTime = new Date(s.last_heartbeat).getTime();
    return now - hbTime <= 30000;
  });
}

// ---------------------------------------------------------------------------
// Multi-Recipient Online Share Tracking (Persistent Store & Local Fallback)
// ---------------------------------------------------------------------------

async function registerOnlineShareRecipient({ sessionId, recipientId, recipientTokenHash, status = 'connected' }) {
  if (!sessionId || !recipientId) return;
  if (isTiDBConnected && pool) {
    try {
      await pool.query(
        `INSERT INTO online_share_recipients
          (session_id, recipient_id, recipient_token_hash, status, bytes_transferred, download_completed, connected_at, last_seen)
         VALUES (?, ?, ?, ?, 0, FALSE, NOW(), NOW())
         ON DUPLICATE KEY UPDATE last_seen = NOW(), status = VALUES(status)`,
        [sessionId, recipientId, recipientTokenHash, status]
      );
    } catch (_) {}
    return;
  }
  const shares = loadLocalOnlineShares();
  const share = shares.find((s) => Number(s.id) === Number(sessionId));
  if (share) {
    if (!share.recipients) share.recipients = [];
    const existing = share.recipients.find((r) => r.recipient_id === recipientId);
    if (existing) {
      existing.last_seen = new Date().toISOString();
      existing.status = status;
    } else {
      share.recipients.push({
        recipient_id: recipientId,
        recipient_token_hash: recipientTokenHash,
        status,
        bytes_transferred: 0,
        download_completed: false,
        connected_at: new Date().toISOString(),
        last_seen: new Date().toISOString(),
      });
    }
    saveLocalOnlineShares(shares);
  }
}

async function updateOnlineShareRecipient({ sessionId, recipientId, status, bytesTransferred }) {
  if (!sessionId || !recipientId) return;
  if (isTiDBConnected && pool) {
    try {
      const updates = [];
      const params = [];
      if (status) {
        updates.push("status = ?");
        params.push(status);
      }
      if (Number.isFinite(bytesTransferred)) {
        updates.push("bytes_transferred = ?");
        params.push(bytesTransferred);
      }
      updates.push("last_seen = NOW()");
      params.push(sessionId, recipientId);
      await pool.query(
        `UPDATE online_share_recipients SET ${updates.join(", ")} WHERE session_id = ? AND recipient_id = ?`,
        params
      );
    } catch (_) {}
    return;
  }
  const shares = loadLocalOnlineShares();
  const share = shares.find((s) => Number(s.id) === Number(sessionId));
  if (share && share.recipients) {
    const recip = share.recipients.find((r) => r.recipient_id === recipientId);
    if (recip) {
      if (status) recip.status = status;
      if (Number.isFinite(bytesTransferred)) recip.bytes_transferred = bytesTransferred;
      recip.last_seen = new Date().toISOString();
      saveLocalOnlineShares(shares);
    }
  }
}

async function recordOnlineShareDownloadAtomic(sessionId, recipientId) {
  if (!sessionId) return { success: false, newDownloadCount: 0, alreadyCompleted: false };
  if (isTiDBConnected && pool) {
    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();

      let alreadyCompleted = false;
      if (recipientId) {
        const [recipRows] = await conn.query(
          `SELECT download_completed FROM online_share_recipients WHERE session_id = ? AND recipient_id = ? FOR UPDATE`,
          [sessionId, recipientId]
        );
        if (recipRows && recipRows.length > 0 && recipRows[0].download_completed) {
          alreadyCompleted = true;
        }
      }

      if (!alreadyCompleted) {
        await conn.query(
          `UPDATE online_shares SET download_count = COALESCE(download_count, 0) + 1, reserved_slots = GREATEST(0, COALESCE(reserved_slots, 0) - 1) WHERE id = ?`,
          [sessionId]
        );
        if (recipientId) {
          await conn.query(
            `UPDATE online_share_recipients SET download_completed = TRUE, status = 'completed', completed_at = NOW(), last_seen = NOW() WHERE session_id = ? AND recipient_id = ?`,
            [sessionId, recipientId]
          );
        }
      }

      const [shareRows] = await conn.query(
        `SELECT download_count, max_downloads, delete_after_download FROM online_shares WHERE id = ?`,
        [sessionId]
      );
      await conn.commit();

      const newDownloadCount = shareRows && shareRows[0] ? shareRows[0].download_count : 1;
      return {
        success: true,
        newDownloadCount,
        alreadyCompleted,
        maxDownloads: shareRows && shareRows[0] ? shareRows[0].max_downloads : "unlimited",
        deleteAfterDownload: shareRows && shareRows[0] ? Boolean(shareRows[0].delete_after_download) : false,
      };
    } catch (err) {
      await conn.rollback();
      throw err;
    } finally {
      conn.release();
    }
  }

  // Local JSON fallback
  const shares = loadLocalOnlineShares();
  const share = shares.find((s) => Number(s.id) === Number(sessionId));
  if (!share) return { success: false, newDownloadCount: 0, alreadyCompleted: false };

  let alreadyCompleted = false;
  if (share.recipients && recipientId) {
    const recip = share.recipients.find((r) => r.recipient_id === recipientId);
    if (recip && recip.download_completed) {
      alreadyCompleted = true;
    } else if (recip) {
      recip.download_completed = true;
      recip.status = 'completed';
      recip.completed_at = new Date().toISOString();
    }
  }

  if (!alreadyCompleted) {
    share.download_count = (share.download_count || 0) + 1;
    share.reserved_slots = Math.max(0, (share.reserved_slots || 0) - 1);
    saveLocalOnlineShares(shares);
  }

  return {
    success: true,
    newDownloadCount: share.download_count || 1,
    alreadyCompleted,
    maxDownloads: share.max_downloads || "unlimited",
    deleteAfterDownload: Boolean(share.delete_after_download),
  };
}

let localOnlineTickets = new Map();

async function saveOnlineShareTicket({ ticket, sessionId, token, role, recipientId = null, ttlSeconds = 60 }) {
  const expiresAt = Date.now() + ttlSeconds * 1000;
  if (isTiDBConnected && pool) {
    try {
      await pool.query(
        `INSERT INTO online_share_tickets (ticket, session_id, token, role, recipient_id, expires_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE expires_at = VALUES(expires_at)`,
        [ticket, sessionId, token, role, recipientId || null, expiresAt]
      );
      return { ticket, expiresAt };
    } catch (e) {
      console.warn("[TiDB Ticket Warning] Falling back to memory ticket:", e.message);
    }
  }
  localOnlineTickets.set(ticket, {
    sessionId: Number(sessionId),
    token,
    role,
    recipientId: recipientId || null,
    expiresAt,
  });
  return { ticket, expiresAt };
}

async function consumeOnlineShareTicket(ticket, requestedSessionId = null, requestedRecipientId = null) {
  const now = Date.now();
  if (isTiDBConnected && pool) {
    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();
      const [rows] = await conn.query(
        `SELECT ticket, session_id, token, role, recipient_id, expires_at 
         FROM online_share_tickets 
         WHERE ticket = ? AND expires_at > ? FOR UPDATE`,
        [ticket, now]
      );
      if (!rows || rows.length === 0) {
        await conn.rollback();
        // Check memory fallback in case it was stored there
        const memRec = localOnlineTickets.get(ticket);
        if (memRec && memRec.expiresAt > now) {
          localOnlineTickets.delete(ticket);
          if (requestedSessionId && Number(requestedSessionId) !== memRec.sessionId) return null;
          if (requestedRecipientId && requestedRecipientId !== memRec.recipientId) return null;
          return memRec;
        }
        return null;
      }
      const record = rows[0];
      if (requestedSessionId && Number(requestedSessionId) !== Number(record.session_id)) {
        await conn.rollback();
        return null;
      }
      if (requestedRecipientId && requestedRecipientId !== record.recipient_id) {
        await conn.rollback();
        return null;
      }
      await conn.query(`DELETE FROM online_share_tickets WHERE ticket = ?`, [ticket]);
      await conn.commit();
      return {
        ticket: record.ticket,
        sessionId: Number(record.session_id),
        token: record.token,
        role: record.role,
        recipientId: record.recipient_id,
        expiresAt: Number(record.expires_at),
      };
    } catch (err) {
      await conn.rollback();
      throw err;
    } finally {
      conn.release();
    }
  }

  // Local fallback
  const record = localOnlineTickets.get(ticket);
  if (!record || record.expiresAt <= now) {
    localOnlineTickets.delete(ticket);
    return null;
  }
  if (requestedSessionId && Number(requestedSessionId) !== record.sessionId) {
    return null;
  }
  if (requestedRecipientId && requestedRecipientId !== record.recipientId) {
    return null;
  }
  localOnlineTickets.delete(ticket); // Atomic single-use delete
  return record;
}

async function reserveOnlineShareSlot(sessionId, recipientId, reservationId = null) {
  const rsvId = reservationId || `rsv_${crypto.randomBytes(12).toString("hex")}`;
  const leaseVersion = 1;
  const leaseExpiresAt = Date.now() + 45000;

  if (isTiDBConnected && pool) {
    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();

      const [rows] = await conn.query(
        `SELECT download_count, reserved_slots, max_downloads FROM online_shares WHERE id = ? FOR UPDATE`,
        [sessionId]
      );

      if (!rows || rows.length === 0) {
        await conn.rollback();
        return { success: false, reason: "session_not_found" };
      }

      const { download_count, reserved_slots, max_downloads } = rows[0];
      const curDownloads = Number(download_count) || 0;
      const curReserved = Number(reserved_slots) || 0;

      if (max_downloads && max_downloads !== "unlimited" && (curDownloads + curReserved) >= Number(max_downloads)) {
        await conn.rollback();
        return {
          success: false,
          reason: "limit_reached",
          downloadCount: curDownloads,
          reservedSlots: curReserved,
          maxDownloads,
        };
      }

      await conn.query(
        `UPDATE online_shares SET reserved_slots = COALESCE(reserved_slots, 0) + 1 WHERE id = ?`,
        [sessionId]
      );

      if (recipientId) {
        await conn.query(
          `UPDATE online_share_recipients 
           SET status = 'reserved', 
               reservation_id = ?, 
               lease_version = ?, 
               lease_expires_at = ?, 
               last_seen = NOW() 
           WHERE session_id = ? AND recipient_id = ?`,
          [rsvId, leaseVersion, leaseExpiresAt, sessionId, recipientId]
        );
      }

      await conn.commit();
      return {
        success: true,
        reservationId: rsvId,
        leaseVersion,
        leaseExpiresAt,
        downloadCount: curDownloads,
        reservedSlots: curReserved + 1,
        maxDownloads: max_downloads || "unlimited",
      };
    } catch (err) {
      await conn.rollback();
      throw err;
    } finally {
      conn.release();
    }
  }

  // Local JSON fallback
  const shares = loadLocalOnlineShares();
  const share = shares.find((s) => Number(s.id) === Number(sessionId));
  if (!share) return { success: false, reason: "session_not_found" };

  const curDownloads = Number(share.download_count) || 0;
  const curReserved = Number(share.reserved_slots) || 0;
  const maxDl = share.max_downloads;

  if (maxDl && maxDl !== "unlimited" && (curDownloads + curReserved) >= Number(maxDl)) {
    return {
      success: false,
      reason: "limit_reached",
      downloadCount: curDownloads,
      reservedSlots: curReserved,
      maxDownloads: maxDl,
    };
  }

  share.reserved_slots = curReserved + 1;
  saveLocalOnlineShares(shares);
  return {
    success: true,
    reservationId: rsvId,
    leaseVersion,
    leaseExpiresAt,
    downloadCount: curDownloads,
    reservedSlots: curReserved + 1,
    maxDownloads: maxDl || "unlimited",
  };
}

async function renewOnlineShareLease(sessionId, recipientId, reservationId, currentLeaseVersion) {
  const newLeaseVersion = (Number(currentLeaseVersion) || 1) + 1;
  const newLeaseExpiresAt = Date.now() + 45000;

  if (isTiDBConnected && pool) {
    try {
      const [res] = await pool.query(
        `UPDATE online_share_recipients 
         SET lease_version = ?, 
             lease_expires_at = ?, 
             last_seen = NOW() 
         WHERE session_id = ? AND recipient_id = ? AND reservation_id = ? AND lease_version = ?`,
        [newLeaseVersion, newLeaseExpiresAt, sessionId, recipientId, reservationId, currentLeaseVersion]
      );
      return { success: res.affectedRows > 0, leaseVersion: newLeaseVersion, leaseExpiresAt: newLeaseExpiresAt };
    } catch (_) {
      return { success: false };
    }
  }
  return { success: true, leaseVersion: newLeaseVersion, leaseExpiresAt: newLeaseExpiresAt };
}

async function releaseOnlineShareSlot(sessionId, recipientId, expectedReservationId = null, expectedLeaseVersion = null) {
  if (isTiDBConnected && pool) {
    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();

      if (recipientId && expectedLeaseVersion != null) {
        // Prevent race condition: check if client already renewed lease
        const [rows] = await conn.query(
          `SELECT lease_version, reservation_id FROM online_share_recipients WHERE session_id = ? AND recipient_id = ?`,
          [sessionId, recipientId]
        );
        if (rows && rows.length > 0) {
          const rec = rows[0];
          if (rec.lease_version > expectedLeaseVersion || (expectedReservationId && rec.reservation_id !== expectedReservationId)) {
            await conn.rollback();
            return { success: false, reason: "lease_renewed_by_client" };
          }
        }
      }

      await conn.query(
        `UPDATE online_shares SET reserved_slots = GREATEST(0, COALESCE(reserved_slots, 0) - 1) WHERE id = ?`,
        [sessionId]
      );

      if (recipientId) {
        await conn.query(
          `UPDATE online_share_recipients SET status = 'released', last_seen = NOW() WHERE session_id = ? AND recipient_id = ? AND status = 'reserved'`,
          [sessionId, recipientId]
        );
      }

      const [updatedRows] = await conn.query(`SELECT reserved_slots FROM online_shares WHERE id = ?`, [sessionId]);
      await conn.commit();
      return { success: true, reservedSlots: updatedRows[0]?.reserved_slots || 0 };
    } catch (err) {
      await conn.rollback();
      throw err;
    } finally {
      conn.release();
    }
  }

  // Local fallback
  const shares = loadLocalOnlineShares();
  const share = shares.find((s) => Number(s.id) === Number(sessionId));
  if (share && share.reserved_slots > 0) {
    share.reserved_slots = Math.max(0, (share.reserved_slots || 0) - 1);
    saveLocalOnlineShares(shares);
  }
  return { success: true, reservedSlots: share ? share.reserved_slots : 0 };
}

// ---------------------------------------------------------------------------
// Persistent Session Revocation & Refresh Token Store (TiDB + Local JSON)
// ---------------------------------------------------------------------------
function loadLocalSessions() {
  try {
    if (fs.existsSync(LOCAL_SESSIONS_FILE)) {
      return JSON.parse(fs.readFileSync(LOCAL_SESSIONS_FILE, "utf8"));
    }
  } catch (_) {}
  return { revokedJtis: {}, refreshTokens: {} };
}

function saveLocalSessions(data) {
  try {
    fs.writeFileSync(LOCAL_SESSIONS_FILE, JSON.stringify(data, null, 2), "utf8");
  } catch (err) {
    console.error("[Local Session Store] Error writing file:", err.message);
  }
}

async function saveRevokedJti(jti, expiresAtMs) {
  if (!jti) return;
  const exp = Number(expiresAtMs) || Date.now() + 24 * 60 * 60 * 1000;
  if (isTiDBConnected && pool) {
    await pool.query(
      `INSERT INTO revoked_jtis (jti, expires_at) VALUES (?, ?) ON DUPLICATE KEY UPDATE expires_at = VALUES(expires_at)`,
      [String(jti), exp]
    );
    return;
  }
  const store = loadLocalSessions();
  store.revokedJtis[String(jti)] = exp;
  saveLocalSessions(store);
}

async function checkJtiRevoked(jti) {
  if (!jti) return false;
  const now = Date.now();
  if (isTiDBConnected && pool) {
    const [rows] = await pool.query(
      `SELECT expires_at FROM revoked_jtis WHERE jti = ? LIMIT 1`,
      [String(jti)]
    );
    if (!rows || rows.length === 0) return false;
    return Number(rows[0].expires_at) > now;
  }
  const store = loadLocalSessions();
  const exp = store.revokedJtis[String(jti)];
  if (!exp) return false;
  if (now > exp) {
    delete store.revokedJtis[String(jti)];
    saveLocalSessions(store);
    return false;
  }
  return true;
}

async function insertRefreshToken({ tokenHash, userId, familyId, tokenVersion, expiresAt }) {
  if (isTiDBConnected && pool) {
    await pool.query(
      `INSERT INTO refresh_tokens (token_hash, user_id, family_id, token_version, expires_at, used, revoked)
       VALUES (?, ?, ?, ?, ?, 0, 0)`,
      [tokenHash, Number(userId), familyId, Number(tokenVersion) || 1, Number(expiresAt)]
    );
    return;
  }
  const store = loadLocalSessions();
  store.refreshTokens[tokenHash] = {
    userId: Number(userId),
    familyId,
    tokenVersion: Number(tokenVersion) || 1,
    expiresAt: Number(expiresAt),
    used: false,
    revoked: false,
  };
  saveLocalSessions(store);
}

async function revokeRefreshFamilyDb(familyId) {
  if (!familyId) return;
  if (isTiDBConnected && pool) {
    await pool.query(`UPDATE refresh_tokens SET revoked = 1 WHERE family_id = ?`, [familyId]);
    return;
  }
  const store = loadLocalSessions();
  for (const r of Object.values(store.refreshTokens)) {
    if (r.familyId === familyId) r.revoked = true;
  }
  saveLocalSessions(store);
}

async function revokeUserRefreshTokensDb(userId) {
  const uid = Number(userId);
  if (!uid) return;
  if (isTiDBConnected && pool) {
    await pool.query(`UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ?`, [uid]);
    return;
  }
  const store = loadLocalSessions();
  for (const r of Object.values(store.refreshTokens)) {
    if (Number(r.userId) === uid) r.revoked = true;
  }
  saveLocalSessions(store);
}

async function consumeAndRotateRefreshToken(oldHash, nextRecord) {
  const now = Date.now();
  if (isTiDBConnected && pool) {
    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();
      const [upd] = await conn.query(
        `UPDATE refresh_tokens SET used = 1
         WHERE token_hash = ? AND used = 0 AND revoked = 0 AND expires_at > ?`,
        [oldHash, now]
      );
      if (upd.affectedRows === 0) {
        const [rows] = await conn.query(
          `SELECT user_id, family_id, used, revoked, expires_at FROM refresh_tokens WHERE token_hash = ? LIMIT 1`,
          [oldHash]
        );
        if (!rows || rows.length === 0) {
          await conn.rollback();
          return { valid: false, reason: "unknown_token" };
        }
        const existing = rows[0];
        if (existing.used) {
          await conn.query(`UPDATE refresh_tokens SET revoked = 1 WHERE family_id = ?`, [existing.family_id]);
          await conn.commit();
          return { valid: false, reason: "token_replay_detected", userId: existing.user_id, familyId: existing.family_id };
        }
        await conn.rollback();
        return { valid: false, reason: "expired_or_revoked" };
      }

      const [existingRows] = await conn.query(
        `SELECT user_id, family_id, token_version FROM refresh_tokens WHERE token_hash = ? LIMIT 1`,
        [oldHash]
      );
      const oldRec = existingRows[0];
      await conn.query(
        `INSERT INTO refresh_tokens (token_hash, user_id, family_id, token_version, expires_at, used, revoked)
         VALUES (?, ?, ?, ?, ?, 0, 0)`,
        [
          nextRecord.tokenHash,
          Number(oldRec.user_id),
          oldRec.family_id,
          Number(oldRec.token_version) || 1,
          Number(nextRecord.expiresAt),
        ]
      );
      await conn.commit();
      return {
        valid: true,
        userId: Number(oldRec.user_id),
        familyId: oldRec.family_id,
        tokenVersion: Number(oldRec.token_version) || 1,
      };
    } catch (err) {
      try { await conn.rollback(); } catch (_) {}
      throw err;
    } finally {
      conn.release();
    }
  }

  // Local JSON atomic fallback
  const store = loadLocalSessions();
  const record = store.refreshTokens[oldHash];
  if (!record) return { valid: false, reason: "unknown_token" };
  if (record.revoked || now > record.expiresAt) return { valid: false, reason: "expired_or_revoked" };
  if (record.used) {
    for (const r of Object.values(store.refreshTokens)) {
      if (r.familyId === record.familyId) r.revoked = true;
    }
    saveLocalSessions(store);
    return { valid: false, reason: "token_replay_detected", userId: record.userId, familyId: record.familyId };
  }
  record.used = true;
  store.refreshTokens[nextRecord.tokenHash] = {
    userId: Number(record.userId),
    familyId: record.familyId,
    tokenVersion: Number(record.tokenVersion) || 1,
    expiresAt: Number(nextRecord.expiresAt),
    used: false,
    revoked: false,
  };
  saveLocalSessions(store);
  return {
    valid: true,
    userId: Number(record.userId),
    familyId: record.familyId,
    tokenVersion: Number(record.tokenVersion) || 1,
  };
}

async function getSessionDbMetrics() {
  const now = Date.now();
  if (isTiDBConnected && pool) {
    const [[rj]] = await pool.query(`SELECT COUNT(*) AS cnt FROM revoked_jtis WHERE expires_at > ?`, [now]);
    const [[rt]] = await pool.query(
      `SELECT COUNT(*) AS cnt FROM refresh_tokens WHERE used = 0 AND revoked = 0 AND expires_at > ?`,
      [now]
    );
    return {
      persistentBackend: "tidb_cloud",
      revokedJtisCount: Number(rj?.cnt || 0),
      activeRefreshTokensCount: Number(rt?.cnt || 0),
    };
  }
  const store = loadLocalSessions();
  const revokedJtisCount = Object.values(store.revokedJtis).filter((exp) => exp > now).length;
  const activeRefreshTokensCount = Object.values(store.refreshTokens).filter(
    (r) => !r.revoked && !r.used && r.expiresAt > now
  ).length;
  return {
    persistentBackend: "local_sessions_json",
    revokedJtisCount,
    activeRefreshTokensCount,
  };
}

module.exports = {
  saveRevokedJti,
  checkJtiRevoked,
  insertRefreshToken,
  consumeAndRotateRefreshToken,
  revokeRefreshFamilyDb,
  revokeUserRefreshTokensDb,
  getSessionDbMetrics,
  initDatabase,
  getPool,
  execute,
  query,
  getConnection,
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
  forceDeleteDocument,
  deleteUser,
  updateUserStatus,
  updateUserRole,
  updateUserPassword,
  getAllUsersAdmin,
  getAllDocumentsAdmin,
  getAdminOverview,
  recordAuditLog,
  getAuditLogs,
  clearAuditLogs,
  getOtpRateLimitRecord,
  saveOtpRateLimitRecord,
  removeOtpRateLimitRecord,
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
  getDbStatus,
  createOnlineShare,
  findOnlineShareByHash,
  findOnlineShareByCodeHash: findOnlineShareByHash,
  findOnlineShareById,
  updateOnlineShareHeartbeat,
  endOnlineShare,
  markExpiredOnlineShares,
  listActiveOnlineSharesByOwner,
  incrementOnlineShareViewCount,
  incrementOnlineShareDownloadCount,
  registerOnlineShareRecipient,
  getOnlineShareRecipients,
  updateOnlineShareRecipient,
  recordOnlineShareDownloadAtomic,
  reserveOnlineShareSlot,
  releaseOnlineShareSlot,
  renewOnlineShareLease,
  saveOnlineShareTicket,
  consumeOnlineShareTicket,
};
