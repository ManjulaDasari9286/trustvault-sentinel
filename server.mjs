import http from "node:http";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";

const scrypt = promisify(crypto.scrypt);
const ROOT = path.dirname(fileURLToPath(import.meta.url));
const MAX_UPLOAD_BYTES = 8 * 1024 * 1024;
const ALLOWED_MIME_TYPES = new Set([
  "application/pdf",
  "text/plain",
  "text/markdown",
  "application/json",
  "image/jpeg",
  "image/png",
  "image/webp"
]);

const contentTypes = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon"
};

function now() {
  return new Date().toISOString();
}

function id(bytes = 18) {
  return crypto.randomBytes(bytes).toString("base64url");
}

function sha256(value) {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function stableJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stableJson).join(",")}]`;
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${stableJson(value[key])}`).join(",")}}`;
}

function safeFilename(name) {
  return path.basename(String(name || "document")).replace(/[^a-zA-Z0-9._ -]/g, "_").slice(0, 120) || "document";
}

function parseCookies(header = "") {
  return Object.fromEntries(header.split(";").map((part) => part.trim()).filter(Boolean).map((part) => {
    const index = part.indexOf("=");
    return index === -1 ? [part, ""] : [part.slice(0, index), decodeURIComponent(part.slice(index + 1))];
  }));
}

function json(res, status, body, headers = {}) {
  const content = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(content),
    "Cache-Control": "no-store",
    ...headers
  });
  res.end(content);
}

function failure(res, status, error) {
  json(res, status, { error });
}

async function readJson(req) {
  const declared = Number(req.headers["content-length"] || 0);
  if (declared > MAX_UPLOAD_BYTES * 1.45) {
    const error = new Error("Request too large");
    error.status = 413;
    throw error;
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_UPLOAD_BYTES * 1.45) {
      const error = new Error("Request too large");
      error.status = 413;
      throw error;
    }
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    const error = new Error("Malformed JSON");
    error.status = 400;
    throw error;
  }
}

async function passwordHash(password) {
  const salt = crypto.randomBytes(16);
  const derived = await scrypt(password, salt, 64, { N: 16384, r: 8, p: 1 });
  return `scrypt$${salt.toString("base64")}$${Buffer.from(derived).toString("base64")}`;
}

async function passwordMatches(password, stored) {
  const [scheme, saltValue, hashValue] = String(stored).split("$");
  if (scheme !== "scrypt" || !saltValue || !hashValue) return false;
  const derived = await scrypt(password, Buffer.from(saltValue, "base64"), 64, { N: 16384, r: 8, p: 1 });
  const expected = Buffer.from(hashValue, "base64");
  return expected.length === derived.length && crypto.timingSafeEqual(expected, derived);
}

function encryptionKey(dataDir) {
  if (process.env.VAULT_MASTER_KEY) {
    let configuredKey = process.env.VAULT_MASTER_KEY.trim();
    if ((configuredKey.startsWith('"') && configuredKey.endsWith('"')) ||
        (configuredKey.startsWith("'") && configuredKey.endsWith("'"))) {
      configuredKey = configuredKey.slice(1, -1).trim();
    }
    const key = Buffer.from(configuredKey, "base64");
    if (key.length !== 32) throw new Error("VAULT_MASTER_KEY must decode to exactly 32 bytes");
    return key;
  }
  const keyPath = path.join(dataDir, ".vault-master-key");
  if (fs.existsSync(keyPath)) return Buffer.from(fs.readFileSync(keyPath, "utf8").trim(), "base64");
  const key = crypto.randomBytes(32);
  fs.writeFileSync(keyPath, key.toString("base64"), { mode: 0o600 });
  return key;
}

function auditKeys(dataDir) {
  if (process.env.AUDIT_PRIVATE_KEY) {
    let configuredKey = process.env.AUDIT_PRIVATE_KEY.trim();
    if ((configuredKey.startsWith('"') && configuredKey.endsWith('"')) ||
        (configuredKey.startsWith("'") && configuredKey.endsWith("'"))) {
      configuredKey = configuredKey.slice(1, -1);
    }
    configuredKey = configuredKey
      .replace(/\\r\\n/g, "\n")
      .replace(/\\n/g, "\n")
      .replace(/\r\n/g, "\n");
    if (!configuredKey.includes("-----BEGIN")) {
      const decodedKey = Buffer.from(configuredKey, "base64").toString("utf8").trim();
      if (decodedKey.startsWith("-----BEGIN ")) configuredKey = decodedKey;
    }
    let privateKey;
    try {
      privateKey = crypto.createPrivateKey(configuredKey);
    } catch (error) {
      throw new Error("AUDIT_PRIVATE_KEY must be a valid Ed25519 PKCS#8 PEM or base64-encoded PEM", { cause: error });
    }
    if (privateKey.asymmetricKeyType !== "ed25519") {
      throw new Error("AUDIT_PRIVATE_KEY must contain an Ed25519 private key");
    }
    return { privateKey, publicKey: crypto.createPublicKey(privateKey) };
  }
  const keyPath = path.join(dataDir, ".audit-ed25519.json");
  if (fs.existsSync(keyPath)) {
    const stored = JSON.parse(fs.readFileSync(keyPath, "utf8"));
    return { privateKey: crypto.createPrivateKey(stored.privateKey), publicKey: crypto.createPublicKey(stored.publicKey) };
  }
  const pair = crypto.generateKeyPairSync("ed25519");
  fs.writeFileSync(keyPath, JSON.stringify({
    privateKey: pair.privateKey.export({ format: "pem", type: "pkcs8" }),
    publicKey: pair.publicKey.export({ format: "pem", type: "spki" })
  }, null, 2), { mode: 0o600 });
  return pair;
}

function setSecurityHeaders(res) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
  res.setHeader("X-Permitted-Cross-Domain-Policies", "none");
  if (process.env.NODE_ENV === "production") {
    res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  }
  res.setHeader("Content-Security-Policy", "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'");
}

function createSchema(db) {
  db.exec(`
    PRAGMA foreign_keys = ON;
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE COLLATE NOCASE,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'USER' CHECK(role IN ('USER', 'ADMIN')),
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      token_hash TEXT,
      csrf_token TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions(user_id);
    CREATE TABLE IF NOT EXISTS documents (
      id TEXT PRIMARY KEY,
      owner_id TEXT NOT NULL REFERENCES users(id),
      original_name TEXT NOT NULL,
      mime_type TEXT NOT NULL,
      size_bytes INTEGER NOT NULL,
      storage_name TEXT NOT NULL UNIQUE,
      wrapped_key TEXT NOT NULL,
      content_sha256 TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS documents_owner_idx ON documents(owner_id);
    CREATE TABLE IF NOT EXISTS document_permissions (
      id TEXT PRIMARY KEY,
      document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      permission TEXT NOT NULL CHECK(permission IN ('VIEW', 'DOWNLOAD')),
      active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0, 1)),
      granted_by TEXT NOT NULL REFERENCES users(id),
      granted_at TEXT NOT NULL,
      revoked_at TEXT,
      UNIQUE(document_id, user_id)
    );
    CREATE INDEX IF NOT EXISTS permission_lookup_idx ON document_permissions(document_id, user_id, active);
    CREATE TABLE IF NOT EXISTS audit_logs (
      sequence_number INTEGER PRIMARY KEY AUTOINCREMENT,
      event_id TEXT NOT NULL UNIQUE,
      actor_id TEXT,
      action TEXT NOT NULL,
      document_id TEXT,
      occurred_at TEXT NOT NULL,
      metadata_json TEXT NOT NULL,
      previous_hash TEXT NOT NULL,
      entry_hash TEXT NOT NULL UNIQUE,
      signature TEXT NOT NULL
    );
    CREATE TRIGGER IF NOT EXISTS audit_logs_no_update
    BEFORE UPDATE ON audit_logs BEGIN
      SELECT RAISE(ABORT, 'audit_logs is append-only');
    END;
    CREATE TRIGGER IF NOT EXISTS audit_logs_no_delete
    BEFORE DELETE ON audit_logs BEGIN
      SELECT RAISE(ABORT, 'audit_logs is append-only');
    END;
  `);
  // Existing local databases predate token_hash. The migration leaves old
  // sessions invalid rather than continuing to accept a raw DB-stored token.
  const sessionColumns = db.prepare("PRAGMA table_info(sessions)").all().map((column) => column.name);
  if (!sessionColumns.includes("token_hash")) {
    db.exec("ALTER TABLE sessions ADD COLUMN token_hash TEXT");
  }
  db.exec("CREATE UNIQUE INDEX IF NOT EXISTS sessions_token_hash_idx ON sessions(token_hash)");
  // Legacy records stored the browser bearer token in `id`. They are not
  // accepted by sessionFor and are removed on startup to complete the migration.
  db.prepare("DELETE FROM sessions WHERE token_hash IS NULL").run();
}

function createVaultServer(options = {}) {
  const dataDir = path.resolve(options.dataDir || path.join(ROOT, "data"));
  const filesDir = path.join(dataDir, "files");
  const publicDir = path.resolve(options.publicDir || path.join(ROOT, "public"));
  fs.mkdirSync(filesDir, { recursive: true });
  const db = new DatabaseSync(path.join(dataDir, "trustvault.db"));
  createSchema(db);
  const masterKey = encryptionKey(dataDir);
  const { privateKey, publicKey } = auditKeys(dataDir);
  const auditPublicKeyPem = publicKey.export({ format: "pem", type: "spki" });
  const loginAttempts = new Map();

  function auditPayload(row) {
    return [
      String(row.sequence_number), row.event_id, row.actor_id || "", row.action,
      row.document_id || "", row.occurred_at, row.metadata_json, row.previous_hash
    ].join("|");
  }

  function appendAudit(actorId, action, documentId = null, metadata = {}) {
    const previous = db.prepare("SELECT sequence_number, entry_hash FROM audit_logs ORDER BY sequence_number DESC LIMIT 1").get();
    const sequence = Number(previous?.sequence_number || 0) + 1;
    const row = {
      sequence_number: sequence,
      event_id: id(),
      actor_id: actorId || null,
      action,
      document_id: documentId || null,
      occurred_at: now(),
      metadata_json: stableJson(metadata),
      previous_hash: previous?.entry_hash || "GENESIS"
    };
    row.entry_hash = sha256(auditPayload(row));
    row.signature = crypto.sign(null, Buffer.from(row.entry_hash, "hex"), privateKey).toString("base64");
    db.prepare(`INSERT INTO audit_logs
      (event_id, actor_id, action, document_id, occurred_at, metadata_json, previous_hash, entry_hash, signature)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(row.event_id, row.actor_id, row.action, row.document_id, row.occurred_at, row.metadata_json, row.previous_hash, row.entry_hash, row.signature);
    return row;
  }

  function verifyAudit() {
    const rows = db.prepare("SELECT * FROM audit_logs ORDER BY sequence_number ASC").all();
    let previousHash = "GENESIS";
    for (let i = 0; i < rows.length; i += 1) {
      const row = rows[i];
      if (Number(row.sequence_number) !== i + 1) return { valid: false, checked: i, reason: "Sequence gap detected" };
      if (row.previous_hash !== previousHash) return { valid: false, checked: i, reason: "Previous hash mismatch" };
      if (sha256(auditPayload(row)) !== row.entry_hash) return { valid: false, checked: i, reason: "Entry hash mismatch" };
      if (!crypto.verify(null, Buffer.from(row.entry_hash, "hex"), publicKey, Buffer.from(row.signature, "base64"))) {
        return { valid: false, checked: i, reason: "Signature verification failed" };
      }
      previousHash = row.entry_hash;
    }
    return { valid: true, checked: rows.length, headHash: previousHash };
  }

  function createSession(userId) {
    const session = { id: id(32), csrfToken: id(24), expiresAt: new Date(Date.now() + 1000 * 60 * 60 * 8).toISOString() };
    db.prepare("INSERT INTO sessions (id, user_id, token_hash, csrf_token, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)")
      .run(id(), userId, sha256(session.id), session.csrfToken, session.expiresAt, now());
    return session;
  }

  function sessionFor(req) {
    const sid = parseCookies(req.headers.cookie).sid;
    if (!sid) return null;
    const record = db.prepare(`SELECT sessions.id as session_id, sessions.csrf_token, sessions.expires_at,
      users.id, users.email, users.role FROM sessions JOIN users ON users.id = sessions.user_id
      WHERE sessions.token_hash = ? AND sessions.expires_at > ?`).get(sha256(sid), now());
    return record ? {
      id: record.session_id,
      csrfToken: record.csrf_token,
      expiresAt: record.expires_at,
      user: { id: record.id, email: record.email, role: record.role }
    } : null;
  }

  function setSessionCookie(res, sessionId) {
    const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
    res.setHeader("Set-Cookie", `sid=${encodeURIComponent(sessionId)}; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800${secure}`);
  }

  function clearSessionCookie(res) {
    const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
    res.setHeader("Set-Cookie", `sid=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secure}`);
  }

  function authenticated(req, res) {
    const session = sessionFor(req);
    if (!session) {
      failure(res, 401, "Authentication required");
      return null;
    }
    return session;
  }

  function csrf(req, res, session) {
    const origin = req.headers.origin;
    const host = req.headers.host;
    const protocol = String(req.headers["x-forwarded-proto"] || (process.env.NODE_ENV === "production" ? "https" : "http")).split(",")[0].trim();
    const sameOrigin = !origin || (host && origin === `${protocol}://${host}`);
    const supplied = String(req.headers["x-csrf-token"] || "");
    const expected = String(session?.csrfToken || "");
    const validToken = supplied.length === expected.length && supplied.length > 0 && crypto.timingSafeEqual(Buffer.from(supplied), Buffer.from(expected));
    if (!session || !sameOrigin || !validToken) {
      failure(res, 403, "Invalid CSRF token");
      return false;
    }
    return true;
  }

  function currentPermission(user, documentId) {
    const document = db.prepare("SELECT * FROM documents WHERE id = ?").get(documentId);
    if (!document) return { document: null, permission: null };
    if (user.role === "ADMIN" || document.owner_id === user.id) return { document, permission: "DOWNLOAD", isOwner: document.owner_id === user.id };
    const grant = db.prepare("SELECT permission FROM document_permissions WHERE document_id = ? AND user_id = ? AND active = 1")
      .get(documentId, user.id);
    return { document, permission: grant?.permission || null, isOwner: false };
  }

  function authorizeDocument(req, res, documentId, needed, action) {
    const session = authenticated(req, res);
    if (!session) return null;
    const access = currentPermission(session.user, documentId);
    const permitted = access.permission === "DOWNLOAD" || (needed === "VIEW" && access.permission === "VIEW");
    appendAudit(session.user.id, permitted ? action : `${action}_DENIED`, access.document?.id || documentId, {
      requiredPermission: needed,
      grantedPermission: access.permission || "NONE",
      outcome: permitted ? "ALLOWED" : "DENIED"
    });
    if (!access.document) {
      failure(res, 404, "Document not found");
      return null;
    }
    if (!permitted) {
      failure(res, 403, "You do not have permission for this document");
      return null;
    }
    return { session, ...access };
  }

  function encryptFile(plain, documentId) {
    const documentKey = crypto.randomBytes(32);
    const documentIv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", documentKey, documentIv);
    cipher.setAAD(Buffer.from(documentId));
    const cipherText = Buffer.concat([cipher.update(plain), cipher.final()]);
    const documentTag = cipher.getAuthTag();

    const wrapIv = crypto.randomBytes(12);
    const wrapper = crypto.createCipheriv("aes-256-gcm", masterKey, wrapIv);
    wrapper.setAAD(Buffer.from(documentId));
    const wrapped = Buffer.concat([wrapper.update(documentKey), wrapper.final()]);
    const wrapTag = wrapper.getAuthTag();
    return {
      encrypted: Buffer.concat([documentIv, documentTag, cipherText]),
      wrappedKey: JSON.stringify({ iv: wrapIv.toString("base64"), tag: wrapTag.toString("base64"), key: wrapped.toString("base64") })
    };
  }

  async function decryptFile(document) {
    const wrapped = JSON.parse(document.wrapped_key);
    const unwrap = crypto.createDecipheriv("aes-256-gcm", masterKey, Buffer.from(wrapped.iv, "base64"));
    unwrap.setAAD(Buffer.from(document.id));
    unwrap.setAuthTag(Buffer.from(wrapped.tag, "base64"));
    const documentKey = Buffer.concat([unwrap.update(Buffer.from(wrapped.key, "base64")), unwrap.final()]);
    const stored = await fsp.readFile(path.join(filesDir, document.storage_name));
    if (stored.length < 29) {
      const error = new Error("Document integrity verification failed");
      error.status = 500;
      throw error;
    }
    const decipher = crypto.createDecipheriv("aes-256-gcm", documentKey, stored.subarray(0, 12));
    decipher.setAAD(Buffer.from(document.id));
    decipher.setAuthTag(stored.subarray(12, 28));
    const plain = Buffer.concat([decipher.update(stored.subarray(28)), decipher.final()]);
    if (sha256(plain) !== document.content_sha256) {
      const error = new Error("Document integrity verification failed");
      error.status = 500;
      throw error;
    }
    return plain;
  }

  function contentMatchesMime(plain, mimeType) {
    if (mimeType === "application/pdf") return plain.subarray(0, 5).toString("ascii") === "%PDF-";
    if (mimeType === "image/jpeg") return plain.length >= 3 && plain[0] === 0xff && plain[1] === 0xd8 && plain[2] === 0xff;
    if (mimeType === "image/png") return plain.length >= 8 && plain.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
    if (mimeType === "image/webp") return plain.length >= 12 && plain.subarray(0, 4).toString("ascii") === "RIFF" && plain.subarray(8, 12).toString("ascii") === "WEBP";
    if (mimeType === "application/json") {
      try { JSON.parse(plain.toString("utf8")); return true; } catch { return false; }
    }
    return !plain.includes(0);
  }

  function publicDocument(document, user) {
    const access = currentPermission(user, document.id);
    const shares = document.owner_id === user.id || user.role === "ADMIN"
      ? db.prepare(`SELECT document_permissions.user_id, users.email, document_permissions.permission,
           document_permissions.active, document_permissions.granted_at, document_permissions.revoked_at
           FROM document_permissions JOIN users ON users.id = document_permissions.user_id
           WHERE document_permissions.document_id = ? ORDER BY users.email`).all(document.id)
      : [];
    return {
      id: document.id,
      filename: document.original_name,
      mimeType: document.mime_type,
      sizeBytes: document.size_bytes,
      createdAt: document.created_at,
      ownerId: document.owner_id,
      isOwner: document.owner_id === user.id,
      permission: access.permission,
      shares
    };
  }

  function loginRateLimited(req, email) {
    const forwarded = String(req.headers["x-forwarded-for"] || req.socket.remoteAddress || "unknown").split(",")[0].trim();
    const key = `${forwarded}:${sha256(email.toLowerCase()).slice(0, 12)}`;
    const windowStart = Date.now() - 10 * 60 * 1000;
    const attempts = (loginAttempts.get(key) || []).filter((time) => time > windowStart);
    if (attempts.length >= 5) return true;
    attempts.push(Date.now());
    loginAttempts.set(key, attempts);
    return false;
  }

  async function serveStatic(req, res, pathname) {
    const requested = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
    const candidate = path.resolve(publicDir, requested);
    if (!candidate.startsWith(`${publicDir}${path.sep}`) && candidate !== path.join(publicDir, "index.html")) {
      failure(res, 404, "Not found");
      return;
    }
    try {
      const contents = await fsp.readFile(candidate);
      res.writeHead(200, {
        "Content-Type": contentTypes[path.extname(candidate)] || "application/octet-stream",
        "Content-Length": contents.length,
        "Cache-Control": "no-store"
      });
      res.end(contents);
    } catch {
      failure(res, 404, "Not found");
    }
  }

  async function handler(req, res) {
    setSecurityHeaders(res);
    const url = new URL(req.url, "http://localhost");
    const pathname = url.pathname;
    try {
      if (req.method === "GET" && pathname === "/api/session") {
        const session = sessionFor(req);
        return json(res, 200, { user: session?.user || null, csrfToken: session?.csrfToken || null });
      }

      if (req.method === "GET" && pathname === "/api/health") {
        return json(res, 200, { ok: true, service: "trustvault-sentinel" });
      }

      if (req.method === "POST" && pathname === "/api/register") {
        const body = await readJson(req);
        const email = String(body.email || "").trim().toLowerCase();
        const password = String(body.password || "");
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return failure(res, 400, "Enter a valid email address");
        if (password.length < 12) return failure(res, 400, "Password must contain at least 12 characters");
        if (db.prepare("SELECT 1 FROM users WHERE email = ?").get(email)) return failure(res, 409, "An account already exists for this email");
        const user = {
          id: id(), email, passwordHash: await passwordHash(password),
          role: process.env.ADMIN_EMAIL?.toLowerCase() === email ? "ADMIN" : "USER"
        };
        let session;
        db.exec("BEGIN IMMEDIATE");
        try {
          db.prepare("INSERT INTO users (id, email, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?)")
            .run(user.id, user.email, user.passwordHash, user.role, now());
          appendAudit(user.id, "ACCOUNT_REGISTERED", null, { role: user.role });
          session = createSession(user.id);
          db.exec("COMMIT");
        } catch (error) {
          db.exec("ROLLBACK");
          throw error;
        }
        setSessionCookie(res, session.id);
        return json(res, 201, { user: { id: user.id, email: user.email, role: user.role }, csrfToken: session.csrfToken });
      }

      if (req.method === "POST" && pathname === "/api/login") {
        const body = await readJson(req);
        const email = String(body.email || "").trim().toLowerCase();
        const password = String(body.password || "");
        if (loginRateLimited(req, email)) return failure(res, 429, "Too many sign-in attempts. Try again later.");
        const user = db.prepare("SELECT * FROM users WHERE email = ?").get(email);
        if (!user || !(await passwordMatches(password, user.password_hash))) {
          appendAudit(null, "LOGIN_FAILED", null, { emailHash: sha256(email).slice(0, 16) });
          return failure(res, 401, "Invalid email or password");
        }
        let session;
        db.exec("BEGIN IMMEDIATE");
        try {
          session = createSession(user.id);
          appendAudit(user.id, "LOGIN_SUCCESS", null, { sessionIdHash: sha256(session.id).slice(0, 16) });
          db.exec("COMMIT");
        } catch (error) {
          db.exec("ROLLBACK");
          throw error;
        }
        setSessionCookie(res, session.id);
        return json(res, 200, { user: { id: user.id, email: user.email, role: user.role }, csrfToken: session.csrfToken });
      }

      if (req.method === "POST" && pathname === "/api/logout") {
        const session = authenticated(req, res);
        if (!session || !csrf(req, res, session)) return;
        db.exec("BEGIN IMMEDIATE");
        try {
          appendAudit(session.user.id, "LOGOUT", null, {});
          db.prepare("DELETE FROM sessions WHERE id = ?").run(session.id);
          db.exec("COMMIT");
        } catch (error) {
          db.exec("ROLLBACK");
          throw error;
        }
        clearSessionCookie(res);
        return json(res, 200, { ok: true });
      }

      if (req.method === "GET" && pathname === "/api/documents") {
        const session = authenticated(req, res);
        if (!session) return;
        const documents = session.user.role === "ADMIN"
          ? db.prepare("SELECT * FROM documents ORDER BY created_at DESC").all()
          : db.prepare(`SELECT DISTINCT documents.* FROM documents
              LEFT JOIN document_permissions ON document_permissions.document_id = documents.id
              WHERE documents.owner_id = ? OR (document_permissions.user_id = ? AND document_permissions.active = 1)
              ORDER BY documents.created_at DESC`).all(session.user.id, session.user.id);
        return json(res, 200, { documents: documents.map((document) => publicDocument(document, session.user)) });
      }

      if (req.method === "POST" && pathname === "/api/documents") {
        const session = authenticated(req, res);
        if (!session || !csrf(req, res, session)) return;
        const body = await readJson(req);
        const filename = safeFilename(body.filename);
        const mimeType = String(body.mimeType || "").toLowerCase();
        if (!ALLOWED_MIME_TYPES.has(mimeType)) return failure(res, 400, "This file type is not allowed");
        if (!/^[A-Za-z0-9+/]+={0,2}$/.test(String(body.contentBase64 || ""))) return failure(res, 400, "File payload is invalid");
        const plain = Buffer.from(body.contentBase64, "base64");
        if (!plain.length || plain.length > MAX_UPLOAD_BYTES) return failure(res, 413, "Files must be between 1 byte and 8 MB");
        if (!contentMatchesMime(plain, mimeType)) return failure(res, 400, "File contents do not match the declared type");
        const document = {
          id: id(), ownerId: session.user.id, originalName: filename, mimeType,
          sizeBytes: plain.length, storageName: `${id(24)}.vault`, contentSha256: sha256(plain), createdAt: now()
        };
        const encrypted = encryptFile(plain, document.id);
        const outputPath = path.join(filesDir, document.storageName);
        await fsp.writeFile(outputPath, encrypted.encrypted, { mode: 0o600 });
        try {
          db.exec("BEGIN IMMEDIATE");
          db.prepare(`INSERT INTO documents
            (id, owner_id, original_name, mime_type, size_bytes, storage_name, wrapped_key, content_sha256, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
            .run(document.id, document.ownerId, document.originalName, document.mimeType, document.sizeBytes,
              document.storageName, encrypted.wrappedKey, document.contentSha256, document.createdAt);
          appendAudit(session.user.id, "DOCUMENT_UPLOADED", document.id, { filename, mimeType, sizeBytes: plain.length, contentSha256: document.contentSha256 });
          db.exec("COMMIT");
        } catch (error) {
          try { db.exec("ROLLBACK"); } catch { /* transaction did not open */ }
          await fsp.unlink(outputPath).catch(() => {});
          throw error;
        }
        return json(res, 201, { document: publicDocument(db.prepare("SELECT * FROM documents WHERE id = ?").get(document.id), session.user) });
      }

      const shareMatch = pathname.match(/^\/api\/documents\/([^/]+)\/shares$/);
      if (shareMatch && req.method === "POST") {
        const session = authenticated(req, res);
        if (!session || !csrf(req, res, session)) return;
        const documentId = decodeURIComponent(shareMatch[1]);
        const access = currentPermission(session.user, documentId);
        if (!access.document) return failure(res, 404, "Document not found");
        if (!(access.isOwner || session.user.role === "ADMIN")) {
          appendAudit(session.user.id, "DOCUMENT_SHARE_DENIED", documentId, { outcome: "DENIED" });
          return failure(res, 403, "Only the owner or an admin can share this document");
        }
        const body = await readJson(req);
        const recipientEmail = String(body.email || "").trim().toLowerCase();
        const permission = String(body.permission || "").toUpperCase();
        const recipient = db.prepare("SELECT id, email FROM users WHERE email = ?").get(recipientEmail);
        if (!recipient) return failure(res, 404, "Recipient has not registered an account");
        if (recipient.id === access.document.owner_id) return failure(res, 400, "Owners already have full access");
        if (!['VIEW', 'DOWNLOAD'].includes(permission)) return failure(res, 400, "Permission must be VIEW or DOWNLOAD");
        const existing = db.prepare("SELECT id FROM document_permissions WHERE document_id = ? AND user_id = ?").get(documentId, recipient.id);
        const grantedAt = now();
        db.exec("BEGIN IMMEDIATE");
        try {
          if (existing) {
            db.prepare(`UPDATE document_permissions SET permission = ?, active = 1, granted_by = ?, granted_at = ?, revoked_at = NULL WHERE id = ?`)
              .run(permission, session.user.id, grantedAt, existing.id);
          } else {
            db.prepare(`INSERT INTO document_permissions (id, document_id, user_id, permission, active, granted_by, granted_at)
              VALUES (?, ?, ?, ?, 1, ?, ?)`)
              .run(id(), documentId, recipient.id, permission, session.user.id, grantedAt);
          }
          appendAudit(session.user.id, "DOCUMENT_SHARED", documentId, { recipientId: recipient.id, permission });
          db.exec("COMMIT");
        } catch (error) {
          db.exec("ROLLBACK");
          throw error;
        }
        return json(res, 200, { ok: true });
      }

      const revokeMatch = pathname.match(/^\/api\/documents\/([^/]+)\/shares\/([^/]+)$/);
      if (revokeMatch && req.method === "DELETE") {
        const session = authenticated(req, res);
        if (!session || !csrf(req, res, session)) return;
        const documentId = decodeURIComponent(revokeMatch[1]);
        const targetUserId = decodeURIComponent(revokeMatch[2]);
        const access = currentPermission(session.user, documentId);
        if (!access.document) return failure(res, 404, "Document not found");
        if (!(access.isOwner || session.user.role === "ADMIN")) {
          appendAudit(session.user.id, "DOCUMENT_REVOKE_DENIED", documentId, { targetUserId, outcome: "DENIED" });
          return failure(res, 403, "Only the owner or an admin can revoke access");
        }
        db.exec("BEGIN IMMEDIATE");
        try {
          const updated = db.prepare(`UPDATE document_permissions SET active = 0, revoked_at = ?
            WHERE document_id = ? AND user_id = ? AND active = 1`).run(now(), documentId, targetUserId);
          if (!updated.changes) {
            db.exec("ROLLBACK");
            return failure(res, 404, "No active permission exists for that user");
          }
          appendAudit(session.user.id, "DOCUMENT_ACCESS_REVOKED", documentId, { recipientId: targetUserId });
          db.exec("COMMIT");
        } catch (error) {
          try { db.exec("ROLLBACK"); } catch { /* no active transaction */ }
          throw error;
        }
        return json(res, 200, { ok: true });
      }

      const contentMatch = pathname.match(/^\/api\/documents\/([^/]+)\/(view|download)$/);
      if (contentMatch && req.method === "GET") {
        const documentId = decodeURIComponent(contentMatch[1]);
        const kind = contentMatch[2];
        const access = authorizeDocument(req, res, documentId, kind === "download" ? "DOWNLOAD" : "VIEW", kind === "download" ? "DOCUMENT_DOWNLOADED" : "DOCUMENT_VIEWED");
        if (!access) return;
        const bytes = await decryptFile(access.document);
        const filename = safeFilename(access.document.original_name).replace(/"/g, "");
        res.writeHead(200, {
          "Content-Type": access.document.mime_type,
          "Content-Length": bytes.length,
          "Content-Disposition": `${kind === "download" ? "attachment" : "inline"}; filename="${filename}"`,
          "Cache-Control": "no-store, private",
          "Cross-Origin-Resource-Policy": "same-origin"
        });
        return res.end(bytes);
      }

      const auditMatch = pathname.match(/^\/api\/documents\/([^/]+)\/audit$/);
      if (auditMatch && req.method === "GET") {
        const session = authenticated(req, res);
        if (!session) return;
        const documentId = decodeURIComponent(auditMatch[1]);
        const access = currentPermission(session.user, documentId);
        if (!access.document) return failure(res, 404, "Document not found");
        if (!(access.isOwner || session.user.role === "ADMIN")) {
          appendAudit(session.user.id, "AUDIT_VIEW_DENIED", documentId, { outcome: "DENIED" });
          return failure(res, 403, "Only the owner or an admin can read this audit trail");
        }
        appendAudit(session.user.id, "AUDIT_TRAIL_VIEWED", documentId, {});
        const entries = db.prepare("SELECT * FROM audit_logs WHERE document_id = ? ORDER BY sequence_number DESC").all(documentId)
          .map((entry) => ({ ...entry, metadata: JSON.parse(entry.metadata_json), metadata_json: undefined }));
        return json(res, 200, { entries, integrity: verifyAudit() });
      }

      const auditProofMatch = pathname.match(/^\/api\/documents\/([^/]+)\/audit-proof$/);
      if (auditProofMatch && req.method === "GET") {
        const session = authenticated(req, res);
        if (!session) return;
        const documentId = decodeURIComponent(auditProofMatch[1]);
        const access = currentPermission(session.user, documentId);
        if (!access.document) return failure(res, 404, "Document not found");
        if (!(access.isOwner || session.user.role === "ADMIN")) {
          appendAudit(session.user.id, "AUDIT_PROOF_EXPORT_DENIED", documentId, { outcome: "DENIED" });
          return failure(res, 403, "Only the owner or an admin can export audit evidence");
        }
        appendAudit(session.user.id, "AUDIT_PROOF_EXPORTED", documentId, {});
        const entries = db.prepare("SELECT * FROM audit_logs WHERE document_id = ? ORDER BY sequence_number ASC").all(documentId)
          .map((entry) => ({ ...entry, metadata: JSON.parse(entry.metadata_json), metadata_json: undefined }));
        const proof = {
          format: "trustvault-sentinel-audit-proof/v1",
          exportedAt: now(),
          document: {
            id: access.document.id,
            filename: access.document.original_name,
            contentSha256: access.document.content_sha256,
            createdAt: access.document.created_at
          },
          auditPublicKey: auditPublicKeyPem,
          integrity: verifyAudit(),
          entries
        };
        const output = JSON.stringify(proof, null, 2);
        res.writeHead(200, {
          "Content-Type": "application/json; charset=utf-8",
          "Content-Length": Buffer.byteLength(output),
          "Content-Disposition": `attachment; filename="audit-proof-${access.document.id}.json"`,
          "Cache-Control": "no-store, private"
        });
        return res.end(output);
      }

      const deleteMatch = pathname.match(/^\/api\/documents\/([^/]+)$/);
      if (deleteMatch && req.method === "DELETE") {
        const session = authenticated(req, res);
        if (!session || !csrf(req, res, session)) return;
        const documentId = decodeURIComponent(deleteMatch[1]);
        const access = currentPermission(session.user, documentId);
        if (!access.document) return failure(res, 404, "Document not found");
        if (!(access.isOwner || session.user.role === "ADMIN")) {
          appendAudit(session.user.id, "DOCUMENT_DELETE_DENIED", documentId, { outcome: "DENIED" });
          return failure(res, 403, "Only the owner or an admin can delete this document");
        }
        db.exec("BEGIN IMMEDIATE");
        try {
          db.prepare("DELETE FROM documents WHERE id = ?").run(documentId);
          appendAudit(session.user.id, "DOCUMENT_DELETED", documentId, { filename: access.document.original_name });
          db.exec("COMMIT");
        } catch (error) {
          db.exec("ROLLBACK");
          throw error;
        }
        await fsp.unlink(path.join(filesDir, access.document.storage_name)).catch(() => {});
        return json(res, 200, { ok: true });
      }

      if (req.method === "GET" && pathname === "/api/integrity") {
        const session = authenticated(req, res);
        if (!session) return;
        return json(res, 200, verifyAudit());
      }

      if (pathname.startsWith("/api/")) return failure(res, 404, "Not found");
      return serveStatic(req, res, pathname);
    } catch (error) {
      if (error.status) return failure(res, error.status, error.message);
      console.error("TrustVault request failed", error);
      return failure(res, 500, "An internal error occurred");
    }
  }

  return {
    server: http.createServer(handler),
    db,
    verifyAudit,
    dataDir,
    close() { db.close(); }
  };
}

export { createVaultServer };

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const vault = createVaultServer();
  const port = Number(process.env.PORT || 3000);
  vault.server.listen(port, () => {
    console.log(`TrustVault Sentinel is running at http://localhost:${port}`);
  });
}
