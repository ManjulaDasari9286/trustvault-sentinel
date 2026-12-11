import test from "node:test";
import assert from "node:assert/strict";
import os from "node:os";
import path from "node:path";
import fs from "node:fs/promises";
import crypto from "node:crypto";
import { createVaultServer } from "../server.mjs";

let vault;
let baseUrl;
let tempDir;

function cookieFrom(response) {
  const cookie = response.headers.get("set-cookie");
  return cookie?.split(";")[0] || "";
}

async function request(route, { method = "GET", cookie, csrf, body, extraHeaders = {} } = {}) {
  const headers = { ...extraHeaders };
  if (cookie) headers.Cookie = cookie;
  if (csrf) headers["X-CSRF-Token"] = csrf;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(`${baseUrl}${route}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const contentType = response.headers.get("content-type") || "";
  const data = contentType.includes("application/json") ? await response.json() : await response.text();
  return { response, data, cookie: cookieFrom(response) };
}

async function register(email) {
  const result = await request("/api/register", { method: "POST", body: { email, password: "a long test password" } });
  assert.equal(result.response.status, 201);
  return { cookie: result.cookie, csrf: result.data.csrfToken, user: result.data.user };
}

test.before(async () => {
  tempDir = await fs.mkdtemp(path.join(os.tmpdir(), "trustvault-security-"));
  vault = createVaultServer({ dataDir: tempDir });
  await new Promise((resolve) => vault.server.listen(0, "127.0.0.1", resolve));
  baseUrl = `http://127.0.0.1:${vault.server.address().port}`;
});

test.after(async () => {
  await new Promise((resolve) => vault.server.close(resolve));
  vault.close();
  await fs.rm(tempDir, { recursive: true, force: true });
});

test("deployment health endpoint is available without authentication", async () => {
  const result = await request("/api/health");
  assert.equal(result.response.status, 200);
  assert.deepEqual(result.data, { ok: true, service: "trustvault-sentinel" });
});

test("server authorisation, permission levels, and immediate revocation hold under direct API calls", async () => {
  const owner = await register("owner@example.com");
  const viewer = await register("viewer@example.com");
  const intruder = await register("intruder@example.com");

  const upload = await request("/api/documents", {
    method: "POST", cookie: owner.cookie, csrf: owner.csrf,
    body: { filename: "strategy.txt", mimeType: "text/plain", contentBase64: Buffer.from("confidential launch plan").toString("base64") }
  });
  assert.equal(upload.response.status, 201);
  const documentId = upload.data.document.id;

  const spoofedUpload = await request("/api/documents", {
    method: "POST", cookie: owner.cookie, csrf: owner.csrf,
    body: { filename: "not-really-a-pdf.pdf", mimeType: "application/pdf", contentBase64: Buffer.from("not a PDF").toString("base64") }
  });
  assert.equal(spoofedUpload.response.status, 400, "a claimed MIME type must match the file signature");

  const directGuess = await request(`/api/documents/${documentId}/view`, { cookie: intruder.cookie });
  assert.equal(directGuess.response.status, 403, "an unshared account cannot read a guessed document ID");

  const crossSiteShare = await request(`/api/documents/${documentId}/shares`, {
    method: "POST", cookie: owner.cookie, csrf: owner.csrf,
    extraHeaders: { Origin: "https://attacker.example" },
    body: { email: viewer.user.email, permission: "VIEW" }
  });
  assert.equal(crossSiteShare.response.status, 403, "cross-origin state changes fail even with a stolen CSRF token");

  const missingCsrfShare = await request(`/api/documents/${documentId}/shares`, {
    method: "POST", cookie: owner.cookie,
    body: { email: viewer.user.email, permission: "VIEW" }
  });
  assert.equal(missingCsrfShare.response.status, 403, "state changes require the session CSRF token");

  const share = await request(`/api/documents/${documentId}/shares`, {
    method: "POST", cookie: owner.cookie, csrf: owner.csrf,
    body: { email: viewer.user.email, permission: "VIEW" }
  });
  assert.equal(share.response.status, 200);

  const view = await request(`/api/documents/${documentId}/view`, { cookie: viewer.cookie });
  assert.equal(view.response.status, 200);
  assert.equal(view.data, "confidential launch plan");

  const download = await request(`/api/documents/${documentId}/download`, { cookie: viewer.cookie });
  assert.equal(download.response.status, 403, "a view-only grant cannot call the download API");

  const recipientShares = await request(`/api/documents/${documentId}/shares`, {
    method: "POST", cookie: viewer.cookie, csrf: viewer.csrf,
    body: { email: intruder.user.email, permission: "DOWNLOAD" }
  });
  assert.equal(recipientShares.response.status, 403, "a recipient cannot share a document they do not own");

  const revoke = await request(`/api/documents/${documentId}/shares/${viewer.user.id}`, {
    method: "DELETE", cookie: owner.cookie, csrf: owner.csrf
  });
  assert.equal(revoke.response.status, 200);

  const staleUrl = await request(`/api/documents/${documentId}/view`, { cookie: viewer.cookie });
  assert.equal(staleUrl.response.status, 403, "the same URL must fail after revocation");

  const deniedProof = await request(`/api/documents/${documentId}/audit-proof`, { cookie: viewer.cookie });
  assert.equal(deniedProof.response.status, 403, "a recipient cannot export the owner's audit evidence");

  const proof = await request(`/api/documents/${documentId}/audit-proof`, { cookie: owner.cookie });
  assert.equal(proof.response.status, 200);
  assert.equal(proof.data.format, "trustvault-sentinel-audit-proof/v1");
  assert.equal(proof.data.document.contentSha256, "f4b4c875c4a1859660f96cfcd5070c10bc4d3f2b3ce0c1bc906ccc2f8f23e0f7");
  assert.equal(proof.data.integrity.valid, true);
  assert.match(proof.data.auditPublicKey, /BEGIN PUBLIC KEY/);

  const storedDocument = vault.db.prepare("SELECT storage_name FROM documents WHERE id = ?").get(documentId);
  await fs.writeFile(path.join(tempDir, "files", storedDocument.storage_name), Buffer.from("tampered encrypted bytes"));
  const tamperedRead = await request(`/api/documents/${documentId}/view`, { cookie: owner.cookie });
  assert.equal(tamperedRead.response.status, 500, "AEAD encryption rejects a modified encrypted file");
});

test("audit rows are append-only and the signed hash chain verifies", async () => {
  const integrity = await request("/api/integrity", { cookie: "" });
  assert.equal(integrity.response.status, 401, "integrity endpoint is not public");

  const auditor = await register("auditor@example.com");
  const rawCookieToken = auditor.cookie.split("=")[1];
  const storedSession = vault.db.prepare("SELECT id, token_hash FROM sessions WHERE user_id = ? ORDER BY created_at DESC LIMIT 1").get(auditor.user.id);
  assert.notEqual(storedSession.id, rawCookieToken, "the database record ID is not the browser token");
  assert.equal(storedSession.token_hash, crypto.createHash("sha256").update(rawCookieToken).digest("hex"), "only a hash of the browser session token is stored");
  const authenticatedIntegrity = await request("/api/integrity", { cookie: auditor.cookie });
  assert.equal(authenticatedIntegrity.response.status, 200);
  assert.equal(authenticatedIntegrity.data.valid, true);

  assert.throws(
    () => vault.db.prepare("UPDATE audit_logs SET action = 'ALTERED' WHERE sequence_number = 1").run(),
    /append-only/
  );
  assert.throws(
    () => vault.db.prepare("DELETE FROM audit_logs WHERE sequence_number = 1").run(),
    /append-only/
  );
  const verified = vault.verifyAudit();
  assert.equal(verified.valid, true);
  assert.ok(verified.checked >= 1);
});

test("deployment audit keys accept escaped and base64-encoded PEM values", async () => {
  const { privateKey } = crypto.generateKeyPairSync("ed25519");
  const pem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
  const previousAuditKey = process.env.AUDIT_PRIVATE_KEY;

  try {
    for (const configuredKey of [
      pem.replace(/\n/g, "\\n"),
      Buffer.from(pem).toString("base64")
    ]) {
      const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), "trustvault-deploy-key-"));
      let configuredVault;
      try {
        process.env.AUDIT_PRIVATE_KEY = configuredKey;
        configuredVault = createVaultServer({ dataDir });
        assert.equal(configuredVault.verifyAudit().valid, true);
      } finally {
        configuredVault?.close();
        await fs.rm(dataDir, { recursive: true, force: true });
      }
    }
  } finally {
    if (previousAuditKey === undefined) delete process.env.AUDIT_PRIVATE_KEY;
    else process.env.AUDIT_PRIVATE_KEY = previousAuditKey;
  }
});

test("deployment vault keys accept quoted base64 values", async () => {
  const previousVaultKey = process.env.VAULT_MASTER_KEY;
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), "trustvault-deploy-vault-"));
  let configuredVault;

  try {
    process.env.VAULT_MASTER_KEY = `"${crypto.randomBytes(32).toString("base64")}"`;
    configuredVault = createVaultServer({ dataDir });
    assert.equal(configuredVault.verifyAudit().valid, true);
  } finally {
    configuredVault?.close();
    await fs.rm(dataDir, { recursive: true, force: true });
    if (previousVaultKey === undefined) delete process.env.VAULT_MASTER_KEY;
    else process.env.VAULT_MASTER_KEY = previousVaultKey;
  }
});
