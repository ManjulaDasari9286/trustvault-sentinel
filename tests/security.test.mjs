import test from "node:test";
import assert from "node:assert/strict";
import os from "node:os";
import path from "node:path";
import fs from "node:fs/promises";
import { createVaultServer } from "../server.mjs";

let vault;
let baseUrl;
let tempDir;

function cookieFrom(response) {
  const cookie = response.headers.get("set-cookie");
  return cookie?.split(";")[0] || "";
}

async function request(route, { method = "GET", cookie, csrf, body } = {}) {
  const headers = {};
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

  const directGuess = await request(`/api/documents/${documentId}/view`, { cookie: intruder.cookie });
  assert.equal(directGuess.response.status, 403, "an unshared account cannot read a guessed document ID");

  const crossSiteShare = await request(`/api/documents/${documentId}/shares`, {
    method: "POST", cookie: owner.cookie,
    body: { email: viewer.user.email, permission: "VIEW" }
  });
  assert.equal(crossSiteShare.response.status, 403, "state changes require the session CSRF token");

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
});

test("audit rows are append-only and the signed hash chain verifies", async () => {
  const integrity = await request("/api/integrity", { cookie: "" });
  assert.equal(integrity.response.status, 401, "integrity endpoint is not public");

  const auditor = await register("auditor@example.com");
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
