# AI prompt log

This file records how AI assistance was used and checked during development.

## 2026-12-09 — Architecture

**Prompt:** “Design a secure document-sharing app that makes immediate revocation and tamper-evident audit logging demonstrable.”

**Useful output:** Centralise authorization on the server, use private storage, avoid permanent signed URLs, and use a hash-linked signed audit ledger.

**What I verified/changed:** I kept permission state in the database rather than in a client JWT. This is essential because a permission embedded in a token would remain valid after revocation. I used Ed25519 signatures in addition to hash chaining so a changed database row is detectable.

## 2026-12-09 — View-only limitation

**Prompt:** “Can a web app guarantee that an authorised viewer cannot save a document?”

**Useful output:** It cannot prevent screenshots or a browser user saving bytes it has received.

**What I verified/changed:** The server strictly denies the dedicated download API to view-only users. `THREATS.md` transparently documents the browser-viewer limitation and the next production improvement: render watermarked previews rather than returning original bytes.

## 2026-12-09 — Audit log design

**Prompt:** “Does a blockchain solve an application audit-log requirement?”

**Useful output:** No; it adds complexity without proving server-side authorization. An append-only ledger with signatures is enough for a small system.

**What I verified/changed:** I did not add blockchain. SQLite triggers block app-level update/delete, while canonical records, linked SHA-256 hashes, and Ed25519 signatures detect database alteration.

## 2026-12-09 — Security test review

**Prompt:** “List direct API tests that prove document authorisation, owner-only sharing, and revocation.”

**Useful output:** Test different accounts against the same document ID and repeat a previously successful request after revocation.

**What I verified/changed:** The automated test suite performs those exact requests over HTTP rather than trusting the frontend UI.

## 2026-12-09 — Distinctive security evidence

**Prompt:** “What adds differentiation to a document-security challenge without distracting from the access-control gates?”

**Useful output:** Give an owner a clear way to demonstrate integrity rather than merely claiming that an audit table exists.

**What I verified/changed:** I added a signed audit-proof export. It includes the original-content SHA-256 fingerprint, signed relevant events, ledger verification result, and the Ed25519 public key. Export itself is owner/admin-only and audited.

**AI error caught:** An initially suggested expected SHA-256 fixture did not match the known test text. The automated test failed, I recomputed the digest independently with Node's `crypto` module, corrected the fixture, and reran the full suite. This is why cryptographic values are tested rather than copied from generated text.

## 2026-12-09 — CNS hardening pass

**Prompt:** “Review a zero-trust file-sharing service for practical Computer Network Security controls that can be implemented without weakening immediate revocation.”

**Useful output:** Use defense in depth: hash bearer sessions at rest, require both Origin and CSRF protection for writes, validate file content instead of trusting MIME, and verify content integrity after decryption.

**What I verified/changed:** I implemented those controls using Node's standard cryptography APIs and added direct tests for a spoofed PDF, a cross-origin request carrying a valid CSRF token, a token-hash-only session record, and a modified encrypted file.

**AI limitation caught:** A generic suggestion to keep legacy raw-token session records during migration would preserve a database replay risk. Existing raw-token sessions are now simply no longer accepted after the upgrade; users sign in again and receive token-hash-backed sessions.
