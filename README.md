# TrustVault Sentinel

TrustVault Sentinel is a zero-trust document-sharing system. A file is private by default, every protected request is re-authorised on the server, revocation takes effect on the next request, and a cryptographically signed audit ledger makes edits detectable.

## Run locally

Prerequisite: Node.js **22.5+** (Node 24 recommended). No `npm install` is needed.

```powershell
npm start
```

Open `http://localhost:3000`. The first start creates a persistent SQLite database and encrypted-file store inside `data/`. They are deliberately ignored by Git.

To run the security tests:

```powershell
npm test
```

## Security model

- Passwords use salted `scrypt` hashes. Browser session tokens are opaque, live in `HttpOnly`, `SameSite=Strict` cookies, and only their SHA-256 hashes are stored in the database.
- Every state-changing authenticated request must pass both a per-session CSRF token and same-origin check. This is defense in depth against cross-site request forgery.
- Files are AES-256-GCM encrypted before being written to disk. Each document uses a distinct data-encryption key; that key is wrapped by a vault master key.
- Uploads are size-limited, MIME allow-listed, and checked against their file signature/structure. Decrypted content is re-hashed against its original SHA-256 fingerprint before it is returned.
- File bytes are never under `public/` and no storage URL is given to the browser.
- The `view` and `download` endpoints both re-check the current database permission. A revoked user cannot reuse an earlier URL.
- `audit_logs` is append-only at database level. Each row includes the preceding hash plus an Ed25519 signature. The Integrity Center re-verifies the complete chain.
- An owner or admin can download a signed **audit-proof bundle** containing the document fingerprint, relevant ledger events, verifier result, and public verification key. This is TrustVault Sentinel's differentiating incident-evidence feature.
- Browser defenses include CSP, HSTS in production, anti-framing, MIME-sniffing prevention, cross-origin isolation headers, and no-store caching for protected responses.

## Roles and permission rules

| Actor | Allowed actions |
| --- | --- |
| Owner | View, download, share, revoke, delete and view audit evidence |
| Download recipient | View and download while the grant is active |
| View recipient | View while the grant is active; download route returns `403` |
| Admin | Can access documents and audit evidence for incident response |

The optional `ADMIN_EMAIL` environment variable promotes the first account registered with that exact email.

## Production deployment notes

This build is intentionally self-contained for a hackathon demo. For a public deployment, run the included container on a platform with a persistent volume mounted at `/app/data`, provide `VAULT_MASTER_KEY` and `AUDIT_PRIVATE_KEY` as platform secrets, terminate TLS at the platform, and set `NODE_ENV=production`.

Do not use ephemeral/serverless storage for this version: both the SQLite database and encrypted vault need durable storage. If moving to managed PostgreSQL and S3/R2, preserve the same server-side authorization gateway and make the bucket private.

## Project evidence

- [Threat model](THREATS.md)
- [AI prompt log](PROMPTS.md)
- Automated security proof: `tests/security.test.mjs`
