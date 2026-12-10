# TrustVault Sentinel

<div align="center">

**Private documents. Explicit permissions. Verifiable every step.**

TrustVault Sentinel is a zero-trust document-sharing platform built to prove who accessed a document, who can access it now, and whether the application audit trail has been altered.

[![Node.js](https://img.shields.io/badge/Node.js-22%2B-339933?logo=nodedotjs&logoColor=white)](https://nodejs.org/)
[![SQLite](https://img.shields.io/badge/SQLite-built--in-003B57?logo=sqlite&logoColor=white)](https://sqlite.org/)
[![Security](https://img.shields.io/badge/Encryption-AES--256--GCM-7c3aed)](#security-model)
[![License](https://img.shields.io/badge/License-Demo-blue)](#)

</div>

---

## Why TrustVault Sentinel?

Traditional document-sharing links often keep granting access long after a link was shared or a permission was revoked. TrustVault Sentinel moves authorization to the server:

- Every view and download is re-authorised against the current permission record.
- Revocation takes effect on the next request, including for a previously known URL.
- Files are encrypted at rest with separate document keys.
- Audit events are hash-chained and Ed25519-signed.
- Authorized owners can export a portable incident-evidence bundle.

## Product Highlights

| Capability | What it provides |
| --- | --- |
| End-to-end access control | Owner, view recipient, download recipient, and incident-response admin roles |
| Immediate revocation | Active grants are checked for every protected file request |
| Secure storage | AES-256-GCM document encryption with a 32-byte master key |
| Tamper-evident history | Append-only SQLite audit ledger with hash chaining and signatures |
| Independent verification | Integrity Center and downloadable signed audit-proof bundles |
| Defensive upload pipeline | 8 MB limit, MIME allow-list, structural validation, and ciphertext integrity checks |
| Session hardening | HttpOnly cookies, opaque session tokens, constant-time CSRF checks, and origin validation |

## Application Preview

The application includes a responsive document dashboard, granular sharing controls, revocation workflows, role-aware permissions, and an Integrity Center for audit verification.

```text
+------------------+       +---------------------+       +---------------------+
| Browser / UI     | ----> | Authorisation API   | ----> | SQLite permissions  |
+------------------+       +---------------------+       +---------------------+
                                    |
                                    v
                           +---------------------+
                           | AES-GCM encrypted   |
                           | file store in data/ |
                           +---------------------+
                                    |
                                    v
                           +---------------------+
                           | Signed audit ledger |
                           +---------------------+
```

## Quick Start

### Prerequisites

- Node.js 22.5 or newer (Node 24 recommended)
- Docker, if you prefer the container workflow

### Run locally

```powershell
npm start
```

Open http://localhost:3000.

No npm packages need to be installed. The first start creates:

- A persistent SQLite database at `data/trustvault.db`
- Encrypted document storage under `data/files/`
- A local vault master key
- An Ed25519 audit key pair

All runtime state is excluded from Git by [`.gitignore`](.gitignore).

### Development mode

```powershell
npm run dev
```

Development mode restarts the server when `server.mjs` changes.

### Run security tests

```powershell
npm test
```

The test suite exercises authorization boundaries, permission levels, revocation, CSRF, MIME validation, encrypted-content integrity, session token storage, append-only audit behavior, and Ed25519 chain verification.

## Docker

```powershell
docker build -t trustvault-sentinel .
docker run --rm -p 3000:3000 -v trustvault-data:/app/data trustvault-sentinel
```

Using a named volume keeps the database, encrypted documents, and signing keys persistent across container restarts.

## Configuration

Copy [`.env.example`](.env.example) to `.env` when you need custom settings.

| Variable | Required | Default | Purpose |
| --- | --- | --- | --- |
| `PORT` | No | `3000` | HTTP server port |
| `NODE_ENV` | No | `development` | Enables production security behavior |
| `ADMIN_EMAIL` | No | - | Promotes the first matching registered account to admin |
| `VAULT_MASTER_KEY` | Production | Generated locally | 32-byte, base64-encoded vault master key |
| `AUDIT_PRIVATE_KEY` | Production | Generated locally | Ed25519 PKCS#8 PEM (raw, escaped-newline, or base64-encoded PEM) |

For Render, set `AUDIT_PRIVATE_KEY` to the complete Ed25519 PKCS#8 private key PEM, preserving its line breaks. If your provider does not preserve multiline values, set it to the base64 encoding of the complete PEM instead. Do not include an unrelated key format such as RSA.

Generate a deployment vault key:

```powershell
node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"
```

> [!IMPORTANT]
> Back up `VAULT_MASTER_KEY`, `AUDIT_PRIVATE_KEY`, the SQLite database, and the encrypted file volume together. Losing or rotating either key independently may make historical evidence or document content unreadable.

## Security Model

TrustVault Sentinel treats authorization as a server-side, request-time decision.

- Passwords use salted `scrypt` hashes.
- Browser session IDs are opaque; only their SHA-256 hashes are persisted.
- Authenticated state changes require a per-session CSRF token and same-origin request validation.
- Every document route re-checks ownership, role, or an active permission grant.
- Each document uses a unique AES-256-GCM data key; the data key is wrapped by the vault master key.
- Uploaded bytes are checked before encryption and plaintext is re-hashed before delivery.
- Audit records use a previous-entry hash chain plus Ed25519 signatures.
- SQLite triggers reject update/delete operations on audit records.
- Protected responses use `no-store`, and browser security headers restrict framing, MIME sniffing, and cross-origin behavior.

Read the complete threat model in [THREATS.md](THREATS.md).

## Permissions

| Role | View | Download | Share / revoke | Audit evidence |
| --- | :---: | :---: | :---: | :---: |
| Document owner | Yes | Yes | Yes | Yes |
| View recipient | Yes | No | No | No |
| Download recipient | Yes | Yes | No | No |
| Admin | Yes | Yes | Incident response | Yes |

## API Overview

The UI uses a small JSON and binary HTTP API:

| Endpoint | Purpose |
| --- | --- |
| `POST /api/register` | Create an account and session |
| `POST /api/login` | Authenticate and start a session |
| `POST /api/logout` | End the current session |
| `GET /api/documents` | List accessible documents |
| `POST /api/documents` | Upload an encrypted document |
| `GET /api/documents/:id/view` | Return authorized inline content |
| `GET /api/documents/:id/download` | Return authorized downloadable content |
| `POST /api/documents/:id/shares` | Grant view or download access |
| `DELETE /api/documents/:id/shares/:userId` | Revoke access |
| `GET /api/documents/:id/audit-proof` | Export a signed audit-proof bundle |
| `GET /api/integrity` | Verify the complete audit chain |

## Project Structure

```text
public/
  index.html       Application shell
  app.js           Frontend state and API calls
  styles.css       Responsive interface
  assets/          Visual assets
server.mjs         HTTP server, authorization, encryption, and audit logic
tests/
  security.test.mjs Security behavior and integrity tests
data/              Runtime database and keys (gitignored)
Dockerfile         Production Node.js container
THREATS.md         Threat model and mitigations
PROMPTS.md         AI-assisted development prompt log
```

## Production Considerations

This repository is a self-contained demonstration and should not be treated as a drop-in enterprise deployment.

Before exposing it publicly:

- Set stable vault and audit secrets through a secret manager.
- Terminate TLS and set `NODE_ENV=production`.
- Replace in-process rate limiting with Redis or an edge service.
- Use persistent database and encrypted-object storage.
- Add monitoring, backups, key rotation, malware scanning, and operational incident procedures.
- Replace inline preview delivery with a production preview or watermarking service if required.

## Verification

```powershell
npm test
```

The suite creates an isolated temporary SQLite database and encrypted file store, so tests do not modify `data/`.

## License

This repository is currently provided as a demonstration project. Add a license file before external reuse or distribution if an open-source license is intended.
