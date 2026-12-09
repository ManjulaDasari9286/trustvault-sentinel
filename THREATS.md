# TrustVault Sentinel threat model

## Assets worth protecting

- Original file bytes, filenames and ownership.
- Current permissions and revocations.
- Login sessions and credentials.
- Audit evidence used to investigate an incident.
- Encryption and audit-signing keys.

## Threats and controls

| Threat | Control | Proof |
| --- | --- | --- |
| IDOR: alter a document ID or call an API directly | Every protected route calls the same server-side document guard. The client never supplies an ownership claim. | `unshared user cannot view a document` test |
| Reuse a URL after revocation | File endpoints query the active grant on every request. Files have no public URL and responses are `no-store`. | `revocation invalidates an already-known URL immediately` test |
| A view-only user calls the download endpoint | Download is a separate server route requiring `DOWNLOAD`, not a hidden UI button. | `view-only access cannot call the download API` test |
| Recipient shares another person's file | The share/revoke/delete routes require owner or admin before changing data. | `recipient cannot share an owner's document` test |
| Public object-storage link leaks a file | Encrypted files are stored outside `public/`; the browser only receives bytes from an authorised application route. | Manual check: no `data/files` route exists |
| Database audit entry edited or deleted through the app | There is no mutation API and SQLite triggers reject update/delete against `audit_logs`. | `audit rows cannot be updated` test |
| A database copy is altered offline | Entries are hash-chained and Ed25519 signed. Integrity validation recomputes hashes and verifies signatures. | Integrity Center and `audit signature chain verifies` test |
| A security reviewer needs independent evidence | Owners/admins can export an audit-proof JSON bundle with the document hash, signed ledger entries, integrity status, and public verification key. | Owner-only `audit-proof` API route |
| Stolen session replayed from another site | Cookies are `HttpOnly`, `SameSite=Strict`, `Secure` in production, and authenticated mutations need a CSRF token. | Inspect cookie and CSRF rejection behavior |
| Session database disclosure | The raw bearer token is never stored in SQLite. Session lookup uses a SHA-256 token hash, so a database row cannot be pasted into a browser cookie. | `only a hash of the browser session token is stored` test |
| Cross-site write with a stolen CSRF token | Authenticated writes require both a constant-time CSRF-token comparison and an Origin/Host same-origin check. | `cross-origin state changes fail even with a stolen CSRF token` test |
| Password database disclosure | Passwords are salted with a memory-hard `scrypt` derivation; plaintext passwords are never stored. | Inspect `users.password_hash` in a local development DB |
| Brute-force sign-in | Login attempts are rate-limited per IP/email in process; production should replace this with Redis/edge rate limiting. | Six rapid invalid attempts return `429` |
| Malicious upload | File size is capped at 8 MB, client-provided MIME type is allow-listed, names are sanitised, and file bytes are encrypted at rest. | Upload endpoint validation |
| Content-type spoofing or encrypted-file replacement | Uploaded bytes must match the claimed type; AES-GCM tags and a plaintext SHA-256 fingerprint are rechecked before a file is returned. | MIME-spoof and tampered-ciphertext tests |
| XSS, framing, MIME sniffing | CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and escaped UI rendering. | Inspect response headers |

## Explicit limitations

- A person who can view a document can still photograph or screen-capture what they see. Software cannot revoke knowledge already obtained.
- The local rate limiter is not distributed; use a shared store for multiple production instances.
- The file-view route uses the browser's inline viewer. A production “view-only” experience should render a watermarked preview service rather than deliver original PDF/image bytes.
- Local keys are generated in `data/` for a simple demo. Production must provide stable keys via a secret manager.
