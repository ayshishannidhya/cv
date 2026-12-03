# CloudVault security witness

The witness stores the newest committed digest for each client-encrypted file and an immutable first enrollment of each account's X25519 and Ed25519 public keys. The browser reads the witness directly from its configured origin and verifies enrollment and append-only key history proofs. The Spring application authenticates writes with a separate service token. Browsers never receive this token.

## Run locally

Use Node.js 24 with its built-in SQLite support. From the repository root, set these PowerShell environment variables. Keep the same witness DB and token when restarting the backend and witness.

```powershell
$witnessDir = Join-Path $env:LOCALAPPDATA 'CloudVaultWitness'
New-Item -ItemType Directory -Force -Path $witnessDir | Out-Null
$env:CLOUDVAULT_WITNESS_DB = Join-Path $witnessDir 'ledger.sqlite'
$env:CLOUDVAULT_WITNESS_TOKEN = node -e "process.stdout.write(require('node:crypto').randomBytes(32).toString('hex'))"
$env:CLOUDVAULT_WITNESS_URL = 'http://127.0.0.1:8787'
$env:VITE_CLOUDVAULT_WITNESS_URL = $env:CLOUDVAULT_WITNESS_URL
node witness/server.mjs
```

Start Spring and Vite with the same environment in their respective processes. Spring needs `CLOUDVAULT_WITNESS_URL` and `CLOUDVAULT_WITNESS_TOKEN`. Vite needs `VITE_CLOUDVAULT_WITNESS_URL` before it starts or builds. The listener defaults to `127.0.0.1:8787`. By default, `http://localhost:5173` and `http://127.0.0.1:5173` can read it from a browser.

## Deployment and trust boundary

- Place the process, ledger volume, backups, and administrative credentials outside the application's database and file-storage rollback boundary. Restoring the application from a backup leaves this ledger intact. A production deployment should use a separate host or service principal with independent backup access. Running everything under one Windows account exercises the mechanism in development. That account can still alter both stores.
- Provide `CLOUDVAULT_WITNESS_HOST` and `CLOUDVAULT_WITNESS_PORT` as needed. For non-loopback listeners, provide `CLOUDVAULT_WITNESS_TLS_CERT` and `CLOUDVAULT_WITNESS_TLS_KEY` paths for a certificate the browser and JVM trust. `CLOUDVAULT_WITNESS_ORIGINS` is a comma-separated list of frontend origins. Set the browser and backend witness URLs to the HTTPS origin and give the Spring process the service token through the deployment secret manager.
- The ledger accepts a new head only if its version increments by one and its `previous` digest matches the committed head. It retains prior digests, treats exact repeats as idempotent, and makes a deletion final. SQLite serializes mutations on its own volume. Keep a current independent backup and do not resume service from a ledger snapshot that predates any committed head. Losing or rolling back the witness invalidates its freshness guarantees.
- First enrollment pins an exact, case-sensitive account to one public-key pair. A later key replacement is rejected. Enrollment trusts the application's authenticated identity binding and the browser's configured witness origin. An attacker who controls a user's browser or the first enrollment can defeat this binding. The browser saves the latest verified transparency checkpoint and rejects history inconsistent with it on future visits. Separate profiles establish trust at their own first checkpoint. Detecting a witness that shows different, separately consistent histories to isolated profiles would require checkpoint gossip or independent monitors. Key recovery and key rotation require a separate mechanism.
- `GET /heads/{id}` returns only version, digests, and deletion state. File IDs are randomly generated. `GET /keys/{username}` returns public keys for the exact account name. These reads are public at the HTTP layer. Cross-origin policy controls browser access and does not make the metadata private.
- An application operator with the witness token can submit false successors or deny service. Uploads and downloads still rely on owner signatures and client-side authenticated encryption. Restoring older application metadata and files cannot reset the witness head. A compromised witness or malicious frontend code is outside this protection boundary.

## Key transparency protocol

Enrollment appends a key to the Merkle log in the same SQLite transaction that creates its immutable directory binding. Repeating an existing enrollment with identical keys leaves the log unchanged. Existing witness databases acquire entries in their original SQLite row insertion order on first start. The log stores reusable hashes of complete subtrees and serves public proofs without returning a roster of account names.

The leaf payload is UTF-8 encoding of the compact JSON array `["CloudVault key transparency enrollment v1", username, encryptionKey, signingKey]`. The keys are unpadded base64url. The tree and proof order follow [RFC 9162 §2.1](https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1). Leaves are `SHA-256(0x00 || payload)`, internal nodes are `SHA-256(0x01 || left || right)`, and the empty root is `SHA-256(empty)`. The log splits a subtree at the largest power of two strictly smaller than its size. Hashes in HTTP responses are lowercase hexadecimal.

| Public witness endpoint | Response |
| --- | --- |
| `GET /transparency/checkpoint` | `{size, root}` |
| `GET /transparency/inclusion/{encodedUsername}/{size}` | `{index, proof}` with a zero-based leaf position |
| `GET /transparency/consistency/{previousSize}/{size}` | `{proof}` showing the earlier tree is a prefix of the later one |

The browser obtains each checkpoint through the configured direct HTTPS origin in production. It validates both the named account's inclusion and consistency with its saved checkpoint before accepting keys. These proofs implement the Merkle verification algorithms of RFC 9162. CloudVault uses its own leaf format and authenticates transport to a single operator instead of implementing the full Certificate Transparency protocol.

## Verification

Run `node --test witness/server.test.mjs` from the repository root. Five tests exercise restart persistence, first-enrollment key substitution rejection, a conflicting concurrent update, rollback replay, durable deletion, cross-origin response headers, malformed and oversized requests, browser proof verification across historical tree sizes, proof tampering and substituted identities, and migration from a pre-transparency witness database.
