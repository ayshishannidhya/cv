# CloudVault security and architecture audit

**Audit date:** 2 December 2026 (Asia/Kolkata)  
**Scope:** Local working-tree snapshot on `main` at `9d43bda`, including the existing uncommitted Merkle implementation. The audit added backend tests and this report. Production source, frontend files, and runtime configuration matched the audit baseline.

## Executive findings

- **Critical for deployments using the checked-in configuration.** The application ships a JWT signing secret and accepts the signed numeric subject as the request principal. A deployment using that secret cannot rely on account isolation.
- **High.** The server RSA private key is an unencrypted, exportable file used for both recovering file keys and signing Merkle receipts. Private-key compromise crosses both confidentiality and integrity trust boundaries.
- **High under the storage-writer threat model.** Modern downloads authenticate stored ciphertext and selected metadata. Sharing, access grants, wrapped keys, and deletion are outside that receipt's trust boundary. Freshness is absent, so an older consistent state can be accepted.
- **High for production hardening.** The H2 console is enabled in baseline configuration and exempt from application authentication. The running test stack also resolves an embedded Tomcat version in published multipart denial-of-service advisory ranges.
- All **30 backend tests passed**. A separate real HTTP test also passed with a **96 MiB JVM heap** while uploading a 48 MiB file and downloading it twice concurrently. The tests cover normal authenticated boundaries and integrity failures, including explicitly unverified legacy downloads.

## Architecture and trust boundaries

The local browser path supplies a user RSA public key at registration and retains the private key in IndexedDB. A multipart upload delivers plaintext to Spring. The backend generates an AES-256 data key and GCM IV, streams ciphertext and its auth tag to the blob store, and persists owner and server RSA-OAEP envelopes in H2. The server signs a descriptor with the expected Merkle root and stores the detached receipt alongside its RSA files. The owner can ask the server to unwrap its envelope and create a recipient envelope. A download checks a user-specific envelope row, verifies modern ciphertext into a private snapshot, and returns ciphertext, IV and the caller's envelope. The browser decrypts the whole response. [Upload and download service][storage] · [Sharing service][share] · [Browser cryptography][browser-crypto]

The backend reads upload plaintext and can recover file data keys. This is a server-trusted encryption architecture. The Merkle threat model assumes a trusted backend, authentic verification key, and an independently protected receipt directory. The repository documents a storage separation assumption and does not establish that production enforces separate permissions, failure domains, or backup boundaries. Client script compromise, server compromise, and complete storage rollback are separate threat cases. [Server key unwrap][unwrap] · [Merkle storage assumptions](backend/MERKLE_INTEGRITY.md#operations-and-limits)

## Feature verification

**IMPLEMENTED** means the capability is present on the inspected execution path. **PARTIALLY IMPLEMENTED** means important scope or operating cases are absent. **MISSING** means no active implementation was found. **INSECURE** means the mechanism exists with an unsafe configuration or trust boundary. Statuses describe this snapshot, with conditions stated for each finding.

| Feature | Status | Source and result |
| --- | --- | --- |
| AES-256-GCM and nonce management | IMPLEMENTED | Fresh 256-bit AES key and random 96-bit IV per upload, 128-bit auth tag, and a single AES-GCM message for the full file. The new repeat-upload test checks distinct data keys and IVs and decrypts each file. It does not establish RNG certification or global uniqueness. [Crypto configuration][crypto] · [Upload][upload] · [Nonce test][nonce-test] |
| RSA key wrapping | IMPLEMENTED | Java selects OAEP with SHA-256 for both OAEP and MGF1. Owner, server and shared recipient envelopes are wired into the actual workflows. Tests exercise separate owner and recipient key pairs. Enrollment does not validate submitted RSA key parameters. [OAEP][oaep] · [Key management][unwrap] · [HTTP integration][integrity-tests] |
| Server-side private-key protection | INSECURE | The apparent keystore pathname selects a directory. Raw Base64 PKCS#8 is written to a file. No keystore password, key alias, KMS, persistent key validation, or explicit private-file permissions are used in that path. One private key supports wrapping recovery and receipt signing. [Key initialization][key-init] · [Key persistence][key-write] · [Receipt signing][receipt-sign] |
| Integrated Merkle verification | IMPLEMENTED | The only active file upload streams the exact AES-GCM ciphertext and tag into the tree. The only active download route recomputes stored-byte length, chunk count and root before returning an attachment. Domain-separated leaves and parents, empty stream, partial end chunk, and odd node promotion are covered. [File endpoints and download][download] · [Tree][tree] · [Snapshot checks][snapshot] |
| Integrity receipt signing and verification | IMPLEMENTED | RSA/SHA-256 signature covers the ordered descriptor and gates modern downloads before blob verification. Invalid, missing and substituted metadata/receipt cases are tested. Trust is conditional on the server key and receipt store. [Sign][receipt-sign] · [Verify][receipt-verify] · [Descriptor][descriptor] |
| File version binding | PARTIALLY IMPLEMENTED | Receipt binds file ID, owner and per-upload UUID locator alongside IV, plaintext size and tree parameters. `merkle_version` describes tree format, not a logical revision counter. No file update/version workflow or trusted current-version pointer exists. [Entity][file-model] · [Descriptor][descriptor] |
| Rollback prevention and freshness | MISSING | Receipt verifies authenticity. There is no independent current-version reference, protected delete tombstone, monotonic state or freshness comparison. A still-valid older state for the same identity is outside the enforcement provided by a signature. [Receipt verification][receipt-verify] · [Delete flow][delete] |
| Merkle inclusion proofs | MISSING | Only root/count metadata persist. The frontier computes the full root and retains no durable proof index. No authorized chunk or proof endpoint is mapped. [Tree][tree] · [Merkle model][merkle-model] · [File API][file-api] |
| Owner and recipient object authorization | PARTIALLY IMPLEMENTED | Healthy database state enforces owner-only operations and user-specific envelopes. Tests verify isolation and denials. Grant, key and ownership records remain mutable under the storage-writer threat model. [Download authorization][download-auth] · [Share authorization][share] · [Access tests][access-tests] |
| Granular sharing and expiration | MISSING | `OWNER`, `SERVER`, and `SHARED` are envelope roles, with no expiry, permission set, policy revision or preview-only route. Owner-only sharing indirectly denies recipient resharing. [Grant DTO][share-dto] · [Envelope entity][key-model] · [Share API][share-controller] |
| Revocation | PARTIALLY IMPLEMENTED | The owner can delete a recipient's grant. Subsequent requests and shared listings are denied in the regression suite. Already authorized requests and previously delivered material fall outside revocation. [Revocation][revoke] · [Shared list][shared-list] · [Revocation test][revoke-test] |
| Key rotation and recovery | PARTIALLY IMPLEMENTED | Ordinary reinitialization with the original RSA files recovers an existing AES envelope and verifies the existing receipt in tests. Key IDs, rotation, authenticated recovery, missing-key handling and browser key recovery are absent. [Key startup][key-init] · [Envelope entity][key-model] · [Restart test][restart-test] |
| Security audit logging | MISSING | Key startup messages and a rollback cleanup warning are operational diagnostics. No durable security event stream, authenticated chain, checkpoint, or protected retention covers upload/download, sharing, revocation or integrity failures. [Key startup][key-init] · [Rollback logging][rollback-cleanup] · [Integrity errors][errors] |
| Large-file memory and resources | PARTIALLY IMPLEMENTED | Backend encryption and hashing stream. Verification copies to disk and streams that snapshot. An isolated real HTTP case passed at 96 MiB max heap. Aggregate disk, request admission, servlet workers and the browser's full ArrayBuffer/SubtleCrypto pipeline remain relevant. [Cipher stream][cipher-stream] · [Tree][tree] · [Snapshot][snapshot] · [Browser API][browser-download] |
| Compatibility with pre-Merkle files | PARTIALLY IMPLEMENTED | The expected old-format UUID record with unset Merkle columns and no receipt downloads as `legacy-unverified` and decrypts in a fixture. Historical database upgrade and mixed-version deployment are unverified. [Legacy gate][receipt-verify] · [Legacy test][legacy-test] |
| Concurrent operations and crash consistency | PARTIALLY IMPLEMENTED | Unique upload locators, one pinned download snapshot, a grant uniqueness constraint and ordinary rollback cleanup exist. Two real verified reads passed concurrently. Cross-store writes and destructive operations lack atomic publication/reconciliation, and revocation interleavings remain unverified. [Upload][upload] · [Snapshot][snapshot] · [Delete][delete] · [Grant uniqueness][key-model] |
| Authentication and production API controls | INSECURE | Local BCrypt, signed JWT parsing, bearer filter and service-level checks exist. The checked-in signing default bypasses the intended trust boundary if deployed. Console exposure, session lifecycle, throttling and Supabase identity routing also need attention. [Config][config] · [Security filter chain][security-config] · [JWT parser][jwt] · [Auth service][auth] |

## Active endpoint coverage

| Route | Gate and integrity behavior |
| --- | --- |
| `POST /api/files/upload` | Authenticated principal determines owner. Creates the ciphertext, owner and server envelopes, tree metadata and receipt. No user-supplied owner ID controls this route. [File controller][file-api] · [Upload][upload] |
| `GET /api/files/download/{fileId}` | Requires matching OWNER or SHARED envelope for the authenticated user. Modern files must pass receipt and snapshot checks. Valid modern result is `verified`, legacy result is `legacy-unverified`, and an integrity rejection returns HTTP 409 before an attachment. [Controller][download] · [Authorization][download-auth] · [Integrity errors][errors] |
| `GET /api/files/my-files` and `GET /api/files/shared-with-me` | Lists and envelope metadata follow owner or recipient database lookups. Listing does not read ciphertext or claim verified status. [Controller][file-api] · [Owner list][owner-list] · [Shared list][shared-list] |
| `DELETE /api/files/{fileId}` | Owner check and locator format check. The stored descriptor is not authenticated before deletion and the protected receipt remains on disk. [Delete][delete] |
| `POST /api/share`, `DELETE /api/share` and `GET /api/share/{fileId}/users` | Owner check through database metadata. The grant route invokes the server RSA unwrapping path. The revoke route removes the matching SHARED entry. [Controller][share-controller] · [Sharing][share] · [Revocation][revoke] |

The `auth-system` Supabase bridge is outside the backend's active Maven source tree. The React demo flag selects local mock state and does not grant Spring API access. [Supabase bridge](auth-system/middleware/SupabaseJwtBridge.java#L9) · [Demo flag](frontend/src/config/demoMode.js#L9) · [Active backend filter][jwt-filter]

## Vulnerabilities and recommendations

Severity is qualitative and accounts for access prerequisites. **P0** is a production deployment blocker. **P1** is a security control required before its corresponding guarantee can be advertised. **P2** is follow-up hardening and research functionality.

### CV-01 · Critical · P0 · Checked-in JWT signing secret

The default symmetric key is committed. The JWT provider selects the configured key, and the authentication filter trusts a validated numeric ID as the principal. Any deployment retaining that default loses a core identity boundary. A fresh secret at runtime mitigates this particular path. The audit did not exercise credential forgery or inspect any live environment. Replace the default with secret-manager injection, reject missing or known development credentials in production, rotate exposed material and invalidate old tokens. Pin the allowed signature algorithm and validate intended issuer, audience, expiry and subject under the selected identity design. [Application settings][config] · [JWT provider][jwt] · [Principal construction][jwt-filter] · [JWT best practices](https://datatracker.ietf.org/doc/html/rfc8725)

### CV-02 · High if reachable · P0 · H2 console and fixed database credentials

The console is enabled in baseline configuration, exempted from Spring authentication, and paired with globally disabled frame protection. The H2 application credentials are committed. H2's own access rules, network filtering and actual production reachability are outside the repository evidence. Restrict the console to an explicitly local development profile, restore frame protection for regular routes, inject rotated database secrets and verify administrative routes are denied at the edge and application. [H2 settings][config] · [HTTP security][security-config] · [Spring Boot H2 guidance](https://docs.spring.io/spring-boot/docs/3.2.5/reference/htmlsingle/index.html#data.sql.h2-web-console)

### CV-03 · High · P0/P1 · Exportable shared-purpose RSA key and unsafe bootstrap

Raw private bytes at rest are readable by any identity with file access. Their compromise can expose server-wrapped file keys and authorize counterfeit receipts. If either RSA file is missing, initialization generates and writes both files. Sequential writes and lack of first-start coordination can invalidate old wraps or receipts after partial failure or concurrent initialization; no startup check establishes that a loaded public and private key match. Use distinct protected wrapping and signing keys in a KMS, HSM or authenticated deployment keystore. Separate bootstrap from regular startup. Fail closed on missing/invalid material and coordinate provisioning across instances. Rollover must retain approved old verification and unwrap keys until existing receipts/envelopes are migrated or retired. Store purpose-specific key IDs and record authenticated recovery and restore procedures. [Bootstrap][key-init] · [Key writes][key-write] · [RSA use][unwrap] · [RSA separation guidance](https://datatracker.ietf.org/doc/html/rfc8017) · [NIST key management](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)

### CV-04 · High with metadata write access · P1 · Sharing and removal rely on unsigned authorization records

The share service checks editable owner metadata and then unwraps a database SERVER envelope without verifying receipt or envelope provenance. Recipient public keys and grant records are also mutable. A valid blob and receipt authenticate ciphertext and descriptor fields, while a compromised authorization database can change who is granted the corresponding decryption capability. The deletion path checks locator syntax and editable ownership without authenticating the locator binding. Verify the signed modern binding before privileged operations and protect owner identity, key envelopes and policy state in the authorization trust boundary. Bind authenticated envelopes to file ID, generation, purpose and key ID. Enforce owner and grant checks in one backend policy across listing, download, share, proof, and deletion, with an explicit legacy migration path. [Sharing][share] · [Envelope schema][key-model] · [Download checks][download-auth] · [Deletion][delete] · [OWASP object authorization](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/)

### CV-05 · High for systems requiring freshness · P1 · Rollback and legacy classification

The receipt attests to one upload. It does not say that upload remains current or permitted. Even retained receipts lack a deletion state, so restoration of a previously deleted modern row, grants and its original blob can reintroduce a valid historical file. An intact protected receipt prevents classifying its ID as legacy after changes to database metadata. With the receipt store missing or rolled back, legacy classification depends on row shape and receipt absence. The latter outcome is explicitly unverified. Introduce stable logical identity, monotonic generations and authenticated tombstones, with atomic compare-and-set in an independent freshness authority. Store protected checkpoints outside database/blob restore boundaries. Use a trusted legacy inventory or explicit migration mapping when a meaningful fail-closed policy can be established. [Descriptor and verify][receipt-verify] · [Delete behavior][delete] · [Legacy tests][legacy-test]

### CV-06 · Medium to High · P1 · Identity integration and session exposure

The browser can restore a Supabase SDK session, while the API interceptor reads a separate local backend token and Spring verifies only its own JWT. The Java Supabase bridge is not built. File requests can be rejected despite an apparently signed-in browser, and a stale local token can select a different backend identity. The local access token is stored in localStorage, remains valid for up to 24 hours under baseline settings, and local logout has no server-side invalidation. Same-origin scripts with storage access can read it. Choose a single identity path per deployment and validate token issuer, audience, subject and issuer keys. Map an external subject explicitly to the local identity and registered encryption key. Define a short-lived access token and server-side session revocation policy. If moving cookies into scope, add CSRF protections and compatibility tests. [Supabase restore][auth-context] · [Client bearer][browser-api] · [JWT lifecycle][jwt] · [JWT settings][config] · [Logout](frontend/src/context/AuthContext.jsx#L131)

### CV-07 · Medium to High · P1 · Browser private-key exposure and local recovery gap

The user key is exported as Base64 PKCS#8 and saved to IndexedDB under a username-derived identifier. This creates same-origin script and local browser-profile exposure. During local registration, key generation and persistence precede acceptance by the backend. A failed duplicate registration on that profile can overwrite the original private key. Login elsewhere does not restore it. Use an identity-scoped, recoverable key enrollment design. Commit enrollment only after the accepted account identity is known. Choose non-exportable device keys where feasible and an authenticated encrypted recovery/device enrollment flow as appropriate. A non-exportable key still depends on same-origin code integrity. Validate submitted public keys for supported algorithm and strength and require enrollment proof of possession. [Browser key handling][browser-crypto] · [Registration ordering](frontend/src/pages/RegisterPage.jsx#L89) · [Server enrollment][auth]

### CV-08 · Medium · P1 · Revocation boundary and missing share policies

The application removes one grant row. It does not close a request that already passed authorization, expire a grant, enforce separate preview/download/reshare scopes, or recover material a recipient has already received. Shared listing includes the recipient envelope and IV. Model expiry, capability, issuer, revocation time and policy revision explicitly. Enforce expiry and privileges on every data and envelope path. Define whether active transfers are allowed to finish. Preview may reduce UI affordances, while any delivered readable content can still be retained by its recipient. [Application revocation][revoke] · [Shared metadata][shared-list] · [Grant model][key-model]

### CV-09 · Medium to High · P1 · Request resource usage and dependency exposure

Authenticated readers can trigger one full scan and ciphertext-sized temporary snapshot per download, retaining a synchronous servlet worker through transmission. The modern copy is bounded by signed size. The legacy branch reads to EOF after a point-in-time size check, so a growing blob can consume further temporary storage. Multipart plaintext can be staged on local disk by the servlet container. Small configured chunks increase CPU work and the browser buffers complete encrypted and decrypted objects. The limit is per upload request and does not establish user, tenant, account, temporary-disk or request-rate admission. Add bounded legacy copy, storage reservations, deletion and timeout handling, concurrency/rate limits, disk telemetry and deployment-specific multipart controls. [Storage limits][config] · [Snapshot copy][snapshot] · [Servlet response][download] · [Browser workflow](frontend/src/pages/DashboardPage.jsx#L176) · [Spring Boot multipart properties](https://docs.spring.io/spring-boot/docs/3.2.5/reference/htmlsingle/index.html#appendix.application-properties.web)

The baseline backend uses Spring Boot 3.2.5. The real HTTP run logged embedded Tomcat **10.1.20**. That version is in the vendor's affected ranges for multipart resource consumption advisories **CVE-2025-48988** and **CVE-2025-48976**. CloudVault consumes multipart requests, so these are relevant to dependency remediation. Deployment reachability and actual saturation were not tested. Upgrade to a supported, patched BOM, then verify multipart behavior and introduce a routine SBOM/advisory check. [Maven manifest](backend/pom.xml#L7) · [Apache Tomcat advisories](https://tomcat.apache.org/security-10.html)

The frontend lockfile registry check returned **four high and one moderate package findings**. The report identified `follow-redirects` 1.16.0, `react-router` / `react-router-dom` 7.18.3, `source-map-js` 1.2.1 and `vite` 8.2.2. The client uses a Vite SPA, so SSR and dev/build advisory prerequisites require separate reachability review. Dependency remediation should update the lockfile on a separate, tested change while preserving frontend behavior. [Frontend lockfile](frontend/package-lock.json) · [React Router advisory](https://github.com/advisories/GHSA-2rq8-3rm6-2w8f) · [Vite advisory](https://github.com/advisories/GHSA-587h-7wmj-h5pm) · [Redirect advisory](https://github.com/advisories/GHSA-q3jh-wrc6-jgq8) · [Source map advisory](https://github.com/advisories/GHSA-68fv-2mgg-jv7q)

### CV-10 · Medium · P1 · Cross-store and access-policy races

Upload enters a database transaction before streaming and writes the blob and receipt to separate filesystem locations. Known transaction rollback cleans up, but a process crash or uncertain completion can leave orphaned artifacts. Delete removes the blob before its database transaction completes, so a database rollback can leave a broken record. Grant rows use scalar IDs with no declared foreign-key association, and share uses check-then-insert. The grant uniqueness constraint limits duplicates. It does not serialize share vs delete, share vs revoke, or an authorization check vs a long download. Use immutable staged objects, explicit publish/tombstone states, outbox/reconciliation, idempotent writes, foreign keys, and an isolation/locking strategy for policy updates. Test interleavings at controlled barriers, including pre-commit faults. [Upload][upload] · [Rollback cleanup][rollback-cleanup] · [Delete][delete] · [Share creation][share] · [Key entry constraint][key-model]

### CV-11 · Medium · P1/P2 · Authentication abuse, request validation, and information leakage

The local route accepts a six-character minimum password, has no source-level login throttling, and uses one BCrypt path only for an existing account. Registration distinguishes account conflicts. General exception handlers return internal messages and differentiate a missing file from denied access. Original filenames are interpolated into download headers instead of being constructed with a safe disposition builder. Header acceptance for malformed names depends on the servlet container. Use account/IP abuse controls and policy-tested password validation, uniform authentication timing and safe error contracts. Validate RSA enrollment and file metadata, emit robust content-disposition headers, and return appropriate 401, 403 or indistinguishable 404 responses according to the visibility policy. [Password constraints](backend/src/main/java/com/cloudsecurity/dto/AuthRequest.java#L9) · [Login and registration][auth] · [Error handlers][errors] · [Download headers][download]

The codebase does not establish production TLS, edge proxy routing, trusted forwarding headers, or network restrictions. The local dev proxy targets HTTP on loopback, and the committed Vercel configuration rewrites URLs to an SPA. Verify end-to-end transport and API routing in the actual deployment. [Dev proxy](frontend/vite.config.js#L24) · [Vercel routing](frontend/vercel.json#L1)

### CV-12 · Medium · P1/P2 · Missing accountable security audit trail

Current logging cannot reconstruct which identity accessed a file, changed a grant, triggered an integrity failure, or recovered/rotated a key. Emit structured security events for these decisions and outcomes with a stable event sequence, timestamps, request correlation, actor and resource identifiers. Keep plaintext, bearer tokens and key material out of the events. Use append-only storage, hash chaining and protected independent checkpoints to detect alteration and truncation. Add a defined outage, retention and verification policy. [Current diagnostic logging][key-init] · [Integrity failure response][errors] · [OWASP logging guidance](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html)

## Prioritized implementation plan

| Priority | Phase | Implementation and acceptance criteria |
| --- | --- | --- |
| P0 | Baseline production controls | Rotate/remove committed defaults, disable external console access, patch the backend BOM, and prove deployment auth/TLS config. Resolve dependency advisories in behavior-preserving changes. Confirm existing workflows and configuration migration before rollout. |
| P0/P1 | Advanced key management | Separate signing from wrapping keys. Use secure provider identities, stable per-purpose key identifiers and staged activation. Verify old/new upload downloads and sharing across rotation, restart and authenticated restore. Inject partial key loss and demonstrate fail-closed startup while preserving readable files during planned rollover. |
| P1 | Rollback protection | Choose a freshness authority whose write access, backups and restore controls are independent of the encrypted store. Publish immutable versions with a signed logical ID, generation and artifact binding, then advance the protected pointer using compare-and-set. Record tombstones and define outage behavior. Demonstrate that replayed old state is denied after a completed update, deletion or policy change while the authority is preserved. |
| P1 | Granular sharing | Centralize authorization for read, explicit preview, share, envelope fetch, proof and revoke. Add an explicit expiry field and policy revision. Preserve current default grants for existing clients during migration. Test expiry boundaries, cross-tenant access, recipient delegation and concurrent revocation. |
| P2 | Merkle inclusion proofs | Persist immutable tree levels or an authenticated proof index. Authorize proof retrieval and bind proof shape to signed file identity, ordered chunk index, chunk count and format. Test independently verified single, odd, first and last chunks and invalid proof substitutions. A proof can authenticate ciphertext chunks using the current format. Independent plaintext chunk decryption would require a separate versioned chunk-AEAD format because the existing file has one whole-message GCM tag. [Merkle inclusion proof reference](https://datatracker.ietf.org/doc/html/rfc9162#section-2.1.3) |
| P1/P2 | Tamper-evident audit | Emit events early in the remediation program, then add a separately protected checkpoint service. Verify modification, deletion and suffix rollback alerts independently of the application database. |
| P1/P2 | Security testing and performance | Add deterministic race and fault injection, pre-Merkle schema migration, recovery and replay suites. Profile allocation, RSS, temporary disk, CPU, latency and throughput across sizes and concurrent requests on a representative deployment. Compare full verification and proof retrieval when both exist. |

## Test results and limits

Executed from the backend directory on Windows with JDK 21.0.4 targeting Java 17. Spring integration tests used disposable H2 databases, isolated key/blob fixtures, and synthetic accounts. The streaming test used embedded Tomcat bound to loopback with real multipart parsing.

| Check | Actual result |
| --- | --- |
| Baseline `mvn -B -ntp test` | **25 passed**, zero failures, errors or skips. |
| Expanded `mvn -B -ntp test` | **30 passed**, zero failures, errors or skips. Four Merkle unit tests, 21 file integrity integration cases, three identity/authorization/nonce cases, one real HTTP concurrent streaming case, and one key persistence case. |
| `mvn -B -ntp "-Dtest=FileStreamingSecurityIntegrationTest" "-DargLine=-Xmx96m" test` | **1 passed**. Real HTTP 48 MiB upload took **1,166 ms**. Two concurrent verified downloads completed in **595 ms** total. Both returned exactly the persisted ciphertext and its 16-byte GCM tag. The JVM reported a 96 MiB maximum heap. |
| `npm audit --package-lock-only --ignore-scripts --json` | Audit completed with exit code 1 and **five package findings**. No install or lockfile change. There is no checked-in frontend test script. |

The existing integrity suite checks root reproduction, distinct owner and shared recipient keys, empty/small/boundary sizes, corruption, reordering, missing chunks, tampered fields, replacement roots, downgrade attempts and a pre-Merkle-format fixture. Added tests check unauthenticated rejection, authenticated tenant isolation, recipient revocation, multiple independent data keys and nonces, an ordinary key-context restart, and concurrent exact-ciphertext responses. [Integrity tests][integrity-tests] · [Access tests][access-tests] · [Key persistence test][restart-test] · [Real HTTP test][stream-test]

The loopback timing is one observation under a heap cap. Peak allocations, process RSS, high concurrency, failure saturation and production performance remain unmeasured. Storage rollback, concurrent destructive writes, key-loss recovery and incompatible historical database migrations were assessed in source and remain test gaps. Live infrastructure, browser behavior, external identity, and full backend dependency scanning were outside these executions.

[config]: backend/src/main/resources/application.properties#L7
[crypto]: backend/src/main/java/com/cloudsecurity/service/CryptoService.java#L28
[cipher-stream]: backend/src/main/java/com/cloudsecurity/service/CryptoService.java#L76
[oaep]: backend/src/main/java/com/cloudsecurity/service/CryptoService.java#L113
[unwrap]: backend/src/main/java/com/cloudsecurity/service/KeyManagementService.java#L49
[storage]: backend/src/main/java/com/cloudsecurity/service/FileStorageService.java#L75
[upload]: backend/src/main/java/com/cloudsecurity/service/FileStorageService.java#L75
[download-auth]: backend/src/main/java/com/cloudsecurity/service/FileStorageService.java#L122
[snapshot]: backend/src/main/java/com/cloudsecurity/service/FileStorageService.java#L139
[rollback-cleanup]: backend/src/main/java/com/cloudsecurity/service/FileStorageService.java#L186
[owner-list]: backend/src/main/java/com/cloudsecurity/service/FileStorageService.java#L204
[shared-list]: backend/src/main/java/com/cloudsecurity/service/FileStorageService.java#L234
[delete]: backend/src/main/java/com/cloudsecurity/service/FileStorageService.java#L263
[tree]: backend/src/main/java/com/cloudsecurity/service/MerkleTree.java#L19
[receipt-sign]: backend/src/main/java/com/cloudsecurity/service/FileIntegrityService.java#L37
[receipt-verify]: backend/src/main/java/com/cloudsecurity/service/FileIntegrityService.java#L59
[descriptor]: backend/src/main/java/com/cloudsecurity/service/FileIntegrityService.java#L113
[key-init]: backend/src/main/java/com/cloudsecurity/config/ServerKeyConfig.java#L32
[key-write]: backend/src/main/java/com/cloudsecurity/config/ServerKeyConfig.java#L73
[key-model]: backend/src/main/java/com/cloudsecurity/model/FileKeyEntry.java#L7
[file-model]: backend/src/main/java/com/cloudsecurity/model/EncryptedFile.java#L10
[merkle-model]: backend/src/main/java/com/cloudsecurity/model/MerkleMetadata.java#L7
[share-dto]: backend/src/main/java/com/cloudsecurity/dto/ShareRequest.java#L6
[share]: backend/src/main/java/com/cloudsecurity/service/ShareService.java#L50
[revoke]: backend/src/main/java/com/cloudsecurity/service/ShareService.java#L93
[share-controller]: backend/src/main/java/com/cloudsecurity/controller/ShareController.java#L14
[file-api]: backend/src/main/java/com/cloudsecurity/controller/FileController.java#L17
[download]: backend/src/main/java/com/cloudsecurity/controller/FileController.java#L65
[errors]: backend/src/main/java/com/cloudsecurity/exception/GlobalExceptionHandler.java#L17
[security-config]: backend/src/main/java/com/cloudsecurity/config/SecurityConfig.java#L24
[jwt]: backend/src/main/java/com/cloudsecurity/security/JwtTokenProvider.java#L18
[jwt-filter]: backend/src/main/java/com/cloudsecurity/security/JwtAuthenticationFilter.java#L25
[auth]: backend/src/main/java/com/cloudsecurity/service/AuthService.java#L28
[auth-context]: frontend/src/context/AuthContext.jsx#L18
[browser-api]: frontend/src/services/api.js#L8
[browser-crypto]: frontend/src/crypto/cryptoUtils.js#L69
[browser-download]: frontend/src/services/api.js#L51
[integrity-tests]: backend/src/test/java/com/cloudsecurity/FileIntegrityIntegrationTest.java#L72
[legacy-test]: backend/src/test/java/com/cloudsecurity/FileIntegrityIntegrationTest.java#L194
[access-tests]: backend/src/test/java/com/cloudsecurity/FileAccessSecurityIntegrationTest.java#L74
[revoke-test]: backend/src/test/java/com/cloudsecurity/FileAccessSecurityIntegrationTest.java#L104
[nonce-test]: backend/src/test/java/com/cloudsecurity/FileAccessSecurityIntegrationTest.java#L137
[restart-test]: backend/src/test/java/com/cloudsecurity/service/ServerKeyPersistenceTest.java#L18
[stream-test]: backend/src/test/java/com/cloudsecurity/FileStreamingSecurityIntegrationTest.java#L53
