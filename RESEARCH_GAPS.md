# CloudVault research gaps and OutFS comparison

The browser-encrypted path is the default for new dashboard uploads. Existing server-managed files remain accessible through the compatibility API and retain their original encryption model.

| Thesis item | Implemented behavior |
| --- | --- |
| RG1, central key escrow | The browser creates each file key and seals it for individual X25519 public keys using RFC 9180 HPKE. The server stores ciphertext, signed metadata, and envelopes. It receives no file decryption key or browser private key through this workflow. |
| RG2, browser access | The existing workspace supports both file formats with the same upload, share, download, and revoke controls. |
| RG3, cryptographic revocation | Removing a recipient creates a fresh AES key, nonce prefix, and signed encrypted version. The new version grants access only to the owner and remaining recipients. |
| RG4, individual chunk proofs | The backend reads one stored ciphertext chunk and returns its Merkle sibling path. The browser authenticates the signed root, checks the indexed proof, and then decrypts the chunk. |
| RG5, rollback | An independent witness stores monotonically increasing versions and parent digests, including deletion tombstones. Backend and browser reject versions inconsistent with the latest witness head. |
| RG6, key substitution | The witness immutably records the first key pair in an append-only Merkle log. The browser checks that the directory response matches the witnessed pair and verifies its log inclusion. It verifies consistency with its last checkpoint and pins the pair's fingerprint. |

## File and key protocol

- The browser creates separate X25519 and Ed25519 identities. A randomly salted Argon2id derivation wraps the private keys with AES-GCM for IndexedDB storage. Account sign-in unlocks that vault in the enrolled browser profile. The backend separately hashes account passwords with Argon2id and upgrades compatible BCrypt hashes at sign-in.
- Each version uses a random 256-bit file key. A 1 MiB plaintext chunk uses AES-256-GCM with a 128-bit tag, an eight-byte random version nonce prefix, and a four-byte big-endian chunk index. Associated data is the UTF-8 JSON array `["CloudVault E2EE chunk v1", fileUid, version, index]`. Empty files contain one authenticated empty chunk. The last chunk carries its actual bytes and tag. The browser API accepts up to 50 MiB of plaintext.
- Each Merkle leaf is `SHA-256(0x00 || ciphertext chunk with tag)`. Each parent is `SHA-256(0x01 || left hash || right hash)`. An odd unpaired node moves to the next level. One leaf is its own root. A proof contains ordered left or right siblings. The verifier uses the expected chunk index and count to validate the structure of that path.
- The owner signs a canonical UTF-8 JSON array with Ed25519. Its ordered values are `"CloudVault E2EE v1"`, file ID, version, prior-version digest, owner, filename, content type, plaintext length, chunk size, nonce prefix, and root. The witness digest is SHA-256 over the canonical bytes followed by the raw signature.
- HPKE uses DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, and AES-256-GCM in base mode. The HPKE context binds the envelope to the file, version, manifest digest, and recipient. A v2 Ed25519 grant signature covers the envelope, issuer, delegation parent, and all three permission flags. Existing recipient v1 grants remain download-only. The HPKE base mode and its test vectors are specified in [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html).

## Current version and authorization

Spring checks the account, owner signature, file root, and signed recipient grants before committing a new version. It writes the opaque ciphertext and stages the immutable database records before advancing the witness. The witness advances only by one version and only when the submitted parent digest matches the current head. This ordering allows recovery from loss of the publication acknowledgement. A restored application database or file store that lacks the current witnessed data fails closed until the data is recovered.

The browser reads version and key records directly from a separately configured witness origin. It verifies the owner signature and current version before opening HPKE, validates every GCM chunk and the full root for a file download, and checks the witness again before handing plaintext to the browser. The single-chunk route is `GET /api/e2ee/files/{id}/chunks/{index}?version={n}`. To see an inclusion proof check in the dashboard, open **File details → Verify Merkle**. The browser verifies the first encrypted chunk against the signed, witnessed file version and shows its root and version. A normal download verifies every chunk.

The owner can grant download, one-hop resharing, and deletion for everyone independently. The backend enforces download on both ciphertext routes. A delegated recipient cannot receive download permission unless their parent has it, and a child receives no resharing or deletion permission. File details remain available with download disabled. An allowed resharer needs a file key to wrap for a child, so the server's ciphertext restriction depends on the server enforcing its download policy.

The owner revokes or changes access by decrypting the current version, generating fresh ciphertext, and submitting envelopes for the remaining recipients. The backend serializes changes and checks that the recipient and permission sets match the update, including removal of delegated children of the affected account. The owner or an authorized recipient can sign a deletion that creates a permanent witness tombstone. Prior saved copies are unaffected. Old ciphertext and version metadata can remain in storage.

## Recovering browser keys

Settings exports an AES-256-GCM encrypted JSON backup and displays a separately generated 256-bit recovery code. On another browser, the user signs in to the same account, confirms their current password, and supplies both the backup and recovery code. The browser matches the recovered public and private key pairs to the independently witnessed identity and rewraps them in a local Argon2id-protected vault. The recovery file and code remain client-side. Files and grants already associated with these keys continue to work.

## Comparison with the base paper

Khashan's OutFS encrypts on the user's device and provides filesystem integrity using Merkle trees for both file blocks and inode metadata. It uses AES-128-CTR with separate integrity checks, FUSE for desktop integration, and identity-based sharing through a trusted private-key generator. The paper describes stopping private-key renewal for revoked users and discusses replay of old content with old key parameters. [OutFS paper, Sections IV–V](https://doi.org/10.1109/ACCESS.2020.3039163)

CloudVault extends those ideas to a browser and replaces the private-key generator with recipient-owned X25519 keys for new files. It adds per-chunk authenticated encryption, owner-signed manifests and grants, a single-chunk proof API, independently witnessed freshness, and auditable browser sharing workflows. OutFS covers filesystem metadata beyond the per-file scope of CloudVault. Relative speed, memory consumption, and scalability require a common benchmark.

## Deployment boundaries

- Follow the [witness deployment guide](witness/README.md). Rollback resistance requires a separate backup and administration boundary for the witness, with a trusted HTTPS origin outside local development. Local verification uses separate processes for the application and witness.
- Trust the browser, frontend code origin, and initial identity enrollment. Compromised frontend code can use an unlocked vault. The transparency log exposes inclusion and consistency proofs based on the Merkle design in RFC 9162. The browser verifies them against its independently authenticated witness and retained checkpoints. A compromised witness can equivocate across isolated first-use profiles without an external monitor or gossip. Identity key rotation remains future work. [RFC 9162, Section 2.1](https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1)
- Filenames, sizes, account identifiers, and access patterns remain visible to the service. The witness serves public keys and opaque file version identifiers. Stored application audit records remain governed by the database administrator.
- Enrollment uses the Spring-authenticated account. After a browser reload, sign out and back in on the enrolled profile to unlock the password-wrapped vault. A previously saved encrypted backup and its recovery code restore access from another browser. Existing server-managed files retain their compatibility path.

## Reproduce the checks

Run `mvn -f backend/pom.xml test`, `node --test witness/server.test.mjs frontend/src/crypto/clientCrypto.test.js`, and `npm run build` and `npm run lint` in `frontend`. The tests cover the RFC 9180 vector, independent recipients, version rollback, revoked grants, tampered metadata, key substitution, chunk proof shape, corrupted ciphertext, empty files, recovery from a lost witness acknowledgement, and legacy downloads.

The [browser integration test](frontend/tests/research.browser.test.mjs) uses a disposable local Spring database, file directory, key directory, and witness database. Start Spring, the witness, and Vite using the [witness setup](witness/README.md). Set `CLOUDVAULT_TEST_APP_URL` to the Vite origin, `CLOUDVAULT_TEST_WITNESS_URL` to the witness origin, and `CLOUDVAULT_CHROME_PATH` to a Chrome executable, then run `npm run test:browser` in `frontend`. For custom ports, configure the Spring `cloudvault.web.allowed-origins` setting, the witness's allowed origins, and Vite's `CLOUDVAULT_BACKEND_URL` as needed.

The current revision passed 51 Maven tests, 14 Node tests, and two real-HTTP Chromium integrations on PostgreSQL. Chromium covered signed grants, the download restriction, one-hop resharing, permission changes, recovery in a fresh browser profile, delegated deletion, exact downloads, chunk proofs, replay rejection, and audit history. A 48 MiB round trip matched the original SHA-256 digest. An isolated PostgreSQL migration test separately verified rollback on failure and preserved identity sequences and grant fields. The frontend production build and lint completed, with bundle-size and existing lint warnings.
