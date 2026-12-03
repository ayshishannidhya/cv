# Merkle file integrity

This guide covers server-encrypted files. The server computes a Merkle root over the stored AES-256-GCM byte stream, including its final 16-byte authentication tag. Owner and shared downloads use server-side decryption. The encrypted endpoint remains available to compatible clients with a wrapped key. For browser-encrypted uploads, see [the client encryption and proof protocol](../RESEARCH_GAPS.md).

## Chunking and tree construction

The backend property `file.integrity.chunk-size` sets the chunk size for new uploads in bytes. It defaults to 1,048,576 bytes (1 MiB) and accepts values from 1 through 16,777,216 bytes. Downloads use the chunk size stored for the file, so changing the property affects future uploads only.

For format version 1, prefixes are single byte values and `||` denotes byte concatenation.

1. Read consecutive chunks from the start of the ciphertext. The final chunk contains only the remaining bytes.
2. Compute `SHA-256(0x00 || chunk)` for each chunk. A single leaf is already the root. The empty byte stream has zero leaves and root `SHA-256(0x02)`. An uploaded empty plaintext still produces the GCM tag, which participates in the tree.
3. For each adjacent pair of raw 32-byte digests, compute `SHA-256(0x01 || left || right)`. Promote an unpaired rightmost digest unchanged. Repeat until a single digest remains.
4. Store that digest as lowercase hexadecimal and record the number of leaves as the chunk count.

Uploads encrypt and hash in a streaming pass. Hashing retains a fixed I/O buffer and O(log n) digests for n chunks.

## Storage and trusted root

The `encrypted_files` table stores `merkle_version`, `merkle_algorithm`, `merkle_chunk_size`, `merkle_chunk_count`, and `merkle_root`. Hibernate's existing schema update adds the nullable columns for older databases. Each upload gets a new file ID and a `merkle-` UUID locator for its ciphertext.

The server signs an upload descriptor with its RSA private key and saves the raw `SHA256withRSA` signature as `merkle-receipts/<file ID>.sig` under the server RSA key directory. This is the parent of `server.rsa.keystore-path` (`./keystore` by default). The signature is stored separately from the file row and ciphertext. It binds the expected root to the file ID, owner ID, storage locator, original filename, plaintext size, content type, IV, and the Merkle parameters. A party that rewrites the ciphertext and database metadata cannot authenticate a substitute root with access to those stores alone.

The version 1 signature input is the following sequence, encoded with Java `DataOutputStream`. Strings use `writeUTF` (length-prefixed modified UTF-8). Integers use big-endian `writeInt` or `writeLong`.

| Field, in order | Encoding |
| --- | --- |
| `CloudVault Merkle receipt` | String |
| Format version | 32-bit integer |
| File ID, owner ID | 64-bit integers |
| Storage locator, original filename | Strings |
| Plaintext byte length | 64-bit integer |
| Content type, Base64 IV, hash algorithm | Strings |
| Chunk size in bytes | 32-bit integer |
| Chunk count | 64-bit integer |
| Lowercase hexadecimal root | String |

The receipt is also the protected marker that an ID requires Merkle verification, even if its database columns are cleared and its locator is renamed. Receipts are retained when owners delete a file.

## Download verification

After checking the owner's or recipient's access, the backend verifies the receipt and checks the stored ciphertext length. It recomputes the chunk count and root while copying the ciphertext to a private temporary file. It checks the size, chunk count, and root against the authenticated descriptor before sending an attachment. The current browser route also authenticates the entire AES-GCM stream before any response attachment headers are sent. It then streams plaintext from a second pass over the same open ciphertext snapshot. The server uses fixed-size buffers and stores no plaintext temporary file.

- `X-Integrity-Status: verified` indicates that the downloaded ciphertext matched its authenticated metadata.
- `X-Integrity-Status: legacy-unverified` identifies a pre-existing UUID-located file with no receipt and all Merkle fields unset. The server still validates the AES-GCM tag on the current browser download route.
- An integrity failure returns HTTP 409 with `{"error":"File integrity verification failed"}` and no attachment.

To check a server-encrypted file without downloading it, open **File details → Verify Merkle**. The authorized `GET /api/files/{id}/integrity` endpoint streams the stored ciphertext through the same signed-receipt and Merkle checks as a download. It returns a status, root, and chunk count without sending file bytes or keys. Files created before Merkle receipts existed show an explicit unverified status.

## Operations and limits

Keep the RSA key directory and its receipts on durable, server-controlled storage with stronger access controls than the database and ciphertext store. Back up the receipts with the RSA keys and file metadata, and share the same trusted keys and receipts across backend instances serving the same files. Retain signing verification keys and matching receipts when planning rotation. CloudVault currently uses one server key pair, so rotating it in place invalidates existing receipts until they are migrated. Keep the application's temporary directory outside the ciphertext store and allow space for one ciphertext copy per concurrent download.

Verification assumes a trusted application, RSA key pair, and receipt directory. The signed descriptor covers the stored ciphertext and the listed metadata. Separate wrapped-key entries and service availability are outside its coverage. The server does not retroactively assign roots to legacy files. Restoring older valid state can pass verification for server-encrypted files, which predate the browser-encrypted workflow's independent freshness witness.

## Tests

Run `mvn test` from the backend directory.


The suite passed on Windows with JDK 21 targeting Java 17 using `mvn -B -ntp test`. All 35 tests passed, with zero failures, errors, or skips.

- The 4 unit tests cover fixed SHA-256 vectors for empty and short streams, an odd tree level, and the streaming size limit.
- The 21 HTTP integration cases cover persisted root reproduction, owner and shared download with distinct RSA keys, empty and small files, an exact chunk boundary, an 8 MiB upload and download, and a pre-Merkle encrypted file.
- Tampering cases cover altered chunks, a corrupt GCM tag, missing or reordered chunks, truncation, a missing blob, changed algorithm or format version, wrong size or count metadata, a changed IV, wrong or missing roots, a recomputed root for altered ciphertext, missing or corrupt receipts, and an attempt to mask a new upload as legacy. Each failure returns HTTP 409 without an attachment or a verified status.

The server download tests additionally verify keyless owner and recipient access, denials and revocation, scoped audit histories, revocation during download preparation, modern ciphertext tampering, and corrupt pre-Merkle GCM tags. A 48 MiB real HTTP server-decrypted download also passed with a 96 MiB JVM heap limit.
