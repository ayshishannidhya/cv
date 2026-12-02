# Merkle file integrity

CloudVault computes a Merkle root over every new upload's stored AES-256-GCM byte stream, including its final 16-byte authentication tag. Owner and shared downloads retain the existing ciphertext and wrapped-key format.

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

After checking the owner's or recipient's access, the backend verifies the receipt and checks the stored ciphertext length. It recomputes the chunk count and root while copying the ciphertext to a private temporary file. It checks the size, chunk count, and root against the authenticated descriptor before sending an attachment. The response streams the same temporary file that was verified.

- `X-Integrity-Status: verified` indicates that the downloaded ciphertext matched its authenticated metadata.
- `X-Integrity-Status: legacy-unverified` identifies a pre-existing UUID-located file with no receipt and all Merkle fields unset. The client's existing AES-GCM authentication still applies.
- An integrity failure returns HTTP 409 with `{"error":"File integrity verification failed"}` and no attachment.

## Operations and limits

Keep the RSA key directory and its receipts on durable, server-controlled storage with stronger access controls than the database and ciphertext store. Back up the receipts with the RSA keys and file metadata, and share the same trusted keys and receipts across backend instances serving the same files. Retain signing verification keys and matching receipts when planning rotation. CloudVault currently uses one server key pair, so rotating it in place invalidates existing receipts until they are migrated. Keep the application's temporary directory outside the ciphertext store and allow space for one ciphertext copy per concurrent download.

Verification assumes a trusted application, RSA key pair, and receipt directory. The signed descriptor covers the stored ciphertext and the listed metadata. Separate wrapped-key entries and service availability are outside its coverage. The server does not retroactively assign roots to legacy files. Restoring older valid state can pass verification because CloudVault has no external freshness mechanism.

## Tests

Run `mvn test` from the backend directory.


The suite passed on Windows with JDK 21 targeting Java 17 using `mvn -B -ntp test`. All 25 tests passed, with zero failures, errors, or skips.

- The 4 unit tests cover fixed SHA-256 vectors for empty and short streams, an odd tree level, and the streaming size limit.
- The 21 HTTP integration cases cover persisted root reproduction, owner and shared download with distinct RSA keys, empty and small files, an exact chunk boundary, an 8 MiB upload and download, and a pre-Merkle encrypted file.
- Tampering cases cover altered chunks, a corrupt GCM tag, missing or reordered chunks, truncation, a missing blob, changed algorithm or format version, wrong size or count metadata, a changed IV, wrong or missing roots, a recomputed root for altered ciphertext, missing or corrupt receipts, and an attempt to mask a new upload as legacy. Each failure returns HTTP 409 without an attachment or a verified status.
