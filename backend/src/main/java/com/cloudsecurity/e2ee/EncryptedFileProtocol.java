package com.cloudsecurity.e2ee;

import java.time.Instant;
import java.util.List;

public final class EncryptedFileProtocol {
    static final int CHUNK_SIZE = 1024 * 1024;
    static final int TAG_SIZE = 16;
    static final long MAX_FILE_SIZE = 50L * CHUNK_SIZE;

    private EncryptedFileProtocol() {}

    public record Manifest(String fileUid, int version, String previous, String owner, String originalName,
                           String contentType, long plaintextSize, int chunkSize, String nonce, String root) {
        int chunkCount() {
            return (int) Math.max(1, (plaintextSize + chunkSize - 1) / chunkSize);
        }

        int chunkLength(int index) {
            return (int) Math.min(chunkSize, Math.max(0, plaintextSize - (long) index * chunkSize)) + TAG_SIZE;
        }

        long encryptedSize() {
            return plaintextSize + (long) chunkCount() * TAG_SIZE;
        }
    }

    public record Permissions(Boolean download, Boolean reshare, Boolean deleteForEveryone) {
        static final Permissions DOWNLOAD_ONLY = new Permissions(true, false, false);
        static final Permissions OWNER = new Permissions(true, true, true);

        boolean complete() {
            return download != null && reshare != null && deleteForEveryone != null;
        }
    }

    public record Envelope(String username, String enc, String ciphertext, String signature, String issuer,
                           String delegatedBy, Permissions permissions) {
        public Envelope(String username, String enc, String ciphertext, String signature) {
            this(username, enc, ciphertext, signature, null, null, null);
        }

        boolean legacy() {
            return issuer == null && delegatedBy == null && permissions == null;
        }

        Permissions effectivePermissions() {
            return legacy() ? Permissions.DOWNLOAD_ONLY : permissions;
        }
    }

    public record Descriptor(Manifest manifest, String signature, List<Envelope> envelopes, String revokedUsername,
                             String permissionChangeUsername) {
        public Descriptor(Manifest manifest, String signature, List<Envelope> envelopes, String revokedUsername) {
            this(manifest, signature, envelopes, revokedUsername, null);
        }
    }

    public record FileView(Manifest manifest, String signature, String digest, Envelope envelope,
                           Instant createdAt, Instant updatedAt, boolean sharedWithMe, int shareCount,
                           Permissions permissions, Envelope grantParent) {}

    public record ShareView(String username, Permissions permissions, String delegatedBy) {}

    public record Deletion(int version, String digest, String signature) {}

    public record ProofStep(String side, String hash) {}

    public record ChunkView(int index, String chunk, List<ProofStep> proof) {}
}
