package com.cloudsecurity.e2ee;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;

import java.time.Instant;

@Entity
@Table(name = "client_encrypted_versions", indexes = @Index(columnList = "file_uid"))
public class ClientEncryptedVersion {
    @Id
    @Column(length = 64)
    String digest;

    @Column(name = "file_uid", length = 36, nullable = false)
    String fileUid;

    @Column(nullable = false)
    int sequence;

    @Column(nullable = false, columnDefinition = "TEXT")
    String manifest;

    @Column(nullable = false, length = 86)
    String signature;

    @Column(nullable = false, length = 36)
    String blob;

    @Column(nullable = false, columnDefinition = "TEXT")
    String merkleIndex;

    @Column(nullable = false)
    Instant createdAt;

    protected ClientEncryptedVersion() {}

    ClientEncryptedVersion(String digest, String fileUid, int sequence, String manifest, String signature,
                           String blob, String merkleIndex) {
        this.digest = digest;
        this.fileUid = fileUid;
        this.sequence = sequence;
        this.manifest = manifest;
        this.signature = signature;
        this.blob = blob;
        this.merkleIndex = merkleIndex;
        this.createdAt = Instant.now();
    }
}
