package com.cloudsecurity.e2ee;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;

@Entity
@Table(name = "client_encrypted_files")
public class ClientEncryptedFile {
    @Id
    @Column(length = 36)
    String uid;

    @Column(nullable = false)
    String username;

    @Column(nullable = false)
    Instant createdAt;

    protected ClientEncryptedFile() {}

    ClientEncryptedFile(String uid, String username) {
        this.uid = uid;
        this.username = username;
        this.createdAt = Instant.now();
    }
}
