package com.cloudsecurity.e2ee;

import com.cloudsecurity.e2ee.EncryptedFileProtocol.Envelope;
import com.cloudsecurity.e2ee.EncryptedFileProtocol.Permissions;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;

@Entity
@Table(name = "client_encrypted_grants", indexes = {
        @Index(columnList = "file_uid, username"), @Index(columnList = "version_digest")
})
public class ClientEncryptedGrant {
    @Id
    @Column(length = 115)
    String id;

    @Column(name = "file_uid", nullable = false, length = 36)
    String fileUid;

    @Column(name = "version_digest", nullable = false, length = 64)
    String versionDigest;

    @Column(nullable = false, length = 50)
    String username;

    @Column(nullable = false, length = 43)
    String enc;

    @Column(nullable = false, length = 64)
    String ciphertext;

    @Column(nullable = false, length = 86)
    String signature;

    @Column(length = 50)
    String issuer;

    @Column(length = 50)
    String delegatedBy;

    Boolean allowDownload;

    Boolean allowReshare;

    Boolean allowDeleteForEveryone;

    protected ClientEncryptedGrant() {}

    ClientEncryptedGrant(String fileUid, String digest, Envelope envelope) {
        this.id = key(digest, envelope.username());
        this.fileUid = fileUid;
        this.versionDigest = digest;
        this.username = envelope.username();
        this.enc = envelope.enc();
        this.ciphertext = envelope.ciphertext();
        this.signature = envelope.signature();
        this.issuer = envelope.issuer();
        this.delegatedBy = envelope.delegatedBy();
        if (envelope.permissions() != null) {
            this.allowDownload = envelope.permissions().download();
            this.allowReshare = envelope.permissions().reshare();
            this.allowDeleteForEveryone = envelope.permissions().deleteForEveryone();
        }
    }

    static String key(String digest, String username) {
        return digest + ':' + username;
    }

    Envelope envelope() {
        Permissions permissions = allowDownload == null && allowReshare == null && allowDeleteForEveryone == null
                ? null : new Permissions(allowDownload, allowReshare, allowDeleteForEveryone);
        return new Envelope(username, enc, ciphertext, signature, issuer, delegatedBy, permissions);
    }
}
