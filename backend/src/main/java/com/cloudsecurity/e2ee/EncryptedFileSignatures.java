package com.cloudsecurity.e2ee;

import com.cloudsecurity.e2ee.EncryptedFileProtocol.Deletion;
import com.cloudsecurity.e2ee.EncryptedFileProtocol.Envelope;
import com.cloudsecurity.e2ee.EncryptedFileProtocol.Manifest;
import com.cloudsecurity.e2ee.WitnessClient.Keys;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;

@Component
final class EncryptedFileSignatures {
    private static final byte[] ED25519_SPKI_PREFIX = HexFormat.of().parseHex("302a300506032b6570032100");
    private final ObjectMapper json;

    EncryptedFileSignatures(ObjectMapper json) {
        this.json = json;
    }

    byte[] manifestBytes(Manifest manifest) {
        return encode("CloudVault E2EE v1", manifest.fileUid(), manifest.version(), manifest.previous(),
                manifest.owner(), manifest.originalName(), manifest.contentType(), manifest.plaintextSize(),
                manifest.chunkSize(), manifest.nonce(), manifest.root());
    }

    byte[] grantBytes(Manifest manifest, String digest, Envelope envelope) {
        if (envelope.legacy()) {
            return encode("CloudVault E2EE grant v1", manifest.fileUid(), manifest.version(), digest,
                    envelope.username(), envelope.enc(), envelope.ciphertext());
        }
        return encode("CloudVault E2EE grant v2", manifest.fileUid(), manifest.version(), digest,
                envelope.username(), envelope.enc(), envelope.ciphertext(), envelope.issuer(), envelope.delegatedBy(),
                envelope.permissions().download(), envelope.permissions().reshare(),
                envelope.permissions().deleteForEveryone());
    }

    byte[] deletionBytes(String uid, Deletion deletion) {
        return encode("CloudVault E2EE delete v1", uid, deletion.version(), deletion.digest());
    }

    private byte[] encode(Object... fields) {
        try {
            return json.writeValueAsString(fields).getBytes(StandardCharsets.UTF_8);
        } catch (JsonProcessingException failure) {
            throw new IllegalStateException("Cannot encode signed fields", failure);
        }
    }

    void validateManifest(Manifest manifest) {
        require(manifest != null, "File manifest is required");
        validateUid(manifest.fileUid());
        require(manifest.version() > 0, "Invalid file version");
        require(manifest.version() == 1 ? "".equals(manifest.previous()) : isDigest(manifest.previous()),
                "Invalid previous version digest");
        require(safeText(manifest.owner(), 50), "Invalid owner");
        require(safeText(manifest.originalName(), 255), "Invalid file name");
        require(safeText(manifest.contentType(), 255), "Invalid content type");
        require(manifest.plaintextSize() >= 0 && manifest.plaintextSize() <= EncryptedFileProtocol.MAX_FILE_SIZE,
                "Maximum plaintext file size is 50 MiB");
        require(manifest.chunkSize() == EncryptedFileProtocol.CHUNK_SIZE, "Unsupported encrypted chunk size");
        decode(manifest.nonce(), 8);
        require(isDigest(manifest.root()), "Invalid Merkle root");
    }

    void validateKeys(Keys keys) {
        require(keys != null, "Public keys are required");
        decode(keys.encryptionKey(), 32);
        publicSigningKey(keys.signingKey());
    }

    void validateEnvelope(Envelope envelope) {
        require(envelope != null && safeText(envelope.username(), 50), "Invalid recipient grant");
        decode(envelope.enc(), 32);
        decode(envelope.ciphertext(), 48);
        decode(envelope.signature(), 64);
        if (!envelope.legacy()) {
            require(safeText(envelope.issuer(), 50) && envelope.permissions() != null
                    && envelope.permissions().complete(), "Invalid signed grant permissions");
            require(envelope.delegatedBy() == null || safeText(envelope.delegatedBy(), 50),
                    "Invalid sharing delegation");
        }
    }

    void validateUid(String uid) {
        try {
            require(uid != null && UUID.fromString(uid).toString().equals(uid), "Invalid file ID");
        } catch (IllegalArgumentException failure) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid file ID");
        }
    }

    public static boolean isDigest(String value) {
        return value != null && value.length() == 64 && value.matches("[0-9a-f]{64}");
    }

    private boolean safeText(String value, int maxLength) {
        return value != null && !value.isBlank() && value.length() <= maxLength
                && StandardCharsets.UTF_8.newEncoder().canEncode(value)
                && value.chars().noneMatch(Character::isISOControl);
    }

    void verify(PublicKey publicKey, byte[] signed, String rawSignature) {
        byte[] signatureBytes = decode(rawSignature, 64);
        try {
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(publicKey);
            verifier.update(signed);
            if (verifier.verify(signatureBytes)) return;
        } catch (GeneralSecurityException failure) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Invalid owner signature", failure);
        }
        throw new ResponseStatusException(HttpStatus.CONFLICT, "Invalid owner signature");
    }

    String digest(byte[] signed, String signature) {
        MessageDigest digest = EncryptedMerkleIndex.sha256();
        digest.update(signed);
        return HexFormat.of().formatHex(digest.digest(decode(signature, 64)));
    }

    PublicKey publicSigningKey(String encoded) {
        byte[] raw = decode(encoded, 32);
        byte[] spki = Arrays.copyOf(ED25519_SPKI_PREFIX, ED25519_SPKI_PREFIX.length + raw.length);
        System.arraycopy(raw, 0, spki, ED25519_SPKI_PREFIX.length, raw.length);
        try {
            return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(spki));
        } catch (GeneralSecurityException failure) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid public signing key", failure);
        }
    }

    static String base64(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private byte[] decode(String value, int size) {
        int encodedLength = (size * 8 + 5) / 6;
        require(value != null && value.length() == encodedLength, "Invalid base64url field");
        try {
            byte[] bytes = Base64.getUrlDecoder().decode(value);
            require(bytes.length == size && base64(bytes).equals(value), "Invalid base64url field");
            return bytes;
        } catch (IllegalArgumentException failure) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid base64url field", failure);
        }
    }

    private void require(boolean valid, String message) {
        if (!valid) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
    }
}
