package com.cloudsecurity.service;

import com.cloudsecurity.config.ServerKeyConfig;
import com.cloudsecurity.exception.FileIntegrityException;
import com.cloudsecurity.model.EncryptedFile;
import com.cloudsecurity.model.MerkleMetadata;
import org.springframework.stereotype.Service;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.Signature;
import java.security.SignatureException;
import java.util.regex.Pattern;

@Service
class FileIntegrityService {

    static final int VERSION = 1;
    static final String STORAGE_PREFIX = "merkle-";

    private static final String SIGNATURE_ALGORITHM = "SHA256withRSA";
    private static final Pattern STORAGE_ID = Pattern.compile(
            "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    private static final Pattern ROOT_HASH = Pattern.compile("[0-9a-f]{64}");

    private final ServerKeyConfig serverKeys;

    FileIntegrityService(ServerKeyConfig serverKeys) {
        this.serverKeys = serverKeys;
    }

    Path signAndStoreReceipt(EncryptedFile file) throws IOException, GeneralSecurityException {
        Signature signer = Signature.getInstance(SIGNATURE_ALGORITHM);
        signer.initSign(serverKeys.getServerPrivateKey());
        signer.update(descriptor(file));
        byte[] signature = signer.sign();

        Path receipt = receiptPath(file.getId());
        Files.createDirectories(receipt.getParent());
        Path staging = Files.createTempFile(receipt.getParent(), "receipt-", ".tmp");
        try {
            Files.write(staging, signature);
            return Files.move(staging, receipt);
        } catch (IOException | RuntimeException exception) {
            try {
                Files.deleteIfExists(staging);
            } catch (IOException cleanupFailure) {
                exception.addSuppressed(cleanupFailure);
            }
            throw exception;
        }
    }

    MerkleMetadata authenticatedMetadata(EncryptedFile file) throws IOException, GeneralSecurityException {
        MerkleMetadata metadata = file.getMerkleMetadata();
        byte[] signature;
        try {
            signature = Files.readAllBytes(receiptPath(file.getId()));
        } catch (NoSuchFileException missingReceipt) {
            if (metadata == null && STORAGE_ID.matcher(file.getStoredFilename()).matches()) {
                return null;
            }
            throw new FileIntegrityException(missingReceipt);
        }

        String storedFilename = file.getStoredFilename();
        if (!storedFilename.startsWith(STORAGE_PREFIX)
                || !isStorageLocator(storedFilename)
                || !supported(metadata)) {
            throw new FileIntegrityException();
        }

        Signature verifier = Signature.getInstance(SIGNATURE_ALGORITHM);
        verifier.initVerify(serverKeys.getServerPublicKey());
        verifier.update(descriptor(file));
        try {
            if (!verifier.verify(signature)) {
                throw new FileIntegrityException();
            }
        } catch (SignatureException malformedSignature) {
            throw new FileIntegrityException(malformedSignature);
        }
        return metadata;
    }

    static boolean isStorageLocator(String locator) {
        String id = locator.startsWith(STORAGE_PREFIX) ? locator.substring(STORAGE_PREFIX.length()) : locator;
        return STORAGE_ID.matcher(id).matches();
    }

    private boolean supported(MerkleMetadata metadata) {
        return metadata != null
                && Integer.valueOf(VERSION).equals(metadata.version())
                && MerkleTree.HASH_ALGORITHM.equals(metadata.algorithm())
                && metadata.chunkSize() != null
                && metadata.chunkSize() > 0
                && metadata.chunkSize() <= MerkleTree.MAX_CHUNK_SIZE
                && metadata.chunkCount() != null
                && metadata.chunkCount() >= 0
                && metadata.root() != null
                && ROOT_HASH.matcher(metadata.root()).matches();
    }

    private Path receiptPath(Long fileId) {
        return serverKeys.getKeyDirectory().resolve("merkle-receipts").resolve(fileId + ".sig");
    }

    private byte[] descriptor(EncryptedFile file) throws IOException {
        MerkleMetadata metadata = file.getMerkleMetadata();
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (DataOutputStream fields = new DataOutputStream(buffer)) {
            fields.writeUTF("CloudVault Merkle receipt");
            fields.writeInt(metadata.version());
            fields.writeLong(file.getId());
            fields.writeLong(file.getOwnerId());
            fields.writeUTF(file.getStoredFilename());
            fields.writeUTF(file.getOriginalFilename());
            fields.writeLong(file.getFileSize());
            fields.writeUTF(file.getContentType());
            fields.writeUTF(file.getIv());
            fields.writeUTF(metadata.algorithm());
            fields.writeInt(metadata.chunkSize());
            fields.writeLong(metadata.chunkCount());
            fields.writeUTF(metadata.root());
        }
        return buffer.toByteArray();
    }
}
