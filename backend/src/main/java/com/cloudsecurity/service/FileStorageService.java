package com.cloudsecurity.service;

import com.cloudsecurity.dto.FileMetadataDto;
import com.cloudsecurity.dto.FileUploadResponse;
import com.cloudsecurity.exception.FileIntegrityException;
import com.cloudsecurity.model.AuditEvent.EventType;
import com.cloudsecurity.model.AuditEvent.Outcome;
import com.cloudsecurity.model.EncryptedFile;
import com.cloudsecurity.model.FileKeyEntry;
import com.cloudsecurity.model.MerkleMetadata;
import com.cloudsecurity.model.User;
import com.cloudsecurity.repository.EncryptedFileRepository;
import com.cloudsecurity.repository.FileKeyEntryRepository;
import com.cloudsecurity.repository.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.util.StringUtils;
import org.springframework.web.multipart.MultipartFile;

import javax.crypto.SecretKey;
import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.channels.Channels;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Handles encrypted file storage and verifies new ciphertext before serving it. */
@Service
public class FileStorageService {

    private static final Logger LOG = LoggerFactory.getLogger(FileStorageService.class);

    private final Path uploadDir;
    private final int chunkSize;
    private final FileIntegrityService integrityService;
    private final CryptoService cryptoService;
    private final KeyManagementService keyManagementService;
    private final AuditService auditService;
    private final EncryptedFileRepository fileRepository;
    private final FileKeyEntryRepository keyEntryRepository;
    private final UserRepository userRepository;

    public FileStorageService(CryptoService cryptoService,
                              KeyManagementService keyManagementService,
                              EncryptedFileRepository fileRepository,
                              FileKeyEntryRepository keyEntryRepository,
                              UserRepository userRepository,
                              FileIntegrityService integrityService,
                              AuditService auditService,
                              @Value("${file.upload-dir}") String uploadDir,
                              @Value("${file.integrity.chunk-size}") int chunkSize) {
        if (chunkSize < 1 || chunkSize > MerkleTree.MAX_CHUNK_SIZE) {
            throw new IllegalArgumentException("file.integrity.chunk-size must be between 1 and 16777216 bytes");
        }
        this.cryptoService = cryptoService;
        this.keyManagementService = keyManagementService;
        this.fileRepository = fileRepository;
        this.keyEntryRepository = keyEntryRepository;
        this.userRepository = userRepository;
        this.integrityService = integrityService;
        this.auditService = auditService;
        this.uploadDir = Paths.get(uploadDir);
        this.chunkSize = chunkSize;
    }

    @Transactional(rollbackFor = Exception.class)
    public FileUploadResponse uploadFile(MultipartFile file, Long userId) throws Exception {
        User owner = userRepository.findById(userId)
                .orElseThrow(() -> new RuntimeException("User not found"));
        SecretKey aesKey = cryptoService.generateAESKey();
        String ownerEncryptedKey = StringUtils.hasText(owner.getRsaPublicKey())
                ? keyManagementService.wrapKeyForUser(aesKey, owner.getRsaPublicKey()) : null;
        String serverEncryptedKey = keyManagementService.wrapKeyForServer(aesKey);
        byte[] iv = cryptoService.generateIV();

        String storedFilename = FileIntegrityService.STORAGE_PREFIX + UUID.randomUUID();
        Files.createDirectories(uploadDir);
        Path filePath = uploadDir.resolve(storedFilename);
        MerkleTree.Result tree;
        try (OutputStream stored = Files.newOutputStream(filePath, StandardOpenOption.CREATE_NEW)) {
            deleteOnRollback(filePath);
            try (InputStream plaintext = new BufferedInputStream(file.getInputStream());
                 InputStream ciphertext = cryptoService.encryptFileAES(plaintext, aesKey, iv)) {
                tree = MerkleTree.copyAndHash(ciphertext, stored, chunkSize);
            }
        }

        long plaintextSize = tree.byteCount() - CryptoService.GCM_TAG_BYTES;
        if (plaintextSize < 0 || plaintextSize != file.getSize()) {
            throw new IOException("Upload size changed while reading the file");
        }
        String ivBase64 = cryptoService.encodeIV(iv);
        EncryptedFile encryptedFile = new EncryptedFile(
                file.getOriginalFilename(),
                storedFilename,
                plaintextSize,
                file.getContentType() != null ? file.getContentType() : "application/octet-stream",
                ivBase64,
                userId
        );
        encryptedFile.setMerkleMetadata(new MerkleMetadata(FileIntegrityService.VERSION,
                MerkleTree.HASH_ALGORITHM, chunkSize, tree.chunkCount(), tree.root()));
        encryptedFile = fileRepository.save(encryptedFile);
        Long fileId = encryptedFile.getId();

        if (ownerEncryptedKey != null) {
            keyEntryRepository.save(new FileKeyEntry(fileId, userId, ownerEncryptedKey, FileKeyEntry.KeyType.OWNER));
        }
        keyEntryRepository.save(new FileKeyEntry(fileId, userId, serverEncryptedKey, FileKeyEntry.KeyType.SERVER));
        deleteOnRollback(integrityService.signAndStoreReceipt(encryptedFile));
        auditService.record(EventType.FILE_UPLOADED, Outcome.SUCCESS, userId, userId, null, fileId,
                encryptedFile.getOriginalFilename());

        return new FileUploadResponse(fileId, file.getOriginalFilename(), plaintextSize, ownerEncryptedKey,
                ivBase64, "File uploaded and encrypted successfully");
    }

    public DownloadResult downloadFile(Long fileId, Long userId) throws Exception {
        return prepareDownload(fileId, userId, false);
    }

    public DownloadResult downloadPlaintext(Long fileId, Long userId) throws Exception {
        return prepareDownload(fileId, userId, true);
    }

    public FileIntegrityResult verifyIntegrity(Long fileId, Long userId) throws IOException, GeneralSecurityException {
        EncryptedFile file = fileRepository.findById(fileId)
                .orElseThrow(() -> new FileAccessDeniedException(true, "Access denied"));
        boolean owner = file.getOwnerId().equals(userId);
        FileAuditContext context = new FileAuditContext(file.getOwnerId(), owner ? null : userId,
                file.getOriginalFilename());
        confirmDownloadAccess(fileId, userId, context, true);
        MerkleMetadata metadata = integrityService.authenticatedMetadata(file);
        copyVerifiedCiphertext(uploadDir.resolve(file.getStoredFilename()), expectedCiphertextSize(file), metadata,
                OutputStream.nullOutputStream());
        confirmDownloadAccess(fileId, userId, context, true);
        return metadata == null
                ? new FileIntegrityResult("legacy-unverified", null, null)
                : new FileIntegrityResult("verified", metadata.root(), metadata.chunkCount());
    }

    private DownloadResult prepareDownload(Long fileId, Long userId, boolean plaintext) throws Exception {
        EncryptedFile file = fileRepository.findById(fileId)
                .orElseThrow(() -> new FileAccessDeniedException(plaintext, plaintext ? "Access denied" : "File not found"));
        boolean owner = file.getOwnerId().equals(userId);
        FileKeyEntry keyEntry = null;
        if (!owner || !plaintext) {
            FileKeyEntry.KeyType keyType = owner ? FileKeyEntry.KeyType.OWNER : FileKeyEntry.KeyType.SHARED;
            keyEntry = keyEntryRepository.findByFileIdAndUserIdAndKeyType(fileId, userId, keyType)
                    .orElseThrow(() -> new FileAccessDeniedException(plaintext,
                            plaintext ? "Access denied" : "Access denied: no key found for this user"));
        }
        if (!plaintext && !StringUtils.hasText(keyEntry.getEncryptedAesKey())) {
            throw new FileAccessDeniedException(false, "No client decryption key is available for this file");
        }

        MerkleMetadata metadata = integrityService.authenticatedMetadata(file);
        long plaintextSize = file.getFileSize();
        long expectedSize = expectedCiphertextSize(file);
        Path filePath = uploadDir.resolve(file.getStoredFilename());

        // Keep the verified bytes on a single private handle until the response has finished.
        Path temporary = Files.createTempFile("cloudvault-download-", ".tmp");
        SeekableByteChannel snapshot = null;
        try {
            snapshot = Files.newByteChannel(temporary, StandardOpenOption.READ, StandardOpenOption.WRITE,
                    StandardOpenOption.DELETE_ON_CLOSE);
            copyVerifiedCiphertext(filePath, expectedSize, metadata, Channels.newOutputStream(snapshot));
            snapshot.position(0);
            SeekableByteChannel verifiedSnapshot = snapshot;
            String integrityStatus = metadata == null ? "legacy-unverified" : "verified";
            FileAuditContext auditContext = new FileAuditContext(file.getOwnerId(), owner ? null : userId,
                    file.getOriginalFilename());
            if (plaintext) {
                FileKeyEntry serverKey = keyEntryRepository
                        .findByFileIdAndUserIdAndKeyType(fileId, file.getOwnerId(), FileKeyEntry.KeyType.SERVER)
                        .orElseThrow(FileIntegrityException::new);
                SecretKey aesKey;
                byte[] iv;
                try {
                    aesKey = unwrapDownloadKey(serverKey);
                    iv = cryptoService.decodeIV(file.getIv());
                    // Authenticate the entire GCM stream before returning any plaintext or attachment headers.
                    cryptoService.decryptFileAES(Channels.newInputStream(snapshot), OutputStream.nullOutputStream(),
                            aesKey, iv);
                } catch (GeneralSecurityException | IllegalArgumentException failure) {
                    throw new FileIntegrityException(failure);
                }
                snapshot.position(0);
                return new DownloadResult(snapshot, plaintextSize, null, null, integrityStatus, auditContext,
                        output -> cryptoService.decryptFileAES(Channels.newInputStream(verifiedSnapshot), output,
                                aesKey, iv));
            }
            return new DownloadResult(snapshot, expectedSize, keyEntry.getEncryptedAesKey(), file.getIv(),
                    integrityStatus, auditContext, output -> Channels.newInputStream(verifiedSnapshot).transferTo(output));
        } catch (Exception exception) {
            try {
                if (snapshot != null) {
                    snapshot.close();
                }
                Files.deleteIfExists(temporary);
            } catch (IOException cleanupFailure) {
                exception.addSuppressed(cleanupFailure);
            }
            throw exception;
        }
    }

    private long expectedCiphertextSize(EncryptedFile file) {
        long plaintextSize = file.getFileSize();
        if (plaintextSize < 0 || plaintextSize > Long.MAX_VALUE - CryptoService.GCM_TAG_BYTES) {
            throw new FileIntegrityException();
        }
        return plaintextSize + CryptoService.GCM_TAG_BYTES;
    }

    private SecretKey unwrapDownloadKey(FileKeyEntry serverKey) {
        try {
            return keyManagementService.unwrapServerKey(serverKey.getEncryptedAesKey());
        } catch (Exception failure) {
            throw new FileIntegrityException(failure);
        }
    }

    private void copyVerifiedCiphertext(Path path, long expectedSize, MerkleMetadata metadata,
                                        OutputStream copy) throws IOException {
        // Check length before reading and then check again against the exact bytes copied.
        try (SeekableByteChannel stored = Files.newByteChannel(path, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            if (stored.size() != expectedSize) {
                throw new FileIntegrityException();
            }
            InputStream ciphertext = Channels.newInputStream(stored);
            if (metadata == null) {
                byte[] buffer = new byte[64 * 1024];
                long remaining = expectedSize;
                while (remaining > 0) {
                    int size = ciphertext.readNBytes(buffer, 0, (int) Math.min(buffer.length, remaining));
                    if (size == 0) {
                        throw new FileIntegrityException();
                    }
                    copy.write(buffer, 0, size);
                    remaining -= size;
                }
                if (ciphertext.read() != -1) {
                    throw new FileIntegrityException();
                }
                return;
            }
            MerkleTree.Result tree = MerkleTree.copyAndHash(ciphertext, copy, metadata.chunkSize(), expectedSize);
            if (tree.byteCount() != expectedSize || tree.chunkCount() != metadata.chunkCount()
                    || !tree.root().equals(metadata.root())) {
                throw new FileIntegrityException();
            }
        } catch (NoSuchFileException missingCiphertext) {
            throw new FileIntegrityException(missingCiphertext);
        }
    }

    public void confirmDownloadAccess(Long fileId, Long userId, FileAuditContext context, boolean plaintext) {
        if (!fileRepository.existsByIdAndOwnerId(fileId, context.ownerId())
                || (context.recipientId() != null && !keyEntryRepository.existsByFileIdAndUserIdAndKeyType(
                        fileId, userId, FileKeyEntry.KeyType.SHARED))) {
            throw new FileAccessDeniedException(plaintext, "Access denied");
        }
    }

    public FileAuditContext getAuthorizedAuditContext(Long fileId, Long userId, boolean ownerOnly) {
        EncryptedFile file = fileRepository.findById(fileId).orElse(null);
        if (file == null) {
            return null;
        }
        if (file.getOwnerId().equals(userId)) {
            return new FileAuditContext(userId, null, file.getOriginalFilename());
        }
        if (!ownerOnly && keyEntryRepository
                .findByFileIdAndUserIdAndKeyType(fileId, userId, FileKeyEntry.KeyType.SHARED).isPresent()) {
            return new FileAuditContext(file.getOwnerId(), userId, file.getOriginalFilename());
        }
        return null;
    }

    private void deleteOnRollback(Path path) {
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
            @Override
            public void afterCompletion(int status) {
                if (status == STATUS_ROLLED_BACK) {
                    try {
                        Files.deleteIfExists(path);
                    } catch (IOException failure) {
                        LOG.warn("Could not remove file after upload rollback: {}", path, failure);
                    }
                }
            }
        });
    }

    /**
     * List files owned by a user.
     */
    public List<FileMetadataDto> getMyFiles(Long userId) {
        User owner = userRepository.findById(userId)
                .orElseThrow(() -> new RuntimeException("User not found"));

        List<EncryptedFile> files = fileRepository.findByOwnerIdOrderByUploadedAtDesc(userId);
        if (files.isEmpty()) {
            return List.of();
        }
        Map<Long, Long> shareCounts = new HashMap<>();
        List<Long> fileIds = files.stream().map(EncryptedFile::getId).toList();
        for (FileKeyEntryRepository.FileShareCount count :
                keyEntryRepository.getShareCounts(fileIds, FileKeyEntry.KeyType.SHARED)) {
            shareCounts.put(count.getFileId(), count.getSharedCount());
        }
        List<FileMetadataDto> result = new ArrayList<>();

        for (EncryptedFile file : files) {
            FileMetadataDto dto = new FileMetadataDto();
            dto.setFileId(file.getId());
            dto.setOriginalFilename(file.getOriginalFilename());
            dto.setFileSize(file.getFileSize());
            dto.setContentType(file.getContentType());
            dto.setOwnerUsername(owner.getUsername());
            dto.setUploadedAt(file.getUploadedAt());
            dto.setOwner(true);
            dto.setSharedCount(shareCounts.getOrDefault(file.getId(), 0L));
            dto.setIv(file.getIv());

            // Get owner's encrypted AES key
            keyEntryRepository.findByFileIdAndUserIdAndKeyType(file.getId(), userId, FileKeyEntry.KeyType.OWNER)
                    .ifPresent(entry -> dto.setEncryptedAesKey(entry.getEncryptedAesKey()));

            result.add(dto);
        }
        return result;
    }

    /**
     * List files shared with a user.
     */
    public List<FileMetadataDto> getSharedWithMe(Long userId) {
        List<FileKeyEntry> sharedEntries = keyEntryRepository.findByUserIdAndKeyType(userId, FileKeyEntry.KeyType.SHARED);
        List<FileMetadataDto> result = new ArrayList<>();

        for (FileKeyEntry entry : sharedEntries) {
            fileRepository.findById(entry.getFileId()).ifPresent(file -> {
                FileMetadataDto dto = new FileMetadataDto();
                dto.setFileId(file.getId());
                dto.setOriginalFilename(file.getOriginalFilename());
                dto.setFileSize(file.getFileSize());
                dto.setContentType(file.getContentType());
                dto.setUploadedAt(file.getUploadedAt());
                dto.setOwner(false);
                dto.setEncryptedAesKey(entry.getEncryptedAesKey());
                dto.setIv(file.getIv());

                // Get owner's username
                userRepository.findById(file.getOwnerId())
                        .ifPresent(owner -> dto.setOwnerUsername(owner.getUsername()));

                result.add(dto);
            });
        }
        return result;
    }

    /**
     * Delete a file (owner only).
     */
    @Transactional
    public void deleteFile(Long fileId, Long userId) throws Exception {
        EncryptedFile encFile = fileRepository.findById(fileId)
                .orElseThrow(() -> new FileAccessDeniedException(false, "File not found"));

        if (!encFile.getOwnerId().equals(userId)) {
            throw new FileAccessDeniedException(false, "Only the file owner can delete this file");
        }

        // Authenticate the locator before deleting it. Ciphertext damage alone does not prevent deletion.
        integrityService.authenticatedMetadata(encFile);
        Path filePath = uploadDir.resolve(encFile.getStoredFilename());

        // Delete all key entries
        keyEntryRepository.deleteByFileId(fileId);

        // Delete file metadata
        fileRepository.deleteById(fileId);
        auditService.record(EventType.FILE_DELETED, Outcome.SUCCESS, userId, userId, null, fileId,
                encFile.getOriginalFilename());
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
            @Override
            public void afterCommit() {
                try {
                    Files.deleteIfExists(filePath);
                } catch (IOException failure) {
                    LOG.warn("Could not remove ciphertext for deleted file {}", fileId, failure);
                }
            }
        });
    }

    public record FileAuditContext(Long ownerId, Long recipientId, String filename) {}

    public record FileIntegrityResult(String status, String root, Long chunkCount) {}

    public record DownloadResult(SeekableByteChannel snapshot, long size, String encryptedAesKey, String iv,
                                 String integrityStatus, FileAuditContext auditContext, DownloadBody body)
            implements AutoCloseable {

        public void writeTo(OutputStream output) throws IOException, GeneralSecurityException {
            body.write(output);
        }

        @Override
        public void close() throws IOException {
            snapshot.close();
        }
    }

    @FunctionalInterface
    private interface DownloadBody {
        void write(OutputStream output) throws IOException, GeneralSecurityException;
    }

    public static class FileAccessDeniedException extends RuntimeException {
        private final boolean forbidden;

        private FileAccessDeniedException(boolean forbidden, String message) {
            super(message);
            this.forbidden = forbidden;
        }

        public boolean isForbidden() {
            return forbidden;
        }
    }
}
