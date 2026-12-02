package com.cloudsecurity.service;

import com.cloudsecurity.dto.FileMetadataDto;
import com.cloudsecurity.dto.FileUploadResponse;
import com.cloudsecurity.exception.FileIntegrityException;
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
import java.util.ArrayList;
import java.util.List;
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
    private final EncryptedFileRepository fileRepository;
    private final FileKeyEntryRepository keyEntryRepository;
    private final UserRepository userRepository;

    public FileStorageService(CryptoService cryptoService,
                              KeyManagementService keyManagementService,
                              EncryptedFileRepository fileRepository,
                              FileKeyEntryRepository keyEntryRepository,
                              UserRepository userRepository,
                              FileIntegrityService integrityService,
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
        this.uploadDir = Paths.get(uploadDir);
        this.chunkSize = chunkSize;
    }

    @Transactional(rollbackFor = Exception.class)
    public FileUploadResponse uploadFile(MultipartFile file, Long userId) throws Exception {
        User owner = userRepository.findById(userId)
                .orElseThrow(() -> new RuntimeException("User not found"));
        SecretKey aesKey = cryptoService.generateAESKey();
        String ownerEncryptedKey = keyManagementService.wrapKeyForUser(aesKey, owner.getRsaPublicKey());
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

        keyEntryRepository.save(new FileKeyEntry(fileId, userId, ownerEncryptedKey, FileKeyEntry.KeyType.OWNER));
        keyEntryRepository.save(new FileKeyEntry(fileId, userId, serverEncryptedKey, FileKeyEntry.KeyType.SERVER));
        deleteOnRollback(integrityService.signAndStoreReceipt(encryptedFile));

        return new FileUploadResponse(fileId, file.getOriginalFilename(), plaintextSize, ownerEncryptedKey,
                ivBase64, "File uploaded and encrypted successfully");
    }

    public DownloadResult downloadFile(Long fileId, Long userId) throws Exception {
        EncryptedFile file = fileRepository.findById(fileId)
                .orElseThrow(() -> new RuntimeException("File not found"));
        FileKeyEntry.KeyType keyType = file.getOwnerId().equals(userId)
                ? FileKeyEntry.KeyType.OWNER : FileKeyEntry.KeyType.SHARED;
        FileKeyEntry keyEntry = keyEntryRepository.findByFileIdAndUserIdAndKeyType(fileId, userId, keyType)
                .orElseThrow(() -> new RuntimeException("Access denied: no key found for this user"));

        MerkleMetadata metadata = integrityService.authenticatedMetadata(file);
        long plaintextSize = file.getFileSize();
        if (plaintextSize < 0 || plaintextSize > Long.MAX_VALUE - CryptoService.GCM_TAG_BYTES) {
            throw new FileIntegrityException();
        }
        long expectedSize = plaintextSize + CryptoService.GCM_TAG_BYTES;
        Path filePath = uploadDir.resolve(file.getStoredFilename());

        // Keep the verified bytes on a single private handle until the response has finished.
        Path temporary = Files.createTempFile("cloudvault-download-", ".tmp");
        SeekableByteChannel snapshot = null;
        try {
            snapshot = Files.newByteChannel(temporary, StandardOpenOption.READ, StandardOpenOption.WRITE,
                    StandardOpenOption.DELETE_ON_CLOSE);
            copyVerifiedCiphertext(filePath, expectedSize, metadata, snapshot);
            snapshot.position(0);
            return new DownloadResult(snapshot, expectedSize, file.getOriginalFilename(),
                    keyEntry.getEncryptedAesKey(), file.getIv(), metadata == null ? "legacy-unverified" : "verified");
        } catch (IOException | RuntimeException exception) {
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

    private void copyVerifiedCiphertext(Path path, long expectedSize, MerkleMetadata metadata,
                                        SeekableByteChannel snapshot) throws IOException {
        // Check length before reading and then check again against the exact bytes copied.
        try (SeekableByteChannel stored = Files.newByteChannel(path, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            if (stored.size() != expectedSize) {
                throw new FileIntegrityException();
            }
            InputStream ciphertext = Channels.newInputStream(stored);
            OutputStream copy = Channels.newOutputStream(snapshot);
            if (metadata == null) {
                if (ciphertext.transferTo(copy) != expectedSize) {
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
    public void deleteFile(Long fileId, Long userId) throws IOException {
        EncryptedFile encFile = fileRepository.findById(fileId)
                .orElseThrow(() -> new RuntimeException("File not found"));

        if (!encFile.getOwnerId().equals(userId)) {
            throw new RuntimeException("Only the file owner can delete this file");
        }

        // Owners can still delete a file that fails verification.
        String storedFilename = encFile.getStoredFilename();
        if (!FileIntegrityService.isStorageLocator(storedFilename)) {
            throw new FileIntegrityException();
        }
        Path filePath = uploadDir.resolve(storedFilename);
        Files.deleteIfExists(filePath);

        // Delete all key entries
        keyEntryRepository.deleteByFileId(fileId);

        // Delete file metadata
        fileRepository.deleteById(fileId);
    }

    public record DownloadResult(SeekableByteChannel snapshot, long encryptedSize, String filename,
                                 String encryptedAesKey, String iv, String integrityStatus) implements AutoCloseable {

        public void writeTo(OutputStream output) throws IOException {
            Channels.newInputStream(snapshot).transferTo(output);
        }

        @Override
        public void close() throws IOException {
            snapshot.close();
        }
    }
}
