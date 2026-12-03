package com.cloudsecurity.service;

import com.cloudsecurity.exception.FileIntegrityException;
import com.cloudsecurity.model.AuditEvent.EventType;
import com.cloudsecurity.model.AuditEvent.Outcome;
import com.cloudsecurity.model.EncryptedFile;
import com.cloudsecurity.model.FileKeyEntry;
import com.cloudsecurity.model.User;
import com.cloudsecurity.repository.EncryptedFileRepository;
import com.cloudsecurity.repository.FileKeyEntryRepository;
import com.cloudsecurity.repository.UserRepository;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import javax.crypto.SecretKey;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Manages file access grants and their audit records. */
@Service
public class ShareService {

    private final KeyManagementService keyManagementService;
    private final FileKeyEntryRepository keyEntryRepository;
    private final EncryptedFileRepository fileRepository;
    private final UserRepository userRepository;
    private final FileIntegrityService integrity;
    private final AuditService audit;

    public ShareService(KeyManagementService keyManagementService,
                        FileKeyEntryRepository keyEntryRepository,
                        EncryptedFileRepository fileRepository,
                        UserRepository userRepository, FileIntegrityService integrity, AuditService audit) {
        this.keyManagementService = keyManagementService;
        this.keyEntryRepository = keyEntryRepository;
        this.fileRepository = fileRepository;
        this.userRepository = userRepository;
        this.integrity = integrity;
        this.audit = audit;
    }

    @Transactional(rollbackFor = Exception.class)
    public void shareFile(Long fileId, Long ownerUserId, String recipientUsername) throws Exception {
        EncryptedFile file = requireOwnedFile(fileId, ownerUserId);
        User recipient = findRecipient(recipientUsername);
        if (recipient.getId().equals(ownerUserId)) {
            throw new IllegalArgumentException("Cannot share a file with yourself");
        }
        if (keyEntryRepository.findByFileIdAndUserIdAndKeyType(fileId, recipient.getId(),
                FileKeyEntry.KeyType.SHARED).isPresent()) {
            throw new IllegalArgumentException("File is already shared with this user");
        }

        FileKeyEntry serverKeyEntry = keyEntryRepository.findByFileIdAndUserIdAndKeyType(
                        fileId, ownerUserId, FileKeyEntry.KeyType.SERVER)
                .orElseThrow(FileIntegrityException::new);
        SecretKey aesKey = keyManagementService.unwrapServerKey(serverKeyEntry.getEncryptedAesKey());

        String recipientEncryptedKey = "";
        if (recipient.getRsaPublicKey() != null && !recipient.getRsaPublicKey().isBlank()) {
            recipientEncryptedKey = keyManagementService.wrapKeyForUser(aesKey, recipient.getRsaPublicKey());
        }
        keyEntryRepository.save(new FileKeyEntry(
                fileId, recipient.getId(), recipientEncryptedKey, FileKeyEntry.KeyType.SHARED));
        audit.record(EventType.FILE_SHARED, Outcome.SUCCESS, ownerUserId, ownerUserId, recipient.getId(),
                fileId, file.getOriginalFilename());
    }

    @Transactional(rollbackFor = Exception.class)
    public void revokeAccess(Long fileId, Long ownerUserId, String recipientUsername) throws Exception {
        EncryptedFile file = requireOwnedFile(fileId, ownerUserId);
        User recipient = findRecipient(recipientUsername);
        if (keyEntryRepository.findByFileIdAndUserIdAndKeyType(fileId, recipient.getId(),
                FileKeyEntry.KeyType.SHARED).isPresent()) {
            keyEntryRepository.deleteByFileIdAndUserIdAndKeyType(fileId, recipient.getId(), FileKeyEntry.KeyType.SHARED);
            audit.record(EventType.ACCESS_REVOKED, Outcome.SUCCESS, ownerUserId, ownerUserId, recipient.getId(),
                    fileId, file.getOriginalFilename());
        }
    }

    public List<Map<String, Object>> getSharedUsers(Long fileId, Long ownerUserId) throws Exception {
        requireOwnedFile(fileId, ownerUserId);
        List<FileKeyEntry> entries = keyEntryRepository.findByFileId(fileId);
        List<Map<String, Object>> sharedUsers = new ArrayList<>();

        for (FileKeyEntry entry : entries) {
            if (entry.getKeyType() == FileKeyEntry.KeyType.SHARED) {
                userRepository.findById(entry.getUserId()).ifPresent(user -> {
                    Map<String, Object> userInfo = new HashMap<>();
                    userInfo.put("userId", user.getId());
                    userInfo.put("username", user.getUsername());
                    userInfo.put("email", user.getEmail());
                    sharedUsers.add(userInfo);
                });
            }
        }

        return sharedUsers;
    }

    private EncryptedFile requireOwnedFile(Long fileId, Long ownerUserId) throws Exception {
        EncryptedFile file = fileRepository.findById(fileId)
                .filter(candidate -> candidate.getOwnerId().equals(ownerUserId))
                .orElseThrow(() -> new AccessDeniedException("Only the file owner may manage access"));
        integrity.authenticatedMetadata(file);
        return file;
    }

    private User findRecipient(String username) {
        return userRepository.findByUsername(username)
                .orElseThrow(() -> new IllegalArgumentException("Recipient user not found"));
    }
}
