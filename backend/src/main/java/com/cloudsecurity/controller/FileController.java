package com.cloudsecurity.controller;

import com.cloudsecurity.dto.FileMetadataDto;
import com.cloudsecurity.dto.FileUploadResponse;
import com.cloudsecurity.exception.FileIntegrityException;
import com.cloudsecurity.model.AuditEvent.EventType;
import com.cloudsecurity.model.AuditEvent.Outcome;
import com.cloudsecurity.service.AuditService;
import com.cloudsecurity.service.FileStorageService;
import com.cloudsecurity.service.FileStorageService.FileAccessDeniedException;
import com.cloudsecurity.service.FileStorageService.FileAuditContext;
import com.cloudsecurity.service.FileStorageService.FileIntegrityResult;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.CacheControl;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.multipart.MaxUploadSizeExceededException;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/files")
public class FileController {

    private static final Logger LOG = LoggerFactory.getLogger(FileController.class);

    private final FileStorageService fileStorageService;
    private final AuditService auditService;

    public FileController(FileStorageService fileStorageService, AuditService auditService) {
        this.fileStorageService = fileStorageService;
        this.auditService = auditService;
    }

    /**
     * POST /api/files/upload
     * Upload a file — server encrypts it with AES-256-GCM and wraps the key.
     */
    @PostMapping("/upload")
    public ResponseEntity<FileUploadResponse> uploadFile(
            @RequestParam("file") MultipartFile file,
            Authentication auth) throws Exception {

        Long userId = (Long) auth.getPrincipal();
        try {
            if (file.getSize() > 50L * 1024 * 1024) {
                throw new MaxUploadSizeExceededException(50L * 1024 * 1024);
            }
            return ResponseEntity.ok(fileStorageService.uploadFile(file, userId));
        } catch (Exception failure) {
            recordFailure(EventType.FILE_UPLOADED, userId, null,
                    new FileAuditContext(userId, null, file.getOriginalFilename()), failure);
            throw failure;
        }
    }

    /**
     * GET /api/files/my-files
     * List all files owned by the authenticated user.
     */
    @GetMapping("/my-files")
    public ResponseEntity<List<FileMetadataDto>> getMyFiles(Authentication auth) {
        Long userId = (Long) auth.getPrincipal();
        return ResponseEntity.ok(fileStorageService.getMyFiles(userId));
    }

    /**
     * GET /api/files/shared-with-me
     * List all files shared with the authenticated user.
     */
    @GetMapping("/shared-with-me")
    public ResponseEntity<List<FileMetadataDto>> getSharedWithMe(Authentication auth) {
        Long userId = (Long) auth.getPrincipal();
        return ResponseEntity.ok(fileStorageService.getSharedWithMe(userId));
    }

    @GetMapping("/{fileId}/integrity")
    public ResponseEntity<FileIntegrityResult> verifyIntegrity(@PathVariable Long fileId, Authentication auth)
            throws Exception {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .body(fileStorageService.verifyIntegrity(fileId, (Long) auth.getPrincipal()));
    }

    /**
     * GET /api/files/download/{fileId}
     * Download an encrypted file + the user's encrypted AES key + IV.
     * The client will decrypt using their RSA private key → AES key → file.
     */
    @GetMapping("/download/{fileId}")
    public void downloadFile(@PathVariable Long fileId, Authentication auth,
                             HttpServletResponse response) throws Exception {
        sendDownload(fileId, (Long) auth.getPrincipal(), response, false);
    }

    @GetMapping("/download/{fileId}/content")
    public void downloadContent(@PathVariable Long fileId, Authentication auth,
                                HttpServletResponse response) throws Exception {
        sendDownload(fileId, (Long) auth.getPrincipal(), response, true);
    }

    private void sendDownload(Long fileId, Long userId, HttpServletResponse response, boolean plaintext)
            throws Exception {
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
        FileAuditContext context = null;
        try (FileStorageService.DownloadResult result = plaintext
                ? fileStorageService.downloadPlaintext(fileId, userId)
                : fileStorageService.downloadFile(fileId, userId)) {
            context = result.auditContext();
            auditService.record(EventType.FILE_DOWNLOADED, Outcome.AUTHORIZED, userId, context.ownerId(),
                    context.recipientId(), fileId, context.filename());
            fileStorageService.confirmDownloadAccess(fileId, userId, context, plaintext);
            String filename = attachmentFilename(context.filename());
            response.setHeader(HttpHeaders.CONTENT_DISPOSITION,
                    ContentDisposition.attachment().filename(filename, StandardCharsets.UTF_8).build().toString());
            response.setHeader("X-Content-Type-Options", "nosniff");
            response.setHeader("X-Integrity-Status", result.integrityStatus());
            if (plaintext) {
                response.setHeader(HttpHeaders.ACCESS_CONTROL_EXPOSE_HEADERS,
                        "Content-Disposition, X-Integrity-Status");
            } else {
                response.setHeader("X-Encrypted-AES-Key", result.encryptedAesKey());
                response.setHeader("X-IV", result.iv());
                response.setHeader("X-Original-Filename", filename);
                response.setHeader(HttpHeaders.ACCESS_CONTROL_EXPOSE_HEADERS,
                        "Content-Disposition, X-Encrypted-AES-Key, X-IV, X-Original-Filename, X-Integrity-Status");
            }
            response.setContentType(MediaType.APPLICATION_OCTET_STREAM_VALUE);
            response.setContentLengthLong(result.size());
            result.writeTo(response.getOutputStream());
            response.flushBuffer();
        } catch (Exception failure) {
            recordFailure(EventType.FILE_DOWNLOADED, userId, fileId, context, failure);
            if (response.isCommitted()) {
                LOG.debug("File delivery did not finish for file {}", fileId, failure);
                return;
            }
            if (response.getHeader(HttpHeaders.CONTENT_DISPOSITION) != null) {
                response.reset();
                response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
            }
            throw failure;
        }
        try {
            auditService.record(EventType.FILE_DOWNLOADED, Outcome.SUCCESS, userId, context.ownerId(),
                    context.recipientId(), fileId, context.filename());
        } catch (RuntimeException auditFailure) {
            LOG.warn("Could not record completed download for file {}", fileId, auditFailure);
        }
    }

    /**
     * DELETE /api/files/{fileId}
     * Delete a file (owner only).
     */
    @DeleteMapping("/{fileId}")
    public ResponseEntity<String> deleteFile(
            @PathVariable Long fileId,
            Authentication auth) throws Exception {

        Long userId = (Long) auth.getPrincipal();
        try {
            fileStorageService.deleteFile(fileId, userId);
            return ResponseEntity.ok("File deleted successfully");
        } catch (Exception failure) {
            recordFailure(EventType.FILE_DELETED, userId, fileId, null, failure);
            throw failure;
        }
    }

    @ExceptionHandler(FileAccessDeniedException.class)
    public ResponseEntity<Map<String, String>> handleFileAccessDenied(FileAccessDeniedException failure) {
        HttpStatus status = failure.isForbidden() ? HttpStatus.FORBIDDEN : HttpStatus.BAD_REQUEST;
        return ResponseEntity.status(status).body(Map.of("error", failure.getMessage()));
    }

    private void recordFailure(EventType type, Long userId, Long fileId, FileAuditContext knownContext,
                               Exception failure) {
        Outcome outcome = Outcome.FAILED;
        if (failure instanceof FileIntegrityException) {
            outcome = Outcome.INTEGRITY_FAILED;
        } else if (failure instanceof FileAccessDeniedException) {
            outcome = Outcome.DENIED;
        }
        try {
            FileAuditContext context = knownContext;
            if (context == null && fileId != null && outcome != Outcome.DENIED) {
                context = fileStorageService.getAuthorizedAuditContext(fileId, userId, type == EventType.FILE_DELETED);
            }
            auditService.record(type, outcome, userId, context == null ? null : context.ownerId(),
                    context == null ? null : context.recipientId(), fileId, context == null ? null : context.filename());
        } catch (RuntimeException auditFailure) {
            failure.addSuppressed(auditFailure);
            LOG.warn("Could not record failed file operation {} for file {}", type, fileId, auditFailure);
        }
    }

    private String attachmentFilename(String filename) {
        String path = filename.replace('\\', '/');
        String basename = path.substring(path.lastIndexOf('/') + 1).replaceAll("[\\p{Cc}\\p{Cf}]", "_").strip();
        return basename.isEmpty() || basename.equals(".") || basename.equals("..") ? "download" : basename;
    }
}
