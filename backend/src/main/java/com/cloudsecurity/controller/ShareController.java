package com.cloudsecurity.controller;

import com.cloudsecurity.dto.ShareRequest;
import com.cloudsecurity.exception.FileIntegrityException;
import com.cloudsecurity.model.AuditEvent.EventType;
import com.cloudsecurity.model.AuditEvent.Outcome;
import com.cloudsecurity.service.AuditService;
import com.cloudsecurity.service.ShareService;
import jakarta.validation.Valid;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/share")
public class ShareController {

    private final ShareService shareService;

    private final AuditService audit;

    public ShareController(ShareService shareService, AuditService audit) {
        this.shareService = shareService;
        this.audit = audit;
    }

    /**
     * POST /api/share
     * Share a file with a recipient. The server handles all crypto — zero effort for owner.
     */
    @PostMapping(produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Map<String, String>> shareFile(
            @Valid @RequestBody ShareRequest request,
            Authentication auth) throws Exception {

        Long userId = (Long) auth.getPrincipal();
        try {
            shareService.shareFile(request.getFileId(), userId, request.getRecipientUsername());
        } catch (Exception exception) {
            recordFailure(EventType.FILE_SHARED, userId, request.getFileId(), exception);
            throw exception;
        }
        return ResponseEntity.ok(Map.of("message", "File shared successfully with " + request.getRecipientUsername()));
    }

    /**
     * DELETE /api/share
     * Revoke a recipient's access to a file.
     */
    @DeleteMapping(produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<Map<String, String>> revokeAccess(
            @Valid @RequestBody ShareRequest request,
            Authentication auth) throws Exception {

        Long userId = (Long) auth.getPrincipal();
        try {
            shareService.revokeAccess(request.getFileId(), userId, request.getRecipientUsername());
        } catch (Exception exception) {
            recordFailure(EventType.ACCESS_REVOKED, userId, request.getFileId(), exception);
            throw exception;
        }
        return ResponseEntity.ok(Map.of("message", "Access revoked for " + request.getRecipientUsername()));
    }

    /**
     * GET /api/share/{fileId}/users
     * List all users a file is shared with.
     */
    @GetMapping("/{fileId}/users")
    public ResponseEntity<List<Map<String, Object>>> getSharedUsers(
            @PathVariable Long fileId,
            Authentication auth) throws Exception {

        Long userId = (Long) auth.getPrincipal();
        return ResponseEntity.ok(shareService.getSharedUsers(fileId, userId));
    }

    private void recordFailure(EventType type, Long actor, Long fileId, Exception exception) {
        Outcome outcome = Outcome.FAILED;
        if (exception instanceof FileIntegrityException) {
            outcome = Outcome.INTEGRITY_FAILED;
        } else if (exception instanceof AccessDeniedException || exception instanceof IllegalArgumentException) {
            outcome = Outcome.DENIED;
        }
        try {
            audit.record(type, outcome, actor, null, null, fileId, null);
        } catch (RuntimeException auditFailure) {
            exception.addSuppressed(auditFailure);
        }
    }
}
