package com.cloudsecurity.controller;

import com.cloudsecurity.dto.AuthRequest;
import com.cloudsecurity.dto.AuthResponse;
import com.cloudsecurity.model.AuditEvent.EventType;
import com.cloudsecurity.model.AuditEvent.Outcome;
import com.cloudsecurity.service.AuditService;
import com.cloudsecurity.service.AuthService;
import jakarta.validation.Valid;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthService authService;

    private final AuditService audit;

    public AuthController(AuthService authService, AuditService audit) {
        this.authService = authService;
        this.audit = audit;
    }

    /**
     * POST /api/auth/register
     * Register a new user.
     */
    @PostMapping("/register")
    public ResponseEntity<AuthResponse> register(@Valid @RequestBody AuthRequest request) {
        try {
            return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(authService.register(request));
        } catch (RuntimeException exception) {
            logFailure(EventType.ACCOUNT_CREATED, Outcome.FAILED, exception);
            throw exception;
        }
    }

    /**
     * POST /api/auth/login
     * Authenticate user and return JWT token.
     */
    @PostMapping("/login")
    public ResponseEntity<AuthResponse> login(@Valid @RequestBody AuthRequest request) {
        try {
            return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(authService.login(request));
        } catch (BadCredentialsException denied) {
            logFailure(EventType.SIGN_IN, Outcome.DENIED, denied);
            throw denied;
        } catch (RuntimeException failed) {
            logFailure(EventType.SIGN_IN, Outcome.FAILED, failed);
            throw failed;
        }
    }

    private void logFailure(EventType event, Outcome outcome, Exception original) {
        try {
            audit.record(event, outcome, null, null, null, null, null);
        } catch (RuntimeException auditFailure) {
            original.addSuppressed(auditFailure);
        }
    }
}
