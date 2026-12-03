package com.cloudsecurity.controller;

import com.cloudsecurity.dto.AuthRequest;
import com.cloudsecurity.dto.AuthResponse;
import com.cloudsecurity.model.AuditEvent.EventType;
import com.cloudsecurity.model.AuditEvent.Outcome;
import com.cloudsecurity.security.BrowserSession;
import com.cloudsecurity.security.CredentialAttempts;
import com.cloudsecurity.service.AuditService;
import com.cloudsecurity.service.AuthService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthService authService;

    private final AuditService audit;
    private final BrowserSession browserSession;
    private final CredentialAttempts attempts;

    public AuthController(AuthService authService, AuditService audit, BrowserSession browserSession,
                          CredentialAttempts attempts) {
        this.authService = authService;
        this.audit = audit;
        this.browserSession = browserSession;
        this.attempts = attempts;
    }

    /**
     * POST /api/auth/register
     * Register a new user.
     */
    @PostMapping("/register")
    public ResponseEntity<AuthResponse> register(@Valid @RequestBody AuthRequest input, HttpServletRequest request) {
        return authenticate(input, request, null, true, true);
    }

    /**
     * POST /api/auth/login
     * Authenticate user and return JWT token.
     */
    @PostMapping("/login")
    public ResponseEntity<AuthResponse> login(@Valid @RequestBody AuthRequest input, HttpServletRequest request) {
        return authenticate(input, request, null, true, false);
    }

    @PostMapping("/session/register")
    public ResponseEntity<AuthResponse> registerBrowser(@Valid @RequestBody AuthRequest input, HttpServletRequest request,
                                                        HttpServletResponse response) {
        return authenticate(input, request, response, false, true);
    }

    @PostMapping("/session/login")
    public ResponseEntity<AuthResponse> loginBrowser(@Valid @RequestBody AuthRequest input, HttpServletRequest request,
                                                     HttpServletResponse response) {
        return authenticate(input, request, response, false, false);
    }

    @GetMapping("/session")
    public ResponseEntity<AuthResponse> profile(Authentication authentication) {
        return noStore(authService.profile((Long) authentication.getPrincipal()));
    }

    @GetMapping("/csrf")
    public ResponseEntity<CsrfChallenge> csrf(CsrfToken csrf) {
        return noStore(new CsrfChallenge(csrf.getHeaderName(), csrf.getToken()));
    }

    @PostMapping("/session/logout")
    public ResponseEntity<Void> logout(HttpServletRequest request, HttpServletResponse response) {
        browserSession.end(request, response);
        return ResponseEntity.noContent().cacheControl(CacheControl.noStore()).build();
    }

    @PostMapping("/session/verify-password")
    public ResponseEntity<Void> verifyPassword(@Valid @RequestBody PasswordConfirmation input, Authentication authentication,
                                               HttpServletRequest request) {
        long userId = (Long) authentication.getPrincipal();
        String username = authService.profile(userId).getUsername();
        attempts.run(request.getRemoteAddr(), username, () -> {
            authService.verifyPassword(userId, input.password());
            return null;
        });
        return ResponseEntity.noContent().cacheControl(CacheControl.noStore()).build();
    }

    private ResponseEntity<AuthResponse> authenticate(AuthRequest input, HttpServletRequest request,
                                                      HttpServletResponse response, boolean bearer, boolean registering) {
        EventType event = registering ? EventType.ACCOUNT_CREATED : EventType.SIGN_IN;
        try {
            AuthResponse result = attempts.run(request.getRemoteAddr(), input.getUsername(),
                    () -> registering ? authService.register(input, bearer) : authService.login(input, bearer));
            if (!bearer) browserSession.establish(request, response, result.getUserId(), result.getUsername());
            return noStore(result);
        } catch (BadCredentialsException denied) {
            logFailure(event, Outcome.DENIED, denied);
            throw denied;
        } catch (RuntimeException failed) {
            logFailure(event, Outcome.FAILED, failed);
            throw failed;
        }
    }

    private static <T> ResponseEntity<T> noStore(T value) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(value);
    }

    public record CsrfChallenge(String headerName, String token) {}

    public record PasswordConfirmation(@NotBlank(message = "Password is required") String password) {}

    private void logFailure(EventType event, Outcome outcome, Exception original) {
        try {
            audit.record(event, outcome, null, null, null, null, null);
        } catch (RuntimeException auditFailure) {
            original.addSuppressed(auditFailure);
        }
    }
}
