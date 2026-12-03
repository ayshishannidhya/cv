package com.cloudsecurity.service;

import com.cloudsecurity.dto.AuthRequest;
import com.cloudsecurity.dto.AuthResponse;
import com.cloudsecurity.model.AuditEvent.EventType;
import com.cloudsecurity.model.AuditEvent.Outcome;
import com.cloudsecurity.model.User;
import com.cloudsecurity.repository.UserRepository;
import com.cloudsecurity.security.JwtTokenProvider;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.util.UUID;

@Service
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtTokenProvider jwtTokenProvider;
    private final AuditService audit;
    private final String dummyPasswordHash;

    public AuthService(UserRepository userRepository, PasswordEncoder passwordEncoder,
                       JwtTokenProvider jwtTokenProvider, AuditService audit) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtTokenProvider = jwtTokenProvider;
        this.audit = audit;
        this.dummyPasswordHash = passwordEncoder.encode(UUID.randomUUID().toString());
    }

    /**
     * Register a new user.
     */
    @Transactional
    public AuthResponse register(AuthRequest request, boolean bearer) {
        // Validate uniqueness
        if (userRepository.existsByUsername(request.getUsername())) {
            throw new RuntimeException("Username already exists");
        }
        if (request.getEmail() != null && userRepository.existsByEmail(request.getEmail())) {
            throw new RuntimeException("Email already exists");
        }
        // Create user with hashed password
        User user = new User(
                request.getUsername(),
                request.getEmail() != null ? request.getEmail() : request.getUsername() + "@cloud.local",
                passwordEncoder.encode(request.getPassword()),
                request.getRsaPublicKey() == null ? "" : request.getRsaPublicKey()
        );

        user = userRepository.save(user);
        audit.record(EventType.ACCOUNT_CREATED, Outcome.SUCCESS, user.getId(), null, null, null, null);

        return profile(user, bearer);
    }

    /**
     * Authenticate a user and return JWT token.
     */
    @Transactional
    public AuthResponse login(AuthRequest request, boolean bearer) {
        User user = userRepository.findByUsername(request.getUsername()).orElse(null);
        verify(user, request.getPassword());
        String previous = user.getPasswordHash();
        // BCrypt only authenticates the first 72 UTF-8 bytes, so upgrading with an
        // unauthenticated suffix could bind a different password to an existing account.
        boolean authenticatesEntirePassword = !(previous.startsWith("$2") || previous.startsWith("{bcrypt}"))
                || request.getPassword().getBytes(StandardCharsets.UTF_8).length <= 72;
        if (authenticatesEntirePassword && passwordEncoder.upgradeEncoding(previous)) {
            userRepository.upgradePasswordHash(user.getId(), previous, passwordEncoder.encode(request.getPassword()));
        }

        audit.record(EventType.SIGN_IN, Outcome.SUCCESS, user.getId(), null, null, null, null);
        return profile(user, bearer);
    }

    @Transactional(readOnly = true)
    public AuthResponse profile(long userId) {
        User user = userRepository.findById(userId).orElseThrow(AuthService::badCredentials);
        return profile(user, false);
    }

    @Transactional(readOnly = true)
    public void verifyPassword(long userId, String password) {
        verify(userRepository.findById(userId).orElse(null), password);
    }

    private void verify(User user, String password) {
        String hash = user == null ? dummyPasswordHash : user.getPasswordHash();
        if (!passwordEncoder.matches(password, hash) || user == null) throw badCredentials();
    }

    private static BadCredentialsException badCredentials() {
        return new BadCredentialsException("Invalid username or password");
    }

    private AuthResponse profile(User user, boolean bearer) {
        String token = bearer ? jwtTokenProvider.generateToken(user.getId(), user.getUsername()) : null;
        return AuthResponse.success(token, user.getUsername(), user.getId());
    }
}
