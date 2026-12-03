package com.cloudsecurity.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.Jwts;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Date;
import java.util.Optional;

@Component
public class JwtTokenProvider {

    private static final String ISSUER = "cloudvault";
    private static final String AUDIENCE = "cloudvault-api";
    private static final int MINIMUM_SECRET_BYTES = 32;

    private final SecretKey key;
    private final JwtParser parser;
    private final long expirationMs;

    public JwtTokenProvider(@Value("${jwt.secret:}") String configuredSecret,
                            @Value("${jwt.expiration-ms}") long expirationMs) {
        if (expirationMs <= 0) {
            throw new IllegalArgumentException("JWT expiration must be positive");
        }
        this.key = new SecretKeySpec(loadKey(configuredSecret), "HmacSHA256");
        this.expirationMs = expirationMs;
        this.parser = Jwts.parser()
                .verifyWith(key)
                .requireIssuer(ISSUER)
                .requireAudience(AUDIENCE)
                .build();
    }

    private static byte[] loadKey(String configuredSecret) {
        if (configuredSecret.isBlank()) {
            byte[] generatedKey = new byte[MINIMUM_SECRET_BYTES];
            new SecureRandom().nextBytes(generatedKey);
            return generatedKey;
        }
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(configuredSecret);
        } catch (IllegalArgumentException cause) {
            throw new IllegalArgumentException("CLOUDVAULT_JWT_SECRET must be Base64-encoded");
        }
        if (decoded.length < MINIMUM_SECRET_BYTES) {
            throw new IllegalArgumentException("CLOUDVAULT_JWT_SECRET must contain at least 32 random bytes");
        }
        return decoded;
    }

    public String generateToken(Long userId, String username) {
        Date now = new Date();
        return Jwts.builder()
                .issuer(ISSUER)
                .audience().add(AUDIENCE).and()
                .subject(userId.toString())
                .claim("username", username)
                .issuedAt(now)
                .expiration(new Date(now.getTime() + expirationMs))
                .signWith(key, Jwts.SIG.HS256)
                .compact();
    }

    public Optional<Identity> authenticate(String token) {
        try {
            Jws<Claims> signed = parser.parseSignedClaims(token);
            if (!Jwts.SIG.HS256.getId().equals(signed.getHeader().getAlgorithm())) {
                return Optional.empty();
            }
            Claims claims = signed.getPayload();
            long userId = Long.parseLong(claims.getSubject());
            String username = claims.get("username", String.class);
            if (userId <= 0 || username == null || username.isBlank() || claims.getExpiration() == null) {
                return Optional.empty();
            }
            return Optional.of(new Identity(userId, username));
        } catch (JwtException | IllegalArgumentException exception) {
            return Optional.empty();
        }
    }

    record Identity(long userId, String username) {}
}
