package com.cloudsecurity.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;

/**
 * Reference Supabase JWT Verification Utility for Spring Boot.
 *
 * NOTE: The existing LockMaster backend uses its own HS256 JwtTokenProvider
 * and Long userId principals for FileController/ShareController.
 * Keep this isolated in auth-system/ unless you decide to bridge Spring Boot
 * endpoints directly to Supabase access tokens using your Supabase JWT Secret
 * (Project Settings -> API -> JWT Settings -> JWT Secret).
 *
 * Never trust user identity supplied via unverified request parameters/headers.
 */
public class SupabaseJwtBridge {

    private final SecretKey supabaseJwtSecret;

    public SupabaseJwtBridge(String jwtSecret) {
        this.supabaseJwtSecret = Keys.hmacShaKeyFor(jwtSecret.getBytes(StandardCharsets.UTF_8));
    }

    public Claims verifySupabaseAccessToken(String bearerToken) {
        Claims claims = Jwts.parser()
                .verifyWith(supabaseJwtSecret)
                .build()
                .parseSignedClaims(bearerToken)
                .getPayload();

        String role = claims.get("role", String.class);
        if (!"authenticated".equals(role)) {
            throw new SecurityException("Supabase token is not an authenticated user session.");
        }
        return claims;
    }
}
