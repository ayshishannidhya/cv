package com.cloudsecurity.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.security.web.csrf.HttpSessionCsrfTokenRepository;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.Optional;

@Component
public class BrowserSession {
    private static final String IDENTITY_ATTRIBUTE = BrowserSession.class.getName() + ".identity";
    private final HttpSessionCsrfTokenRepository csrfTokens;
    private final String cookieName;
    private final boolean secureCookies;

    public BrowserSession(HttpSessionCsrfTokenRepository csrfTokens,
                          @Value("${server.servlet.session.cookie.name}") String cookieName,
                          @Value("${server.servlet.session.cookie.secure:false}") boolean secureCookies) {
        this.csrfTokens = csrfTokens;
        this.cookieName = cookieName;
        this.secureCookies = secureCookies;
    }

    public void establish(HttpServletRequest request, HttpServletResponse response, long userId, String username) {
        HttpSession session = request.getSession();
        request.changeSessionId();
        session.setAttribute(IDENTITY_ATTRIBUTE, new JwtTokenProvider.Identity(userId, username));
        csrfTokens.saveToken(null, request, response);
    }

    Optional<JwtTokenProvider.Identity> identity(HttpServletRequest request) {
        try {
            HttpSession session = request.getSession(false);
            if (session == null) return Optional.empty();
            if (session.getAttribute(IDENTITY_ATTRIBUTE) instanceof JwtTokenProvider.Identity identity) {
                return Optional.of(identity);
            }
            return Optional.empty();
        } catch (IllegalStateException concurrentLogout) {
            return Optional.empty();
        }
    }

    public void end(HttpServletRequest request, HttpServletResponse response) {
        try {
            HttpSession session = request.getSession(false);
            if (session != null) session.invalidate();
        } catch (IllegalStateException concurrentLogout) {
            // The other request has already invalidated this session.
        }
        response.addHeader(HttpHeaders.SET_COOKIE, ResponseCookie.from(cookieName, "")
                .path(request.getContextPath() + "/api").httpOnly(true)
                .secure(secureCookies || request.isSecure()).sameSite("Strict")
                .maxAge(Duration.ZERO).build().toString());
    }
}
