package com.cloudsecurity.security;

import com.cloudsecurity.repository.UserRepository;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Collections;

@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtTokenProvider tokenProvider;

    private final UserRepository users;

    private final BrowserSession browserSession;

    public JwtAuthenticationFilter(JwtTokenProvider tokenProvider, UserRepository users, BrowserSession browserSession) {
        this.tokenProvider = tokenProvider;
        this.users = users;
        this.browserSession = browserSession;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {

        String authorization = request.getHeader("Authorization");
        // An explicit Authorization header never falls back to the browser cookie.
        var identity = authorization == null ? browserSession.identity(request)
                : isBearerRequest(request) ? tokenProvider.authenticate(authorization.substring(7))
                : java.util.Optional.<JwtTokenProvider.Identity>empty();
        identity.filter(account -> users.existsByIdAndUsername(account.userId(), account.username()))
                .ifPresent(account -> {
                    var authentication = new UsernamePasswordAuthenticationToken(
                            account.userId(), null, Collections.emptyList());
                    SecurityContextHolder.getContext().setAuthentication(authentication);
                });

        filterChain.doFilter(request, response);
    }

    public static boolean isBearerRequest(HttpServletRequest request) {
        String bearerToken = request.getHeader("Authorization");
        return StringUtils.hasText(bearerToken) && bearerToken.startsWith("Bearer ");
    }
}
