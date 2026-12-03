package com.cloudsecurity.config;

import com.cloudsecurity.security.JwtAuthenticationFilter;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.context.RequestAttributeSecurityContextRepository;
import org.springframework.security.web.csrf.HttpSessionCsrfTokenRepository;
import org.springframework.security.web.csrf.InvalidCsrfTokenException;
import org.springframework.security.web.csrf.MissingCsrfTokenException;

import java.util.Map;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    private final JwtAuthenticationFilter jwtAuthenticationFilter;

    public SecurityConfig(JwtAuthenticationFilter jwtAuthenticationFilter) {
        this.jwtAuthenticationFilter = jwtAuthenticationFilter;
    }

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http, HttpSessionCsrfTokenRepository csrfTokens) throws Exception {
        http
            .cors(Customizer.withDefaults())
            .csrf(csrf -> csrf.csrfTokenRepository(csrfTokens)
                    // Legacy token endpoints do not establish or use the ambient browser session.
                    .ignoringRequestMatchers("/api/auth/login", "/api/auth/register")
                    // Explicit bearer requests never fall back to the browser cookie.
                    .ignoringRequestMatchers(request -> JwtAuthenticationFilter.isBearerRequest(request)
                            && !request.getRequestURI().startsWith(request.getContextPath() + "/api/auth/session")))
            // Keep each security context request-scoped. BrowserSession handles session and CSRF
            // rotation when credentials are verified, not on each authenticated request.
            .securityContext(context -> context.securityContextRepository(new RequestAttributeSecurityContextRepository()))
            .requestCache(cache -> cache.disable())
            .authorizeHttpRequests(auth -> auth
                .requestMatchers(HttpMethod.GET, "/api/auth/csrf").permitAll()
                .requestMatchers(HttpMethod.POST, "/api/auth/login", "/api/auth/register",
                        "/api/auth/session/login", "/api/auth/session/register").permitAll()
                .requestMatchers("/h2-console/**").denyAll()
                .anyRequest().authenticated()
            )
            .exceptionHandling(errors -> errors
                    .authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED))
                    .accessDeniedHandler((request, response, failure) -> {
                        response.setStatus(HttpStatus.FORBIDDEN.value());
                        response.setContentType("application/json");
                        response.setHeader("Cache-Control", "no-store");
                        String body = failure instanceof MissingCsrfTokenException || failure instanceof InvalidCsrfTokenException
                                ? "{\"error\":\"Your security token has expired. Try the action again.\",\"code\":\"csrf_invalid\"}"
                                : "{\"error\":\"Access denied\"}";
                        response.getWriter().write(body);
                    }))
            .logout(logout -> logout.disable())
            .addFilterBefore(jwtAuthenticationFilter, UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        var bcrypt = new BCryptPasswordEncoder();
        var argon2id = new Argon2PasswordEncoder(16, 32, 1, 19 * 1024, 2);
        var passwords = new DelegatingPasswordEncoder("argon2id", Map.of("argon2id", argon2id, "bcrypt", bcrypt));
        passwords.setDefaultPasswordEncoderForMatches(bcrypt);
        return passwords;
    }

    @Bean
    public static HttpSessionCsrfTokenRepository csrfTokens() {
        return new HttpSessionCsrfTokenRepository();
    }

    @Bean
    public FilterRegistrationBean<JwtAuthenticationFilter> registerJwtFilterInSecurityChainOnly() {
        var registration = new FilterRegistrationBean<>(jwtAuthenticationFilter);
        registration.setEnabled(false);
        return registration;
    }
}
