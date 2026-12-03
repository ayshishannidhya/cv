package com.cloudsecurity.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

import java.time.Duration;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.Semaphore;
import java.util.function.Supplier;

/** Bounds credential guesses per network source and concurrent password hashing in one app process. */
@Component
public class CredentialAttempts {
    private static final int MAX_TRACKED_SOURCES = 8192;
    private final long windowNanos;
    private final int sourceLimit;
    private final int accountLimit;
    private final Semaphore hashingSlots;
    private final Map<String, Window> windows = new HashMap<>();
    private long lastSweep = System.nanoTime();

    public CredentialAttempts(@Value("${cloudvault.auth.attempt-window:1m}") Duration window,
                              @Value("${cloudvault.auth.source-attempts:40}") int sourceLimit,
                              @Value("${cloudvault.auth.account-attempts:8}") int accountLimit,
                              @Value("${cloudvault.auth.concurrent-hashes:2}") int concurrentHashes) {
        if (window.isNegative() || window.isZero() || sourceLimit < 1 || accountLimit < 1 || concurrentHashes < 1) {
            throw new IllegalArgumentException("Invalid CloudVault credential throttling configuration");
        }
        this.windowNanos = window.toNanos();
        this.sourceLimit = sourceLimit;
        this.accountLimit = accountLimit;
        this.hashingSlots = new Semaphore(concurrentHashes);
    }

    public <T> T run(String address, String username, Supplier<T> action) {
        if (!hashingSlots.tryAcquire()) throw tooManyAttempts();
        try {
            count(address, username);
            return action.get();
        } finally {
            hashingSlots.release();
        }
    }

    private synchronized void count(String address, String username) {
        long now = System.nanoTime();
        if (now - lastSweep >= windowNanos) {
            windows.values().removeIf(entry -> now - entry.started() >= windowNanos);
            lastSweep = now;
        }
        String source = "source:" + address;
        String account = "account:" + address + "/" + username.toLowerCase(Locale.ROOT);
        increment(source, now, sourceLimit);
        increment(account, now, accountLimit);
    }

    private void increment(String key, long now, int limit) {
        Window previous = windows.get(key);
        if (previous == null && windows.size() >= MAX_TRACKED_SOURCES) throw tooManyAttempts();
        if (previous == null || now - previous.started() >= windowNanos) {
            windows.put(key, new Window(now, 1));
            return;
        }
        if (previous.attempts() >= limit) throw tooManyAttempts();
        windows.put(key, new Window(previous.started(), previous.attempts() + 1));
    }

    private static ResponseStatusException tooManyAttempts() {
        return new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS, "Too many sign-in attempts. Try again shortly.");
    }

    private record Window(long started, int attempts) {}
}
