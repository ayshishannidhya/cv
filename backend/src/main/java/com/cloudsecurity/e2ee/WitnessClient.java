package com.cloudsecurity.e2ee;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/** Connects to the separately operated, monotonic CloudVault witness. */
@Component
public class WitnessClient {
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(3);
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(8);
    private static final int MAX_RESPONSE_BYTES = 4096;
    private static final Set<String> LOOPBACK = Set.of("localhost", "127.0.0.1", "[::1]", "::1");
    private static final Pattern TOKEN = Pattern.compile("[\\x21-\\x7e]{32,256}");
    private static final Pattern DIGEST = Pattern.compile("[0-9a-f]{64}");
    private static final Pattern PUBLIC_KEY = Pattern.compile("[A-Za-z0-9_-]{43}");

    private final URI endpoint;
    private final String token;
    private final ObjectMapper json;
    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(CONNECT_TIMEOUT)
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    public WitnessClient(@Value("${cloudvault.witness.url:}") String endpoint,
                         @Value("${cloudvault.witness.token:}") String token, ObjectMapper json) {
        this.endpoint = parseEndpoint(endpoint);
        this.token = token;
        this.json = json;
    }

    public record Head(int version, String digest, String previous, boolean deleted) {}

    public record Keys(String encryptionKey, String signingKey) {}

    public Optional<Head> getHead(String uid) {
        return request("heads", uid, null, Head.class);
    }

    public Head putHead(String uid, Head head) {
        return write("heads", uid, head, Head.class);
    }

    public Optional<Keys> getKeys(String username) {
        return request("keys", username, null, Keys.class);
    }

    public Keys putKeys(String username, Keys keys) {
        return write("keys", username, keys, Keys.class);
    }

    private <T> T write(String collection, String id, T value, Class<T> type) {
        T response = request(collection, id, value, type).orElseThrow(WitnessClient::unavailable);
        if (!response.equals(value)) throw unavailable();
        return response;
    }

    private <T> Optional<T> request(String collection, String id, T value, Class<T> type) {
        if (endpoint == null || token == null || !TOKEN.matcher(token).matches()) throw unavailable();

        URI uri = endpoint.resolve(collection + "/" + URLEncoder.encode(id, StandardCharsets.UTF_8).replace("+", "%20"));
        HttpRequest.Builder builder = HttpRequest.newBuilder(uri).timeout(REQUEST_TIMEOUT)
                .header("Accept", "application/json");
        try {
            if (value == null) {
                builder.GET();
            } else {
                builder.header("Authorization", "Bearer " + token).header("Content-Type", "application/json")
                        .PUT(HttpRequest.BodyPublishers.ofByteArray(json.writeValueAsBytes(value)));
            }

            HttpResponse<byte[]> response = http.send(builder.build(), HttpResponse.BodyHandlers.ofByteArray());
            if (response.statusCode() == 404 && value == null) return Optional.empty();
            if (response.statusCode() == 409) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "The witness rejected an outdated version or changed key");
            }
            if (response.statusCode() != 200 || response.body().length > MAX_RESPONSE_BYTES) throw unavailable();
            T body = json.readerFor(type).with(DeserializationFeature.FAIL_ON_MISSING_CREATOR_PROPERTIES,
                    DeserializationFeature.FAIL_ON_NULL_FOR_PRIMITIVES).readValue(response.body());
            if (!validResponse(body)) throw unavailable();
            return Optional.of(body);
        } catch (IOException ex) {
            throw unavailable();
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw unavailable();
        }
    }

    private static boolean validResponse(Object value) {
        if (value instanceof Head head) {
            return head.version() > 0 && isDigest(head.digest())
                    && (head.version() == 1 ? "".equals(head.previous()) && !head.deleted() : isDigest(head.previous()));
        }
        if (value instanceof Keys keys) {
            return isPublicKey(keys.encryptionKey()) && isPublicKey(keys.signingKey());
        }
        return false;
    }

    private static boolean isDigest(String value) {
        return value != null && DIGEST.matcher(value).matches();
    }

    private static boolean isPublicKey(String value) {
        return value != null && PUBLIC_KEY.matcher(value).matches()
                && Base64.getUrlEncoder().withoutPadding().encodeToString(Base64.getUrlDecoder().decode(value)).equals(value);
    }

    private static URI parseEndpoint(String value) {
        if (value == null || value.isBlank()) return null;
        try {
            URI uri = URI.create(value.strip());
            if (uri.getHost() == null || uri.getRawUserInfo() != null || uri.getRawQuery() != null
                    || uri.getRawFragment() != null || !(uri.getRawPath().isEmpty() || "/".equals(uri.getRawPath()))) {
                return null;
            }
            if (!"https".equals(uri.getScheme()) && !("http".equals(uri.getScheme()) && LOOPBACK.contains(uri.getHost()))) {
                return null;
            }
            return uri.resolve("/");
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    private static ResponseStatusException unavailable() {
        return new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "The CloudVault security witness is unavailable");
    }
}
