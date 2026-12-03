package com.cloudsecurity;

import com.cloudsecurity.model.EncryptedFile;
import com.cloudsecurity.model.User;
import com.cloudsecurity.repository.EncryptedFileRepository;
import com.cloudsecurity.repository.UserRepository;
import com.cloudsecurity.security.JwtTokenProvider;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.io.RandomAccessFile;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.time.Duration;
import java.util.Base64;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class FileStreamingSecurityIntegrationTest {

    private static final long PAYLOAD_SIZE = 48L * 1024 * 1024;
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(45);

    @TempDir
    static Path workspace;

    @DynamicPropertySource
    static void isolatedConfiguration(DynamicPropertyRegistry properties) {
        properties.add("server.address", () -> "127.0.0.1");
        properties.add("spring.datasource.url", () -> "jdbc:h2:mem:streaming-security;DB_CLOSE_DELAY=-1");
        properties.add("spring.jpa.hibernate.ddl-auto", () -> "create-drop");
        properties.add("spring.h2.console.enabled", () -> false);
        properties.add("spring.servlet.multipart.location", () -> workspace.toString());
        properties.add("file.upload-dir", () -> workspace.resolve("uploads").toString());
        properties.add("server.rsa.keystore-path", () -> workspace.resolve("keys/server.p12").toString());
    }

    @LocalServerPort private int port;
    @Autowired private JwtTokenProvider jwt;
    @Autowired private UserRepository users;
    @Autowired private EncryptedFileRepository files;
    @Autowired private ObjectMapper json;

    @Test
    void streamsLargeCiphertextAndServerDecryptedDownloads() throws Exception {
        var keyGenerator = KeyPairGenerator.getInstance("RSA");
        keyGenerator.initialize(2048);
        var keyPair = keyGenerator.generateKeyPair();
        String publicKey = Base64.getEncoder().encodeToString(keyPair.getPublic().getEncoded());
        User owner = users.saveAndFlush(new User("stream-owner", "stream@example.test", "unused", publicKey));
        String authorization = "Bearer " + jwt.generateToken(owner.getId(), owner.getUsername());
        Path plaintext = workspace.resolve("fixture.bin");
        try (RandomAccessFile fixture = new RandomAccessFile(plaintext.toFile(), "rw")) {
            fixture.setLength(PAYLOAD_SIZE);
            fixture.seek(PAYLOAD_SIZE - 1);
            fixture.write(42);
        }

        HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .version(HttpClient.Version.HTTP_1_1)
                .build();
        long uploadStarted = System.nanoTime();
        HttpResponse<String> uploaded = client.send(uploadRequest(authorization, plaintext),
                HttpResponse.BodyHandlers.ofString());
        long uploadMillis = elapsedMillis(uploadStarted);
        assertThat(uploaded.statusCode()).isEqualTo(200);

        long id = json.readTree(uploaded.body()).get("fileId").longValue();
        EncryptedFile file = files.findById(id).orElseThrow();
        Path stored = workspace.resolve("uploads").resolve(file.getStoredFilename());
        assertThat(file.getMerkleMetadata().chunkSize()).isEqualTo(1024 * 1024);
        assertThat(file.getMerkleMetadata().chunkCount()).isEqualTo(49L);
        assertThat(Files.size(stored)).isEqualTo(PAYLOAD_SIZE + 16);

        HttpRequest download = request("/api/files/download/" + id, authorization).GET().build();
        long downloadStarted = System.nanoTime();
        var first = client.sendAsync(download, HttpResponse.BodyHandlers.ofFile(workspace.resolve("download-1.bin")));
        var second = client.sendAsync(download, HttpResponse.BodyHandlers.ofFile(workspace.resolve("download-2.bin")));
        CompletableFuture.allOf(first, second).get(REQUEST_TIMEOUT.toSeconds(), TimeUnit.SECONDS);
        long downloadMillis = elapsedMillis(downloadStarted);

        assertVerifiedCopy(first.join(), stored);
        assertVerifiedCopy(second.join(), stored);

        HttpResponse<Path> decrypted = client.send(
                request("/api/files/download/" + id + "/content", authorization).GET().build(),
                HttpResponse.BodyHandlers.ofFile(workspace.resolve("decrypted.bin")));
        assertThat(decrypted.statusCode()).isEqualTo(200);
        assertThat(decrypted.headers().firstValue("X-Integrity-Status")).contains("verified");
        assertThat(decrypted.headers().firstValue("Cache-Control")).contains("no-store");
        assertThat(decrypted.headers().firstValueAsLong("Content-Length")).hasValue(PAYLOAD_SIZE);
        assertThat(Files.mismatch(decrypted.body(), plaintext)).isEqualTo(-1);

        System.out.printf(Locale.ROOT,
                "CloudVault loopback sample: %d MiB upload %d ms, 2 concurrent verified downloads %d ms, max JVM heap %d MiB%n",
                PAYLOAD_SIZE / (1024 * 1024), uploadMillis, downloadMillis,
                Runtime.getRuntime().maxMemory() / (1024 * 1024));
    }

    private HttpRequest uploadRequest(String authorization, Path plaintext) throws Exception {
        String boundary = "CloudVaultStreamingFixture";
        String prefix = "--" + boundary + "\r\n"
                + "Content-Disposition: form-data; name=\"file\"; filename=\"fixture.bin\"\r\n"
                + "Content-Type: application/octet-stream\r\n\r\n";
        String suffix = "\r\n--" + boundary + "--\r\n";
        return request("/api/files/upload", authorization)
                .header("Content-Type", "multipart/form-data; boundary=" + boundary)
                .POST(HttpRequest.BodyPublishers.concat(HttpRequest.BodyPublishers.ofString(prefix),
                        HttpRequest.BodyPublishers.ofFile(plaintext), HttpRequest.BodyPublishers.ofString(suffix)))
                .build();
    }

    private HttpRequest.Builder request(String path, String authorization) {
        return HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                .timeout(REQUEST_TIMEOUT)
                .header("Authorization", authorization);
    }

    private static void assertVerifiedCopy(HttpResponse<Path> response, Path stored) throws Exception {
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.headers().firstValue("X-Integrity-Status")).contains("verified");
        assertThat(response.headers().firstValueAsLong("Content-Length")).hasValue(PAYLOAD_SIZE + 16);
        assertThat(Files.mismatch(response.body(), stored)).isEqualTo(-1);
    }

    private static long elapsedMillis(long started) {
        return TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
    }
}
