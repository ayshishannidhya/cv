package com.cloudsecurity.e2ee;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class WitnessClientTest {
    private static final String TOKEN = "witness-java-test-credential-only";
    private static final String UID = "0ac4db7a-5ab7-4a3f-9998-09959a4aa102";
    private final ObjectMapper json = new ObjectMapper();

    @Test
    void readsAndWritesWithTheWitnessProtocol() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        var state = new AtomicReference<WitnessClient.Head>();
        var permissionHeader = new AtomicReference<String>();
        var escapedPath = new AtomicReference<String>();
        var keys = new WitnessClient.Keys(publicKey(11), publicKey(42));

        server.createContext("/heads/" + UID, request -> {
            if ("PUT".equals(request.getRequestMethod())) {
                permissionHeader.set(request.getRequestHeaders().getFirst("Authorization"));
                var proposed = json.readValue(request.getRequestBody(), WitnessClient.Head.class);
                if (!state.compareAndSet(null, proposed)) {
                    respond(request, 409, null);
                    return;
                }
            }
            var result = state.get();
            respond(request, result == null ? 404 : 200, result);
        });
        server.createContext("/keys/", request -> {
            escapedPath.set(request.getRequestURI().getRawPath());
            respond(request, 200, keys);
        });

        server.start();
        try {
            var client = client(server);
            assertThat(client.getHead(UID)).isEmpty();
            var genesis = new WitnessClient.Head(1, "a".repeat(64), "", false);
            assertThat(client.putHead(UID, genesis)).isEqualTo(genesis);
            assertThat(permissionHeader.get()).isEqualTo("Bearer " + TOKEN);
            assertThat(client.getHead(UID)).contains(genesis);

            assertThatThrownBy(() -> client.putHead(UID, genesis)).isInstanceOfSatisfying(
                    ResponseStatusException.class, ex -> assertThat(ex.getStatusCode()).isEqualTo(HttpStatus.CONFLICT));
            assertThat(client.getKeys("Élodie / Example")).contains(keys);
            assertThat(escapedPath.get()).isEqualTo("/keys/%C3%89lodie%20%2F%20Example");
        } finally {
            server.stop(0);
        }
    }

    @Test
    void failsClosedWhenTheWitnessIsDisabledOrReturnsAnIncompleteHead() throws Exception {
        var disabled = new WitnessClient("", "", json);
        var insecure = new WitnessClient("http://example.com", TOKEN, json);
        assertUnavailable(disabled);
        assertUnavailable(insecure);

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/heads/" + UID, request -> {
            byte[] bytes = ("{\"version\":1,\"digest\":\"" + "a".repeat(64) + "\",\"previous\":\"\"}")
                    .getBytes(StandardCharsets.UTF_8);
            request.sendResponseHeaders(200, bytes.length);
            try (var body = request.getResponseBody()) {
                body.write(bytes);
            }
        });
        server.start();
        try {
            assertUnavailable(client(server));
        } finally {
            server.stop(0);
        }
    }

    private void assertUnavailable(WitnessClient client) {
        assertThatThrownBy(() -> client.getHead(UID)).isInstanceOfSatisfying(ResponseStatusException.class,
                ex -> assertThat(ex.getStatusCode()).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE));
    }

    private WitnessClient client(HttpServer server) {
        return new WitnessClient("http://127.0.0.1:" + server.getAddress().getPort(), TOKEN, json);
    }

    private void respond(HttpExchange request, int status, Object value) throws IOException {
        byte[] bytes = value == null ? new byte[0] : json.writeValueAsBytes(value);
        request.sendResponseHeaders(status, bytes.length);
        try (var body = request.getResponseBody()) {
            body.write(bytes);
        }
    }

    private static String publicKey(int firstByte) {
        byte[] rawKey = new byte[32];
        rawKey[0] = (byte) firstByte;
        return Base64.getUrlEncoder().withoutPadding().encodeToString(rawKey);
    }
}
