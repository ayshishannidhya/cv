package com.cloudsecurity;

import com.cloudsecurity.model.User;
import com.cloudsecurity.repository.UserRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import java.net.CookieManager;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureMockMvc
class BrowserAuthenticationIntegrationTest {
    private static final String PASSWORD = "test-Blueberry-31";

    @Autowired private MockMvc mvc;
    @Autowired private UserRepository users;
    @Autowired private ObjectMapper json;
    @LocalServerPort private int port;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) throws Exception {
        Path sandbox = Files.createTempDirectory("cv-browser-auth");
        registry.add("spring.datasource.url", () -> "jdbc:h2:mem:browser-auth;DB_CLOSE_DELAY=-1");
        registry.add("spring.jpa.hibernate.ddl-auto", () -> "create-drop");
        registry.add("server.rsa.keystore-path", () -> sandbox.resolve("server-keys.p12").toString());
        registry.add("cloudvault.auth.account-attempts", () -> 3);
    }

    @Test
    void browserRegistrationAndMutationRequireCsrfAndLogoutInvalidatesSession() throws Exception {
        String input = credentials("cookie-auth-case", PASSWORD);
        mvc.perform(post("/api/auth/session/register").contentType(APPLICATION_JSON).content(input))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("csrf_invalid"));

        Challenge original = challenge(null);
        String anonymousId = original.session().getId();
        mvc.perform(post("/api/auth/session/register").session(original.session())
                        .header(original.header(), original.token()).contentType(APPLICATION_JSON).content(input))
                .andExpect(status().isOk()).andExpect(jsonPath("$.username").value("cookie-auth-case"))
                .andExpect(jsonPath("$.token").doesNotExist());
        assertThat(original.session().getId()).isNotEqualTo(anonymousId);
        assertThat(users.findByUsername("cookie-auth-case").orElseThrow().getPasswordHash())
                .startsWith("{argon2id}$argon2id$");

        mvc.perform(get("/api/auth/session").session(original.session()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.username").value("cookie-auth-case"));
        mvc.perform(post("/api/auth/session/logout").session(original.session())
                        .header(original.header(), original.token()))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.code").value("csrf_invalid"));
        mvc.perform(post("/api/audit").session(original.session()).header("Authorization", "Bearer invalid"))
                .andExpect(status().isUnauthorized());
        mvc.perform(post("/api/audit").session(original.session())).andExpect(status().isForbidden());

        Challenge current = challenge(original.session());
        mvc.perform(post("/api/auth/session/verify-password").session(current.session())
                        .header(current.header(), current.token()).contentType(APPLICATION_JSON)
                        .content(json.writeValueAsString(Map.of("password", "incorrect-password"))))
                .andExpect(status().isUnauthorized());
        mvc.perform(post("/api/auth/session/verify-password").session(current.session())
                        .header(current.header(), current.token()).contentType(APPLICATION_JSON)
                        .content(json.writeValueAsString(Map.of("password", PASSWORD))))
                .andExpect(status().isNoContent());
        mvc.perform(post("/api/auth/session/logout").session(current.session())
                        .header(current.header(), current.token()))
                .andExpect(status().isNoContent());
        assertThat(current.session().isInvalid()).isTrue();
        mvc.perform(get("/api/auth/session")).andExpect(status().isUnauthorized());
    }

    @Test
    void legacyBcryptSignInMigratesTheHashAndStillIssuesAnExplicitBearerToken() throws Exception {
        String bcrypt = new BCryptPasswordEncoder().encode(PASSWORD);
        users.saveAndFlush(new User("existing-bcrypt-user", "existing-bcrypt@example.test", bcrypt, ""));
        mvc.perform(post("/api/auth/login").with(from("192.0.2.22"))
                        .contentType(APPLICATION_JSON).content(credentials("existing-bcrypt-user", "incorrect-password")))
                .andExpect(status().isUnauthorized());
        assertThat(users.findByUsername("existing-bcrypt-user").orElseThrow().getPasswordHash()).isEqualTo(bcrypt);

        MvcResult result = mvc.perform(post("/api/auth/login").with(from("192.0.2.22"))
                        .contentType(APPLICATION_JSON).content(credentials("existing-bcrypt-user", PASSWORD)))
                .andExpect(status().isOk()).andExpect(jsonPath("$.token").isNotEmpty()).andReturn();
        assertThat(users.findByUsername("existing-bcrypt-user").orElseThrow().getPasswordHash())
                .startsWith("{argon2id}$argon2id$");
        mvc.perform(get("/api/audit").header("Authorization", "Bearer " + response(result).get("token").asText()))
                .andExpect(status().isOk());
    }

    @Test
    void repeatedInvalidLoginsAreThrottledAcrossBothAuthenticationEndpoints() throws Exception {
        Challenge original = challenge(null);
        String input = credentials("throttled-case", "incorrect-password");
        for (int i = 0; i < 3; i++) {
            mvc.perform(post("/api/auth/login").with(from("192.0.2.45")).contentType(APPLICATION_JSON).content(input))
                    .andExpect(status().isUnauthorized());
        }
        mvc.perform(post("/api/auth/session/login").with(from("192.0.2.45")).session(original.session())
                        .header(original.header(), original.token()).contentType(APPLICATION_JSON).content(input))
                .andExpect(status().isTooManyRequests());
    }

    @Test
    void actualServletCookieIsHttpOnlyAndStrict() throws Exception {
        HttpClient client = HttpClient.newBuilder().cookieHandler(new CookieManager()).build();
        URI origin = URI.create("http://127.0.0.1:" + port);
        var initial = client.send(HttpRequest.newBuilder(origin.resolve("/api/auth/csrf")).GET().build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(initial.statusCode()).isEqualTo(200);
        JsonNode csrf = json.readTree(initial.body());
        var registered = client.send(HttpRequest.newBuilder(origin.resolve("/api/auth/session/register"))
                        .header(csrf.get("headerName").asText(), csrf.get("token").asText())
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(credentials("http-cookie-user", PASSWORD))).build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(registered.statusCode()).isEqualTo(200);
        assertThat(registered.headers().allValues("Set-Cookie"))
                .anySatisfy(header -> assertThat(header.toLowerCase(Locale.ROOT))
                        .contains("cloudvault_session=", "path=/api", "httponly", "samesite=strict"));
        var profile = client.send(HttpRequest.newBuilder(origin.resolve("/api/auth/session")).GET().build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(profile.statusCode()).isEqualTo(200);
        assertThat(json.readTree(profile.body()).get("username").asText()).isEqualTo("http-cookie-user");
    }

    private Challenge challenge(MockHttpSession session) throws Exception {
        var request = get("/api/auth/csrf");
        if (session != null) request.session(session);
        MvcResult result = mvc.perform(request).andExpect(status().isOk()).andReturn();
        JsonNode body = response(result);
        return new Challenge((MockHttpSession) result.getRequest().getSession(false),
                body.get("headerName").asText(), body.get("token").asText());
    }

    private JsonNode response(MvcResult result) throws Exception {
        return json.readTree(result.getResponse().getContentAsString());
    }

    private String credentials(String username, String password) throws Exception {
        return json.writeValueAsString(Map.of("username", username, "password", password));
    }

    private RequestPostProcessor from(String address) {
        return request -> {
            request.setRemoteAddr(address);
            return request;
        };
    }

    private record Challenge(MockHttpSession session, String header, String token) {}
}
