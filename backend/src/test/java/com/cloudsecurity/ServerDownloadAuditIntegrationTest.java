package com.cloudsecurity;

import com.cloudsecurity.model.AuditEvent.EventType;
import com.cloudsecurity.model.AuditEvent.Outcome;
import com.cloudsecurity.model.EncryptedFile;
import com.cloudsecurity.model.FileKeyEntry;
import com.cloudsecurity.repository.EncryptedFileRepository;
import com.cloudsecurity.repository.FileKeyEntryRepository;
import com.cloudsecurity.service.AuditService;
import com.cloudsecurity.service.CryptoService;
import com.cloudsecurity.service.ShareService;
import com.cloudsecurity.service.KeyManagementService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.SpyBean;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.doAnswer;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class ServerDownloadAuditIntegrationTest {
    private static final String DOWNLOAD = "/api/files/download/{id}/content";
    private static final String SHARE = "/api/share";
    private static final String AUDIT = "/api/audit";
    private static final String INTEGRITY_HEADER = "X-Integrity-Status";
    private static final String FILENAME = "server-download.bin";
    private static final byte[] PLAINTEXT = "CloudVault server-decryption fixture".getBytes(StandardCharsets.UTF_8);

    @TempDir
    static Path directory;

    @DynamicPropertySource
    static void configureBackend(DynamicPropertyRegistry properties) {
        IntegrationDatabase.configure(properties, "server-download-audit");
        properties.add("spring.jpa.hibernate.ddl-auto", () -> "create-drop");
        properties.add("spring.h2.console.enabled", () -> false);
        properties.add("file.upload-dir", () -> directory.resolve("uploads").toString());
        properties.add("server.rsa.keystore-path", () -> directory.resolve("keys/server.p12").toString());
    }

    @Autowired private MockMvc mvc;
    @Autowired private ObjectMapper json;
    @Autowired private EncryptedFileRepository files;
    @Autowired private FileKeyEntryRepository fileKeys;
    @Autowired private CryptoService crypto;
    @Autowired private KeyManagementService keyManagement;
    @Autowired private ShareService shareService;
    @SpyBean private AuditService audit;

    @Test
    void downloadsWithoutBrowserKeysAndLimitsAuditHistoryToParticipants() throws Exception {
        Account owner = register();
        Account recipient = register();
        Account outsider = register();
        long fileId = upload(owner);

        assertDenied(mvc.perform(get(DOWNLOAD, fileId)));
        assertDenied(download(recipient, fileId));
        assertDenied(download(outsider, fileId));
        mvc.perform(authenticate(get(DOWNLOAD, "invalid-id"), outsider)).andExpect(status().is4xxClientError());
        mvc.perform(get(AUDIT)).andExpect(status().is4xxClientError());

        mvc.perform(accessChange(post(SHARE), owner, fileId, recipient)).andExpect(status().isOk());
        assertPlaintext(download(owner, fileId), "verified");
        assertPlaintext(download(recipient, fileId), "verified");
        mvc.perform(accessChange(delete(SHARE), owner, fileId, recipient)).andExpect(status().isOk());
        assertDenied(download(recipient, fileId));

        JsonNode ownerEvents = history(owner, 0, 50).path("events");
        assertEvent(ownerEvents, "FILE_UPLOADED", "SUCCESS", fileId, owner, owner, null, FILENAME);
        assertEvent(ownerEvents, "FILE_SHARED", "SUCCESS", fileId, owner, owner, recipient, FILENAME);
        assertEvent(ownerEvents, "FILE_DOWNLOADED", "SUCCESS", fileId, owner, owner, null, FILENAME);
        assertEvent(ownerEvents, "FILE_DOWNLOADED", "SUCCESS", fileId, recipient, owner, recipient, FILENAME);
        assertEvent(ownerEvents, "ACCESS_REVOKED", "SUCCESS", fileId, owner, owner, recipient, FILENAME);

        JsonNode recipientEvents = history(recipient, 0, 50).path("events");
        assertEvent(recipientEvents, "FILE_SHARED", "SUCCESS", fileId, owner, owner, recipient, FILENAME);
        assertEvent(recipientEvents, "FILE_DOWNLOADED", "SUCCESS", fileId, recipient, owner, recipient, FILENAME);
        assertEvent(recipientEvents, "ACCESS_REVOKED", "SUCCESS", fileId, owner, owner, recipient, FILENAME);
        assertEvent(recipientEvents, "FILE_DOWNLOADED", "DENIED", fileId, recipient, null, null, null);

        MockHttpServletResponse outsiderResponse = mvc.perform(authenticate(get(AUDIT), outsider)
                        .param("userId", Long.toString(owner.id())))
                .andExpect(status().isOk()).andReturn().getResponse();
        JsonNode outsiderEvents = readBody(outsiderResponse).path("events");
        assertEvent(outsiderEvents, "FILE_DOWNLOADED", "DENIED", fileId, outsider, null, null, null);
        for (JsonNode event : outsiderEvents) {
            assertThat(event.path("actorUsername").asText()).isEqualTo(outsider.username());
            assertThat(event.path("ownerUsername").isNull()).isTrue();
            assertThat(event.path("recipientUsername").isNull()).isTrue();
            assertThat(event.path("filename").isNull()).isTrue();
        }
    }

    @Test
    void deniesDownloadWhenShareIsRevokedDuringPreparation() throws Exception {
        Account owner = register();
        Account recipient = register();
        long fileId = upload(owner);
        mvc.perform(accessChange(post(SHARE), owner, fileId, recipient)).andExpect(status().isOk());

        doAnswer(invocation -> {
            invocation.callRealMethod();
            shareService.revokeAccess(fileId, owner.id(), recipient.username());
            return null;
        }).when(audit).record(EventType.FILE_DOWNLOADED, Outcome.AUTHORIZED, recipient.id(), owner.id(),
                recipient.id(), fileId, FILENAME);

        var denied = download(recipient, fileId);
        denied.andExpect(status().isForbidden());
        assertDenied(denied);
        JsonNode events = history(owner, 0, 50).path("events");
        assertEvent(events, "FILE_DOWNLOADED", "AUTHORIZED", fileId, recipient, owner, recipient, FILENAME);
        assertEvent(events, "FILE_DOWNLOADED", "DENIED", fileId, recipient, owner, recipient, FILENAME);
        for (JsonNode event : events) {
            if ("FILE_DOWNLOADED".equals(event.path("eventType").asText())) {
                assertThat(event.path("outcome").asText()).isNotEqualTo("SUCCESS");
            }
        }
    }

    @Test
    void rejectsTamperedMerkleCiphertextBeforeReturningPlaintextAndRecordsFailure() throws Exception {
        Account owner = register();
        Account recipient = register();
        long fileId = upload(owner);
        mvc.perform(accessChange(post(SHARE), owner, fileId, recipient)).andExpect(status().isOk());
        Path storedFile = blob(files.findById(fileId).orElseThrow());
        byte[] ciphertext = Files.readAllBytes(storedFile);
        ciphertext[0] ^= 1;
        Files.write(storedFile, ciphertext);

        assertIntegrityFailure(download(recipient, fileId));
        assertEvent(history(owner, 0, 50).path("events"), "FILE_DOWNLOADED", "INTEGRITY_FAILED",
                fileId, recipient, owner, recipient, FILENAME);
        assertEvent(history(recipient, 0, 50).path("events"), "FILE_DOWNLOADED", "INTEGRITY_FAILED",
                fileId, recipient, owner, recipient, FILENAME);
    }

    @Test
    void authenticatesLegacyGcmTagBeforeReturningAnyPlaintext() throws Exception {
        Account owner = register();
        SecretKey aesKey = crypto.generateAESKey();
        byte[] iv = crypto.generateIV();
        byte[] ciphertext = crypto.encryptFileAES(PLAINTEXT, aesKey, iv);
        EncryptedFile legacyFile = files.saveAndFlush(new EncryptedFile(FILENAME, UUID.randomUUID().toString(),
                (long) PLAINTEXT.length, MediaType.APPLICATION_OCTET_STREAM_VALUE, crypto.encodeIV(iv), owner.id()));
        Path storedFile = blob(legacyFile);
        Files.createDirectories(storedFile.getParent());
        Files.write(storedFile, ciphertext);
        fileKeys.saveAndFlush(new FileKeyEntry(legacyFile.getId(), owner.id(),
                keyManagement.wrapKeyForServer(aesKey), FileKeyEntry.KeyType.SERVER));

        assertPlaintext(download(owner, legacyFile.getId()), "legacy-unverified");
        ciphertext[ciphertext.length - 1] ^= 1;
        Files.write(storedFile, ciphertext);
        assertIntegrityFailure(download(owner, legacyFile.getId()));
        assertEvent(history(owner, 0, 50).path("events"), "FILE_DOWNLOADED", "INTEGRITY_FAILED",
                legacyFile.getId(), owner, owner, null, FILENAME);
    }

    @Test
    void returnsStableNewestFirstAuditPagesAndRejectsInvalidPagination() throws Exception {
        Account owner = register();
        long firstId = upload(owner);
        long secondId = upload(owner);
        assertPlaintext(download(owner, secondId), "verified");

        JsonNode first = history(owner, 0, 2);
        JsonNode second = history(owner, 1, 2);
        JsonNode last = history(owner, 2, 2);
        assertThat(first.path("hasMore").asBoolean()).isTrue();
        assertThat(second.path("hasMore").asBoolean()).isTrue();
        assertThat(last.path("hasMore").asBoolean()).isFalse();
        assertThat(first.path("events").size()).isEqualTo(2);
        assertThat(second.path("events").size()).isEqualTo(2);
        assertThat(last.path("events").size()).isEqualTo(1);
        assertThat(first.path("events").get(0).path("outcome").asText()).isEqualTo("SUCCESS");
        assertThat(first.path("events").get(1).path("outcome").asText()).isEqualTo("AUTHORIZED");
        assertThat(second.path("events").get(0).path("fileId").asLong()).isEqualTo(secondId);
        assertThat(second.path("events").get(1).path("fileId").asLong()).isEqualTo(firstId);
        assertThat(last.path("events").get(0).path("eventType").asText()).isEqualTo("ACCOUNT_CREATED");
        Set<Long> eventIds = new HashSet<>();
        for (JsonNode page : List.of(first, second, last)) {
            page.path("events").forEach(event -> eventIds.add(event.path("id").asLong()));
        }
        assertThat(eventIds).hasSize(5);

        mvc.perform(authenticate(get(AUDIT), owner).param("page", "-1")).andExpect(status().isBadRequest());
        mvc.perform(authenticate(get(AUDIT), owner).param("size", "0")).andExpect(status().isBadRequest());
    }

    private Account register() throws Exception {
        String username = UUID.randomUUID().toString();
        MockHttpServletResponse response = mvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of("username", username, "password", "fixture-password"))))
                .andExpect(status().isOk()).andReturn().getResponse();
        JsonNode account = readBody(response);
        return new Account(account.path("userId").asLong(), username, account.path("token").asText());
    }

    private long upload(Account owner) throws Exception {
        MockMultipartFile file = new MockMultipartFile("file", FILENAME,
                MediaType.APPLICATION_OCTET_STREAM_VALUE, PLAINTEXT);
        MockHttpServletResponse response = mvc.perform(authenticate(multipart("/api/files/upload").file(file), owner))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.fileId").isNumber()).andReturn().getResponse();
        return readBody(response).path("fileId").asLong();
    }

    private MockHttpServletRequestBuilder accessChange(MockHttpServletRequestBuilder request, Account owner,
                                                       long fileId, Account recipient) throws Exception {
        return authenticate(request, owner).contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsBytes(Map.of("fileId", fileId, "recipientUsername", recipient.username())));
    }

    private ResultActions download(Account downloader, long fileId) throws Exception {
        return mvc.perform(authenticate(get(DOWNLOAD, fileId), downloader));
    }

    private void assertPlaintext(ResultActions download, String integrityStatus) throws Exception {
        MockHttpServletResponse response = download.andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string(INTEGRITY_HEADER, integrityStatus))
                .andExpect(header().doesNotExist("X-Encrypted-AES-Key"))
                .andExpect(header().doesNotExist("X-IV"))
                .andExpect(content().contentType(MediaType.APPLICATION_OCTET_STREAM))
                .andExpect(content().bytes(PLAINTEXT)).andReturn().getResponse();
        assertThat(ContentDisposition.parse(response.getHeader(HttpHeaders.CONTENT_DISPOSITION)).getFilename())
                .isEqualTo(FILENAME);
    }

    private void assertDenied(ResultActions denial) throws Exception {
        denial.andExpect(status().is4xxClientError())
                .andExpect(header().doesNotExist(HttpHeaders.CONTENT_DISPOSITION))
                .andExpect(header().doesNotExist("X-Encrypted-AES-Key"))
                .andExpect(header().doesNotExist("X-IV"));
    }

    private void assertIntegrityFailure(ResultActions failure) throws Exception {
        failure.andExpect(status().isConflict())
                .andExpect(header().doesNotExist(HttpHeaders.CONTENT_DISPOSITION))
                .andExpect(header().doesNotExist(INTEGRITY_HEADER))
                .andExpect(content().contentType(MediaType.APPLICATION_JSON))
                .andExpect(jsonPath("$.error").value("File integrity verification failed"));
    }

    private JsonNode history(Account account, int page, int size) throws Exception {
        MockHttpServletResponse response = mvc.perform(authenticate(get(AUDIT), account)
                        .param("page", Integer.toString(page)).param("size", Integer.toString(size)))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store")).andReturn().getResponse();
        return readBody(response);
    }

    private void assertEvent(JsonNode events, String type, String outcome, long fileId,
                             Account actor, Account owner, Account recipient, String filename) {
        assertThat(events).anySatisfy(event -> {
            assertThat(event.path("eventType").asText()).isEqualTo(type);
            assertThat(event.path("outcome").asText()).isEqualTo(outcome);
            assertThat(event.path("fileId").asLong()).isEqualTo(fileId);
            assertThat(event.path("actorUsername").asText(null)).isEqualTo(actor.username());
            assertThat(event.path("ownerUsername").asText(null)).isEqualTo(owner == null ? null : owner.username());
            assertThat(event.path("recipientUsername").asText(null))
                    .isEqualTo(recipient == null ? null : recipient.username());
            assertThat(event.path("filename").asText(null)).isEqualTo(filename);
            assertThat(event.path("id").asLong()).isPositive();
            assertThat(event.path("occurredAt").asText()).isNotBlank();
        });
    }

    private JsonNode readBody(MockHttpServletResponse response) throws Exception {
        return json.readTree(response.getContentAsByteArray());
    }

    private Path blob(EncryptedFile file) {
        return directory.resolve("uploads").resolve(file.getStoredFilename());
    }

    private MockHttpServletRequestBuilder authenticate(MockHttpServletRequestBuilder request, Account account) {
        return request.header(HttpHeaders.AUTHORIZATION, "Bearer " + account.token());
    }

    private record Account(long id, String username, String token) {}
}
