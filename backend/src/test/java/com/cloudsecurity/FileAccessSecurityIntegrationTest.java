package com.cloudsecurity;

import com.cloudsecurity.model.User;
import com.cloudsecurity.repository.UserRepository;
import com.cloudsecurity.security.JwtTokenProvider;
import com.cloudsecurity.service.CryptoService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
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
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class FileAccessSecurityIntegrationTest {

    private static final String UPLOAD = "/api/files/upload";
    private static final String DOWNLOAD = "/api/files/download/{id}";
    private static final String MY_FILES = "/api/files/my-files";
    private static final String SHARED_FILES = "/api/files/shared-with-me";
    private static final String DELETE_FILE = "/api/files/{id}";
    private static final String SHARE = "/api/share";
    private static final String SHARE_MEMBERS = "/api/share/{id}/users";
    private static final String WRAPPED_KEY_HEADER = "X-Encrypted-AES-Key";
    private static final String IV_HEADER = "X-IV";

    @TempDir
    static Path directory;

    @DynamicPropertySource
    static void configureBackend(DynamicPropertyRegistry properties) {
        properties.add("spring.datasource.url", () -> "jdbc:h2:mem:file-access-tests;DB_CLOSE_DELAY=-1");
        properties.add("spring.jpa.hibernate.ddl-auto", () -> "create-drop");
        properties.add("spring.h2.console.enabled", () -> false);
        properties.add("file.upload-dir", () -> directory.resolve("uploads").toString());
        properties.add("server.rsa.keystore-path", () -> directory.resolve("keys/server.p12").toString());
    }

    @Autowired private MockMvc mvc;
    @Autowired private ObjectMapper json;
    @Autowired private JwtTokenProvider jwt;
    @Autowired private UserRepository users;
    @Autowired private CryptoService crypto;

    @Test
    void keepsUploadsAndOwnerActionsIsolatedBetweenUsers() throws Exception {
        Account owner = createAccount();
        Account other = createAccount();
        Account recipient = createAccount();
        byte[] plaintext = "private document".getBytes(StandardCharsets.UTF_8);
        int ownerFileId = upload(owner, plaintext);
        int otherFileId = upload(other, plaintext);

        mvc.perform(authenticate(get(MY_FILES), owner))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(1))
                .andExpect(jsonPath("$[0].fileId").value(ownerFileId));
        mvc.perform(authenticate(get(MY_FILES), other))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(1))
                .andExpect(jsonPath("$[0].fileId").value(otherFileId));

        assertDownloadDenied(mvc.perform(authenticate(get(DOWNLOAD, ownerFileId), other)));
        mvc.perform(authenticate(get(SHARE_MEMBERS, ownerFileId), other)).andExpect(status().is4xxClientError());
        mvc.perform(shareRequest(post(SHARE), other, ownerFileId, recipient)).andExpect(status().is4xxClientError());
        mvc.perform(authenticate(delete(DELETE_FILE, ownerFileId), other)).andExpect(status().is4xxClientError());

        assertDownloadDenied(mvc.perform(authenticate(get(DOWNLOAD, ownerFileId), recipient)));
        mvc.perform(authenticate(get(DOWNLOAD, ownerFileId), owner)).andExpect(status().isOk());
        mvc.perform(authenticate(delete(DELETE_FILE, ownerFileId), owner)).andExpect(status().isOk());
        assertDownloadDenied(mvc.perform(authenticate(get(DOWNLOAD, ownerFileId), owner)));
        mvc.perform(authenticate(get(DOWNLOAD, otherFileId), other)).andExpect(status().isOk());
    }

    @Test
    void grantsRecipientAccessAndDeniesFutureDownloadsAfterOwnerRevokesIt() throws Exception {
        Account owner = createAccount();
        Account recipient = createAccount();
        byte[] plaintext = "shared document".getBytes(StandardCharsets.UTF_8);
        int fileId = upload(owner, plaintext);

        assertDownloadDenied(mvc.perform(authenticate(get(DOWNLOAD, fileId), recipient)));
        assertDownloadDenied(mvc.perform(get(DOWNLOAD, fileId)));
        mvc.perform(multipart(UPLOAD).file(uploadPart(plaintext))).andExpect(status().is4xxClientError());
        mvc.perform(authenticate(get(SHARED_FILES), recipient))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(0));

        mvc.perform(shareRequest(post(SHARE), owner, fileId, recipient).accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("File shared successfully with " + recipient.username()));
        mvc.perform(authenticate(get(MY_FILES), owner))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].sharedCount").value(1));
        mvc.perform(authenticate(get(SHARED_FILES), recipient))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(1))
                .andExpect(jsonPath("$[0].fileId").value(fileId));
        mvc.perform(shareRequest(delete(SHARE), recipient, fileId, recipient))
                .andExpect(status().is4xxClientError());
        MockHttpServletResponse shared = download(fileId, recipient);
        assertThat(crypto.decryptFileAES(shared.getContentAsByteArray(), unwrap(shared, recipient), iv(shared)))
                .isEqualTo(plaintext);

        mvc.perform(shareRequest(delete(SHARE), owner, fileId, recipient).accept(MediaType.APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("Access revoked for " + recipient.username()));
        mvc.perform(authenticate(get(MY_FILES), owner))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].sharedCount").value(0));
        mvc.perform(authenticate(get(SHARED_FILES), recipient))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(0));
        assertDownloadDenied(mvc.perform(authenticate(get(DOWNLOAD, fileId), recipient)));
        mvc.perform(authenticate(get(DOWNLOAD, fileId), owner)).andExpect(status().isOk());
    }

    @Test
    void repeatedUploadsOfIdenticalDataUseIndependentKeysAndTwelveByteNonces() throws Exception {
        Account owner = createAccount();
        byte[] plaintext = "the same document twice".getBytes(StandardCharsets.UTF_8);
        MockHttpServletResponse first = download(upload(owner, plaintext), owner);
        MockHttpServletResponse second = download(upload(owner, plaintext), owner);
        SecretKey firstKey = unwrap(first, owner);
        SecretKey secondKey = unwrap(second, owner);
        byte[] firstNonce = iv(first);
        byte[] secondNonce = iv(second);

        assertThat(firstKey.getEncoded()).hasSize(32).isNotEqualTo(secondKey.getEncoded());
        assertThat(secondKey.getEncoded()).hasSize(32);
        assertThat(firstNonce).hasSize(12).isNotEqualTo(secondNonce);
        assertThat(secondNonce).hasSize(12);
        assertThat(first.getContentAsByteArray()).isNotEqualTo(second.getContentAsByteArray());
        assertThat(crypto.decryptFileAES(first.getContentAsByteArray(), firstKey, firstNonce)).isEqualTo(plaintext);
        assertThat(crypto.decryptFileAES(second.getContentAsByteArray(), secondKey, secondNonce)).isEqualTo(plaintext);
    }

    private Account createAccount() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair keys = generator.generateKeyPair();
        String username = UUID.randomUUID().toString();
        String publicKey = Base64.getEncoder().encodeToString(keys.getPublic().getEncoded());
        User user = users.saveAndFlush(new User(username, username + "@example.test", "unused", publicKey));
        return new Account(user.getUsername(), "Bearer " + jwt.generateToken(user.getId(), user.getUsername()), keys);
    }

    private int upload(Account account, byte[] plaintext) throws Exception {
        MockHttpServletResponse response = mvc.perform(authenticate(multipart(UPLOAD).file(uploadPart(plaintext)), account))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.fileId").isNumber())
                .andReturn().getResponse();
        return json.readTree(response.getContentAsByteArray()).get("fileId").intValue();
    }

    private MockMultipartFile uploadPart(byte[] plaintext) {
        return new MockMultipartFile("file", "document.bin", MediaType.APPLICATION_OCTET_STREAM_VALUE, plaintext);
    }

    private MockHttpServletResponse download(int fileId, Account account) throws Exception {
        return mvc.perform(authenticate(get(DOWNLOAD, fileId), account))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Integrity-Status", "verified"))
                .andReturn().getResponse();
    }

    private MockHttpServletRequestBuilder shareRequest(MockHttpServletRequestBuilder request, Account caller,
                                                       int fileId, Account recipient) throws Exception {
        return authenticate(request, caller).contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsBytes(Map.of("fileId", fileId, "recipientUsername", recipient.username())));
    }

    private MockHttpServletRequestBuilder authenticate(MockHttpServletRequestBuilder request, Account account) {
        return request.header(HttpHeaders.AUTHORIZATION, account.authorization());
    }

    private void assertDownloadDenied(ResultActions result) throws Exception {
        result.andExpect(status().is4xxClientError())
                .andExpect(header().doesNotExist(HttpHeaders.CONTENT_DISPOSITION))
                .andExpect(header().doesNotExist(WRAPPED_KEY_HEADER))
                .andExpect(header().doesNotExist(IV_HEADER));
    }

    private SecretKey unwrap(MockHttpServletResponse response, Account account) throws Exception {
        return crypto.decryptAESKeyWithRSA(response.getHeader(WRAPPED_KEY_HEADER), account.keys().getPrivate());
    }

    private byte[] iv(MockHttpServletResponse response) {
        return crypto.decodeIV(response.getHeader(IV_HEADER));
    }

    private record Account(String username, String authorization, KeyPair keys) {}
}
