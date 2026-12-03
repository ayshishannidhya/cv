package com.cloudsecurity;

import com.cloudsecurity.model.EncryptedFile;
import com.cloudsecurity.model.FileKeyEntry;
import com.cloudsecurity.model.MerkleMetadata;
import com.cloudsecurity.model.User;
import com.cloudsecurity.repository.EncryptedFileRepository;
import com.cloudsecurity.repository.FileKeyEntryRepository;
import com.cloudsecurity.repository.UserRepository;
import com.cloudsecurity.security.JwtTokenProvider;
import com.cloudsecurity.service.CryptoService;
import com.cloudsecurity.service.KeyManagementService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import javax.crypto.SecretKey;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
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
class FileIntegrityIntegrationTest {

    private static final int CHUNK_SIZE = 256;
    private static final String STATUS_HEADER = "X-Integrity-Status";
    private static final String DOWNLOAD = "/api/files/download/{id}";
    private static final String INTEGRITY = "/api/files/{id}/integrity";

    @TempDir
    static Path directory;

    @DynamicPropertySource
    static void configureBackend(DynamicPropertyRegistry properties) {
        IntegrationDatabase.configure(properties, "merkle-tests");
        properties.add("spring.jpa.hibernate.ddl-auto", () -> "create-drop");
        properties.add("spring.h2.console.enabled", () -> false);
        properties.add("file.upload-dir", () -> directory.resolve("uploads").toString());
        properties.add("file.integrity.chunk-size", () -> CHUNK_SIZE);
        properties.add("server.rsa.keystore-path", () -> directory.resolve("keys/server.p12").toString());
    }

    @Autowired private MockMvc mvc;
    @Autowired private ObjectMapper json;
    @Autowired private JwtTokenProvider jwt;
    @Autowired private UserRepository users;
    @Autowired private EncryptedFileRepository files;
    @Autowired private FileKeyEntryRepository keys;
    @Autowired private JdbcTemplate database;
    @Autowired private CryptoService crypto;
    @Autowired private KeyManagementService keyManagement;

    private static KeyPair userKeyPair;
    private Account owner;

    @BeforeEach
    void createOwner() throws Exception {
        if (userKeyPair == null) {
            userKeyPair = generateUserKeyPair();
        }
        owner = createAccount(userKeyPair);
    }

    @Test
    void storesAnIndependentlyReproducedRootAndServesVerifiedCiphertextToOwnerAndRecipient() throws Exception {
        byte[] plaintext = data(CHUNK_SIZE * 4 + 23);
        EncryptedFile file = upload(plaintext);
        byte[] ciphertext = Files.readAllBytes(blob(file));
        MerkleMetadata metadata = file.getMerkleMetadata();

        assertThat(ciphertext).hasSize(plaintext.length + 16);
        assertThat(metadata).isEqualTo(new MerkleMetadata(1, "SHA-256", CHUNK_SIZE, 5L, referenceRoot(ciphertext)));
        assertThat(Files.size(receipt(file))).isGreaterThan(0);
        assertThat(download(file, owner, "verified")).containsExactly(plaintext);

        Account recipient = createAccount(generateUserKeyPair());
        mvc.perform(get(DOWNLOAD, file.getId()).header(HttpHeaders.AUTHORIZATION, recipient.authorization()))
                .andExpect(status().isBadRequest())
                .andExpect(header().doesNotExist(STATUS_HEADER));
        mvc.perform(post("/api/share").header(HttpHeaders.AUTHORIZATION, owner.authorization())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsBytes(Map.of(
                                "fileId", file.getId(), "recipientUsername", recipient.username()))))
                .andExpect(status().isOk());
        assertThat(download(file, recipient, "verified")).containsExactly(plaintext);
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 21, CHUNK_SIZE - 16, 8 * 1024 * 1024 + 37})
    void verifiesEmptySmallExactBoundaryAndLargeUploads(int length) throws Exception {
        byte[] plaintext = data(length);
        EncryptedFile file = upload(plaintext);
        assertThat(file.getMerkleMetadata().chunkCount()).isEqualTo((length + 16L + CHUNK_SIZE - 1) / CHUNK_SIZE);
        assertThat(download(file, owner, "verified")).isEqualTo(plaintext);
    }

    @Test
    void verifiesStoredCiphertextWithoutTransferringFileOrKeysAndEnforcesSharing() throws Exception {
        EncryptedFile file = upload(data(CHUNK_SIZE * 2 + 19));
        Account recipient = createAccount(generateUserKeyPair());
        byte[] grant = json.writeValueAsBytes(Map.of(
                "fileId", file.getId(), "recipientUsername", recipient.username()));

        mvc.perform(get(INTEGRITY, file.getId())).andExpect(status().isUnauthorized());
        mvc.perform(get(INTEGRITY, file.getId()).header(HttpHeaders.AUTHORIZATION, recipient.authorization()))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.root").doesNotExist());
        mvc.perform(get(INTEGRITY, file.getId()).header(HttpHeaders.AUTHORIZATION, owner.authorization()))
                .andExpect(status().isOk())
                .andExpect(content().contentType(MediaType.APPLICATION_JSON))
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andExpect(header().doesNotExist(HttpHeaders.CONTENT_DISPOSITION))
                .andExpect(header().doesNotExist("X-Encrypted-AES-Key"))
                .andExpect(jsonPath("$.status").value("verified"))
                .andExpect(jsonPath("$.root").value(file.getMerkleMetadata().root()))
                .andExpect(jsonPath("$.chunkCount").value(3));

        mvc.perform(post("/api/share").header(HttpHeaders.AUTHORIZATION, owner.authorization())
                        .contentType(MediaType.APPLICATION_JSON).content(grant))
                .andExpect(status().isOk());
        mvc.perform(get(INTEGRITY, file.getId()).header(HttpHeaders.AUTHORIZATION, recipient.authorization()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.status").value("verified"));
        mvc.perform(delete("/api/share").header(HttpHeaders.AUTHORIZATION, owner.authorization())
                        .contentType(MediaType.APPLICATION_JSON).content(grant))
                .andExpect(status().isOk());
        mvc.perform(get(INTEGRITY, file.getId()).header(HttpHeaders.AUTHORIZATION, recipient.authorization()))
                .andExpect(status().isForbidden());

        byte[] modified = Files.readAllBytes(blob(file));
        modified[CHUNK_SIZE + 1] ^= 1;
        Files.write(blob(file), modified);
        mvc.perform(get(INTEGRITY, file.getId()).header(HttpHeaders.AUTHORIZATION, owner.authorization()))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value("File integrity verification failed"))
                .andExpect(jsonPath("$.root").doesNotExist());
    }

    @ParameterizedTest
    @EnumSource(BlobDamage.class)
    void rejectsTamperedCiphertext(BlobDamage damage) throws Exception {
        EncryptedFile file = upload(data(CHUNK_SIZE * 4 + 23));
        Path blob = blob(file);
        byte[] ciphertext = Files.readAllBytes(blob);
        switch (damage) {
            case MODIFIED_CHUNK -> {
                ciphertext[CHUNK_SIZE + 7] ^= 0x40;
                Files.write(blob, ciphertext);
            }
            case CORRUPTED_GCM_TAG -> {
                ciphertext[ciphertext.length - 1] ^= 1;
                Files.write(blob, ciphertext);
            }
            case MISSING_CHUNK -> {
                System.arraycopy(ciphertext, 2 * CHUNK_SIZE, ciphertext, CHUNK_SIZE,
                        ciphertext.length - 2 * CHUNK_SIZE);
                Files.write(blob, Arrays.copyOf(ciphertext, ciphertext.length - CHUNK_SIZE));
            }
            case REORDERED_CHUNKS -> {
                byte[] first = Arrays.copyOf(ciphertext, CHUNK_SIZE);
                System.arraycopy(ciphertext, CHUNK_SIZE, ciphertext, 0, CHUNK_SIZE);
                System.arraycopy(first, 0, ciphertext, CHUNK_SIZE, CHUNK_SIZE);
                Files.write(blob, ciphertext);
            }
            case TRUNCATED -> Files.write(blob, Arrays.copyOf(ciphertext, ciphertext.length - 1));
            case MISSING_BLOB -> Files.delete(blob);
        }
        expectIntegrityFailure(file);
    }

    @ParameterizedTest
    @ValueSource(strings = {"merkle_version = 2", "merkle_algorithm = 'SHA-1'", "merkle_chunk_size = 512",
            "merkle_chunk_count = 2", "merkle_root = NULL", "iv = 'invalid'"})
    void rejectsChangedMetadata(String change) throws Exception {
        EncryptedFile file = upload(data(CHUNK_SIZE * 4 + 23));
        database.update("UPDATE encrypted_files SET " + change + " WHERE id = ?", file.getId());
        expectIntegrityFailure(file);
    }

    @Test
    void rejectsIncorrectRootAndAPlausibleReplacementRootForAlteredBytes() throws Exception {
        EncryptedFile file = upload(data(CHUNK_SIZE * 4 + 23));
        database.update("UPDATE encrypted_files SET merkle_root = ? WHERE id = ?", "0".repeat(64), file.getId());
        expectIntegrityFailure(file);

        Path blob = blob(file);
        byte[] ciphertext = Files.readAllBytes(blob);
        ciphertext[13] ^= 1;
        Files.write(blob, ciphertext);
        database.update("UPDATE encrypted_files SET merkle_root = ? WHERE id = ?", referenceRoot(ciphertext), file.getId());
        expectIntegrityFailure(file);
    }

    @Test
    void rejectsMissingAndInvalidReceipts() throws Exception {
        EncryptedFile file = upload(data(32));
        Path receipt = receipt(file);
        Files.write(receipt, new byte[] {1, 2, 3});
        expectIntegrityFailure(file);

        Files.delete(receipt);
        expectIntegrityFailure(file);
    }

    @Test
    void rejectsDowngradeEvenIfMetadataIsStrippedAndBlobIsRenamed() throws Exception {
        EncryptedFile file = upload(data(91));
        String legacyLocator = UUID.randomUUID().toString();
        Files.move(blob(file), blob(file).resolveSibling(legacyLocator));
        database.update("""
                UPDATE encrypted_files
                SET stored_filename = ?, merkle_version = NULL, merkle_algorithm = NULL,
                    merkle_chunk_size = NULL, merkle_chunk_count = NULL, merkle_root = NULL
                WHERE id = ?
                """, legacyLocator, file.getId());

        expectIntegrityFailure(file);
    }

    @Test
    void existingEncryptedFileRemainsDownloadableWithExplicitLegacyStatus() throws Exception {
        byte[] plaintext = data(695);
        SecretKey aesKey = crypto.generateAESKey();
        byte[] iv = crypto.generateIV();
        String locator = UUID.randomUUID().toString();
        EncryptedFile legacy = files.saveAndFlush(new EncryptedFile("legacy.bin", locator, (long) plaintext.length,
                MediaType.APPLICATION_OCTET_STREAM_VALUE, crypto.encodeIV(iv), owner.id()));
        Files.write(blob(legacy), crypto.encryptFileAES(plaintext, aesKey, iv));
        keys.saveAndFlush(new FileKeyEntry(legacy.getId(), owner.id(),
                keyManagement.wrapKeyForUser(aesKey, owner.publicKey()), FileKeyEntry.KeyType.OWNER));

        assertThat(files.findById(legacy.getId()).orElseThrow().getMerkleMetadata()).isNull();
        mvc.perform(get(INTEGRITY, legacy.getId()).header(HttpHeaders.AUTHORIZATION, owner.authorization()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("legacy-unverified"))
                .andExpect(jsonPath("$.root").doesNotExist());
        assertThat(download(legacy, owner, "legacy-unverified")).containsExactly(plaintext);
    }

    private EncryptedFile upload(byte[] plaintext) throws Exception {
        MockMultipartFile multipart = new MockMultipartFile("file", "integrity.bin",
                MediaType.APPLICATION_OCTET_STREAM_VALUE, plaintext);
        MockHttpServletResponse response = mvc.perform(multipart("/api/files/upload").file(multipart)
                        .header(HttpHeaders.AUTHORIZATION, owner.authorization()))
                .andExpect(status().isOk())
                .andReturn().getResponse();
        return files.findById(json.readTree(response.getContentAsByteArray()).get("fileId").longValue()).orElseThrow();
    }

    private byte[] download(EncryptedFile file, Account account, String expectedStatus) throws Exception {
        MockHttpServletResponse response = mvc.perform(get(DOWNLOAD, file.getId())
                        .header(HttpHeaders.AUTHORIZATION, account.authorization()))
                .andExpect(status().isOk())
                .andExpect(header().string(STATUS_HEADER, expectedStatus))
                .andExpect(header().string("X-Original-Filename", file.getOriginalFilename()))
                .andExpect(header().string("X-IV", file.getIv()))
                .andExpect(content().contentType(MediaType.APPLICATION_OCTET_STREAM))
                .andReturn().getResponse();
        SecretKey key = crypto.decryptAESKeyWithRSA(response.getHeader("X-Encrypted-AES-Key"), account.privateKey());
        return crypto.decryptFileAES(response.getContentAsByteArray(), key, crypto.decodeIV(response.getHeader("X-IV")));
    }

    private void expectIntegrityFailure(EncryptedFile file) throws Exception {
        mvc.perform(get(DOWNLOAD, file.getId())
                        .header(HttpHeaders.AUTHORIZATION, owner.authorization())
                        .accept(MediaType.APPLICATION_OCTET_STREAM))
                .andExpect(status().isConflict())
                .andExpect(content().contentType(MediaType.APPLICATION_JSON))
                .andExpect(header().doesNotExist(STATUS_HEADER))
                .andExpect(header().doesNotExist(HttpHeaders.CONTENT_DISPOSITION))
                .andExpect(jsonPath("$.error").value("File integrity verification failed"));
    }

    private Account createAccount(KeyPair userKeys) {
        String username = "test-" + UUID.randomUUID();
        String publicKey = Base64.getEncoder().encodeToString(userKeys.getPublic().getEncoded());
        User user = users.saveAndFlush(new User(username, username + "@example.test", "unused", publicKey));
        return new Account(user.getId(), username, publicKey, userKeys.getPrivate(),
                "Bearer " + jwt.generateToken(user.getId(), username));
    }

    private static KeyPair generateUserKeyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    private static Path blob(EncryptedFile file) {
        return directory.resolve("uploads").resolve(file.getStoredFilename());
    }

    private static Path receipt(EncryptedFile file) {
        return directory.resolve("keys/merkle-receipts").resolve(file.getId() + ".sig");
    }

    private static byte[] data(int size) {
        byte[] result = new byte[size];
        new Random(42).nextBytes(result);
        return result;
    }

    private static String referenceRoot(byte[] ciphertext) throws Exception {
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        List<byte[]> level = new ArrayList<>();
        for (int offset = 0; offset < ciphertext.length; offset += CHUNK_SIZE) {
            sha256.update((byte) 0);
            sha256.update(ciphertext, offset, Math.min(CHUNK_SIZE, ciphertext.length - offset));
            level.add(sha256.digest());
        }
        while (level.size() > 1) {
            List<byte[]> next = new ArrayList<>();
            for (int index = 0; index < level.size(); index += 2) {
                byte[] left = level.get(index);
                if (index + 1 == level.size()) {
                    next.add(left);
                } else {
                    sha256.update((byte) 1);
                    sha256.update(left);
                    next.add(sha256.digest(level.get(index + 1)));
                }
            }
            level = next;
        }
        return HexFormat.of().formatHex(level.get(0));
    }

    private enum BlobDamage {
        MODIFIED_CHUNK, CORRUPTED_GCM_TAG, MISSING_CHUNK, REORDERED_CHUNKS, TRUNCATED, MISSING_BLOB
    }

    private record Account(Long id, String username, String publicKey, PrivateKey privateKey, String authorization) {}
}
