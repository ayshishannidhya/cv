package com.cloudsecurity.e2ee;

import com.cloudsecurity.IntegrationDatabase;
import com.cloudsecurity.e2ee.EncryptedFileProtocol.Deletion;
import com.cloudsecurity.e2ee.EncryptedFileProtocol.Descriptor;
import com.cloudsecurity.e2ee.EncryptedFileProtocol.Envelope;
import com.cloudsecurity.e2ee.EncryptedFileProtocol.Manifest;
import com.cloudsecurity.e2ee.EncryptedFileProtocol.Permissions;
import com.cloudsecurity.e2ee.WitnessClient.Head;
import com.cloudsecurity.e2ee.WitnessClient.Keys;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.web.server.ResponseStatusException;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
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
class ClientEncryptedFileIntegrationTest {
    private static final String FILES = "/api/e2ee/files";
    private static final String FILE = FILES + "/{id}";
    private static final int CHUNK_SIZE = 1024 * 1024;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final byte[] MESSAGE = "CloudVault client encryption test".getBytes(StandardCharsets.UTF_8);

    @TempDir static Path directory;
    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;
    @Autowired JdbcTemplate jdbc;
    @MockBean WitnessClient witness;

    private final Map<String, Head> heads = new ConcurrentHashMap<>();
    private final Map<String, Keys> publicKeys = new ConcurrentHashMap<>();
    private final AtomicBoolean unavailable = new AtomicBoolean();
    private final AtomicBoolean loseAdvanceResponse = new AtomicBoolean();

    @DynamicPropertySource
    static void testProperties(DynamicPropertyRegistry properties) {
        IntegrationDatabase.configure(properties, "client-encrypted");
        properties.add("spring.jpa.hibernate.ddl-auto", () -> "create-drop");
        properties.add("file.upload-dir", () -> directory.resolve("uploads").toString());
        properties.add("server.rsa.keystore-path", () -> directory.resolve("keys/server.p12").toString());
    }

    @BeforeEach
    void setupWitness() {
        when(witness.getKeys(anyString())).thenAnswer(call ->
                Optional.ofNullable(publicKeys.get(call.getArgument(0))));
        when(witness.putKeys(anyString(), any(Keys.class))).thenAnswer(call -> {
            String username = call.getArgument(0);
            Keys proposal = call.getArgument(1);
            Keys prior = publicKeys.putIfAbsent(username, proposal);
            if (prior != null && !prior.equals(proposal)) throw witnessConflict();
            return proposal;
        });
        when(witness.getHead(anyString())).thenAnswer(call -> {
            if (unavailable.get()) throw unavailable();
            return Optional.ofNullable(heads.get(call.getArgument(0)));
        });
        when(witness.putHead(anyString(), any(Head.class))).thenAnswer(call -> {
            if (unavailable.get()) throw unavailable();
            String uid = call.getArgument(0);
            Head proposal = call.getArgument(1);
            heads.compute(uid, (key, prior) -> {
                if (proposal.equals(prior)) return prior;
                if (prior == null && proposal.version() == 1 && proposal.previous().isEmpty()) return proposal;
                if (prior != null && !prior.deleted() && proposal.version() == prior.version() + 1
                        && proposal.previous().equals(prior.digest())) return proposal;
                throw witnessConflict();
            });
            if (loseAdvanceResponse.getAndSet(false)) throw unavailable();
            return proposal;
        });
    }

    @Test
    void verifiesAnOddTreeChunkWithoutReadingOtherChunksAndRejectsAForgedProof() throws Exception {
        Account owner = account();
        Account outsider = account();
        byte[] plaintext = new byte[2 * CHUNK_SIZE + 11];
        RANDOM.nextBytes(plaintext);
        Upload upload = encrypt(owner, uuid(), 1, "", plaintext, null, owner);
        String uid = upload.descriptor.manifest().fileUid();
        mvc.perform(get(FILE, uid)).andExpect(status().isUnauthorized());
        send(FILES, owner, upload).andExpect(status().isOk()).andExpect(jsonPath("$.digest").value(upload.digest));
        mvc.perform(auth(get(FILE, uid), outsider)).andExpect(status().isForbidden());
        mvc.perform(auth(get(FILE + "/chunks/0", uid), outsider)).andExpect(status().isForbidden());
        mvc.perform(auth(get(FILE + "/content", uid), owner)).andExpect(status().isOk())
                .andExpect(content().bytes(upload.content));

        JsonNode oddProof = response(mvc.perform(auth(get(FILE + "/chunks/2", uid), owner))
                .andExpect(status().isOk()).andExpect(jsonPath("$.proof.length()").value(1)));
        byte[] chunk = Base64.getUrlDecoder().decode(oddProof.path("chunk").asText());
        assertThat(chunk).containsExactly(upload.chunks.get(2));
        JsonNode step = oddProof.path("proof").get(0);
        assertThat(step.path("side").asText()).isEqualTo("left");
        assertThat(hex(hash(1, HEX.parseHex(step.path("hash").asText()), hash(0, chunk))))
                .isEqualTo(upload.descriptor.manifest().root());

        String blob = jdbc.queryForObject("SELECT blob FROM client_encrypted_versions WHERE digest = ?",
                String.class, upload.digest);
        Path path = directory.resolve("uploads").resolve("client-encrypted").resolve(blob);
        assertThat(Files.readAllBytes(path)).containsExactly(upload.content);
        try (RandomAccessFile file = new RandomAccessFile(path.toFile(), "rw")) {
            int first = file.readByte();
            file.seek(0);
            file.writeByte(first ^ 1);
        }
        mvc.perform(auth(get(FILE + "/chunks/2", uid), owner)).andExpect(status().isOk());
        mvc.perform(auth(get(FILE + "/chunks/0", uid), owner)).andExpect(status().isConflict());
        share(uid, owner, grant(owner, outsider, upload.descriptor.manifest(), upload.digest))
                .andExpect(status().isNoContent());
        mvc.perform(auth(get(FILE + "/content", uid), outsider)).andExpect(status().isConflict())
                .andExpect(header().doesNotExist("Content-Disposition"));
        assertThat(response(mvc.perform(auth(get("/api/audit"), owner))).path("events").toString())
                .contains("INTEGRITY_FAILED", outsider.username);

        String index = jdbc.queryForObject("SELECT merkle_index FROM client_encrypted_versions WHERE digest = ?",
                String.class, upload.digest);
        int leftSiblingOfOddLeaf = 3 * 64;
        String forgedIndex = index.substring(0, leftSiblingOfOddLeaf)
                + "0".repeat(64) + index.substring(leftSiblingOfOddLeaf + 64);
        jdbc.update("UPDATE client_encrypted_versions SET merkle_index = ? WHERE digest = ?", forgedIndex, upload.digest);
        mvc.perform(auth(get(FILE + "/chunks/2", uid), owner)).andExpect(status().isConflict());
    }

    @Test
    void revocationRequiresNewCiphertextAndProtectsAgainstRestoreOfAnOldValidVersion() throws Exception {
        Account owner = account();
        Account removed = account();
        Account remaining = account();
        String uid = uuid();
        Upload first = encrypt(owner, uid, 1, "", MESSAGE, null, owner);
        send(FILES, owner, first).andExpect(status().isOk());
        Envelope oldGrant = grant(owner, removed, first.descriptor.manifest(), first.digest);
        share(uid, owner, oldGrant).andExpect(status().isNoContent());
        share(uid, owner, grant(owner, remaining, first.descriptor.manifest(), first.digest))
                .andExpect(status().isNoContent());
        share(uid, removed, oldGrant).andExpect(status().isForbidden());
        mvc.perform(auth(get(FILE + "/shares", uid), removed)).andExpect(status().isForbidden());
        mvc.perform(auth(get(FILE + "/content", uid), removed)).andExpect(status().isOk());

        Upload omitsRemainingRecipient = encrypt(owner, uid, 2, first.digest, MESSAGE, removed.username, owner);
        send(FILES + "/" + uid + "/rotate", owner, omitsRemainingRecipient).andExpect(status().isConflict());
        Upload validRotation = encrypt(owner, uid, 2, first.digest, MESSAGE, removed.username, owner, remaining);
        send(FILES + "/" + uid + "/rotate", removed, validRotation).andExpect(status().isForbidden());
        send(FILES + "/" + uid + "/rotate", owner, validRotation).andExpect(status().isOk());
        mvc.perform(auth(get(FILE, uid), removed)).andExpect(status().isForbidden());
        mvc.perform(auth(get(FILE + "/content", uid), removed)).andExpect(status().isForbidden());
        mvc.perform(auth(get(FILE + "/chunks/0", uid), removed)).andExpect(status().isForbidden());
        mvc.perform(auth(get(FILES), removed)).andExpect(status().isOk()).andExpect(content().json("[]"));
        mvc.perform(auth(get(FILE + "/content", uid), remaining)).andExpect(status().isOk())
                .andExpect(content().bytes(validRotation.content));
        mvc.perform(auth(get(FILE + "/content", uid).param("version", "1"), remaining))
                .andExpect(status().isConflict());
        share(uid, owner, oldGrant).andExpect(status().isConflict());
        assertThat(response(mvc.perform(auth(get("/api/audit"), removed))).path("events").toString())
                .contains("FILE_SHARED", "ACCESS_REVOKED", owner.username, removed.username);
        assertThat(response(mvc.perform(auth(get("/api/audit"), owner))).path("events").toString())
                .contains("ACCESS_REVOKED", owner.username, removed.username);

        jdbc.update("DELETE FROM client_encrypted_versions WHERE digest = ?", validRotation.digest);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM client_encrypted_versions WHERE digest = ?",
                Integer.class, first.digest)).isEqualTo(1);
        mvc.perform(auth(get(FILE, uid), owner)).andExpect(status().isConflict());
        mvc.perform(auth(get(FILE + "/content", uid), owner)).andExpect(status().isConflict());
        unavailable.set(true);
        mvc.perform(auth(get(FILE + "/content", uid), owner)).andExpect(status().isServiceUnavailable());
    }

    @Test
    void witnessRejectsKeySubstitutionAndDeletionCannotResurrectAnOlderFile() throws Exception {
        Account owner = account();
        Account recipient = account();
        mvc.perform(auth(post("/api/e2ee/keys/me"), owner).contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(recipient.keys)))
                .andExpect(status().isConflict());
        mvc.perform(auth(get("/api/e2ee/keys").param("username", owner.username), recipient))
                .andExpect(status().isOk()).andExpect(jsonPath("$.signingKey").value(owner.keys.signingKey()));

        Upload original = encrypt(owner, uuid(), 1, "", new byte[0], null, owner);
        String uid = original.descriptor.manifest().fileUid();
        assertThat(original.content).hasSize(16);
        send(FILES, owner, original).andExpect(status().isOk());
        Deletion deletion = new Deletion(1, original.digest,
                sign(owner.signer, fields("CloudVault E2EE delete v1", uid, 1, original.digest)));
        mvc.perform(auth(delete(FILE, uid), recipient).contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(deletion))).andExpect(status().isForbidden());
        mvc.perform(auth(delete(FILE, uid), owner).contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(deletion))).andExpect(status().isNoContent());
        mvc.perform(auth(delete(FILE, uid), owner).contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(deletion))).andExpect(status().isNoContent());
        send(FILES, owner, original).andExpect(status().isConflict());
        mvc.perform(auth(get(FILE + "/content", uid), owner)).andExpect(status().isNotFound());
    }

    @Test
    void metadataOnlyRecipientCannotReadBytesAndCanDeleteWhenExplicitlyAllowed() throws Exception {
        Account owner = account();
        Account recipient = account();
        Account other = account();
        String uid = uuid();
        Upload upload = encrypt(owner, uid, 1, "", MESSAGE, null, owner);
        send(FILES, owner, upload).andExpect(status().isOk());
        Envelope limited = grantV2(owner, recipient, upload, null, new Permissions(false, false, true));
        Envelope altered = new Envelope(limited.username(), limited.enc(), limited.ciphertext(), limited.signature(),
                limited.issuer(), null, Permissions.OWNER);
        share(uid, owner, altered).andExpect(status().isConflict());
        share(uid, owner, limited).andExpect(status().isNoContent());
        share(uid, owner, grant(owner, other, upload.descriptor.manifest(), upload.digest))
                .andExpect(status().isNoContent());
        mvc.perform(auth(get(FILE, uid), recipient)).andExpect(status().isOk())
                .andExpect(jsonPath("$.permissions.download").value(false))
                .andExpect(jsonPath("$.permissions.deleteForEveryone").value(true))
                .andExpect(jsonPath("$.envelope").doesNotExist());
        mvc.perform(auth(get(FILE + "/content", uid), recipient)).andExpect(status().isForbidden());
        mvc.perform(auth(get(FILE + "/chunks/0", uid), recipient)).andExpect(status().isForbidden());
        share(uid, recipient, grantV2(recipient, other, upload, recipient.username, Permissions.DOWNLOAD_ONLY))
                .andExpect(status().isForbidden());
        deleteAs(uid, other, upload).andExpect(status().isForbidden());

        deleteAs(uid, recipient, upload).andExpect(status().isNoContent());
        assertThat(heads.get(uid).deleted()).isTrue();
        assertThat(heads.get(uid).previous()).isEqualTo(upload.digest());
        mvc.perform(auth(get(FILE, uid), owner)).andExpect(status().isNotFound());
        mvc.perform(auth(get(FILE + "/content", uid), other)).andExpect(status().isNotFound());
        assertThat(response(mvc.perform(auth(get("/api/audit"), owner))).path("events").toString())
                .contains("FILE_DELETED", owner.username, recipient.username);
    }

    @Test
    void delegatedGrantCannotEscalateAndExpiresWhenItsParentsPermissionsChange() throws Exception {
        Account owner = account();
        Account delegate = account();
        Account child = account();
        Account outsider = account();
        String uid = uuid();
        Upload upload = encrypt(owner, uid, 1, "", MESSAGE, null, owner);
        send(FILES, owner, upload).andExpect(status().isOk());
        share(uid, owner, grantV2(owner, delegate, upload, null, new Permissions(false, true, false)))
                .andExpect(status().isNoContent());
        share(uid, delegate, grantV2(delegate, child, upload, delegate.username, Permissions.DOWNLOAD_ONLY))
                .andExpect(status().isForbidden());
        share(uid, delegate, grantV2(delegate, child, upload, delegate.username, new Permissions(false, true, false)))
                .andExpect(status().isForbidden());
        share(uid, delegate, grantV2(delegate, child, upload, delegate.username, new Permissions(false, false, true)))
                .andExpect(status().isForbidden());
        Envelope delegated = grantV2(delegate, child, upload, delegate.username, new Permissions(false, false, false));
        share(uid, delegate, delegated).andExpect(status().isNoContent());
        share(uid, child, grantV2(child, outsider, upload, child.username, new Permissions(false, false, false)))
                .andExpect(status().isForbidden());
        mvc.perform(auth(get(FILE + "/share-details", uid), delegate)).andExpect(status().isOk())
                .andExpect(jsonPath("$[0].username").value(child.username))
                .andExpect(jsonPath("$[0].delegatedBy").value(delegate.username));
        mvc.perform(auth(get(FILE + "/content", uid), child)).andExpect(status().isForbidden());
        deleteAs(uid, child, upload).andExpect(status().isForbidden());

        Upload next = encrypt(owner, uid, 2, upload.digest, MESSAGE, null, owner);
        Envelope nextGrant = grantV2(owner, delegate, next, null, Permissions.DOWNLOAD_ONLY);
        Upload changed = withGrants(next, delegate.username, next.descriptor.envelopes().get(0), nextGrant);
        send(FILES + "/" + uid + "/rotate", owner, changed).andExpect(status().isOk());
        mvc.perform(auth(get(FILE, uid), child)).andExpect(status().isForbidden());
        mvc.perform(auth(get(FILE + "/content", uid).param("version", "1"), delegate))
                .andExpect(status().isConflict());
        mvc.perform(auth(get(FILE + "/content", uid), delegate)).andExpect(status().isOk())
                .andExpect(content().bytes(changed.content));
        share(uid, delegate, delegated).andExpect(status().isForbidden());
    }

    @Test
    void revokingADelegateRequiresDroppingItsChildrenAndPreservingSurvivingPermissions() throws Exception {
        Account owner = account();
        Account removed = account();
        Account child = account();
        Account remaining = account();
        String uid = uuid();
        Upload upload = encrypt(owner, uid, 1, "", MESSAGE, null, owner);
        send(FILES, owner, upload).andExpect(status().isOk());
        share(uid, owner, grantV2(owner, removed, upload, null, new Permissions(true, true, false)))
                .andExpect(status().isNoContent());
        share(uid, removed, grantV2(removed, child, upload, removed.username, Permissions.DOWNLOAD_ONLY))
                .andExpect(status().isNoContent());
        mvc.perform(auth(get(FILE, uid), child)).andExpect(status().isOk())
                .andExpect(jsonPath("$.envelope.issuer").value(removed.username))
                .andExpect(jsonPath("$.grantParent.username").value(removed.username));
        mvc.perform(auth(get(FILE + "/content", uid), child)).andExpect(status().isOk());
        Permissions remainingPermissions = new Permissions(false, false, true);
        share(uid, owner, grantV2(owner, remaining, upload, null, remainingPermissions))
                .andExpect(status().isNoContent());

        Upload next = encrypt(owner, uid, 2, upload.digest, MESSAGE, removed.username, owner, remaining);
        String rotate = FILES + "/" + uid + "/rotate";
        send(rotate, owner, next).andExpect(status().isConflict());
        Upload valid = withGrants(next, null, next.descriptor.envelopes().get(0),
                grantV2(owner, remaining, next, null, remainingPermissions));
        send(rotate, owner, valid).andExpect(status().isOk());
        mvc.perform(auth(get(FILE, uid), child)).andExpect(status().isForbidden());
        mvc.perform(auth(get(FILE + "/content", uid), remaining)).andExpect(status().isForbidden());
        deleteAs(uid, remaining, valid).andExpect(status().isNoContent());
    }

    @Test
    void unrelatedRevocationPreservesDelegatedAccessAndItsParent() throws Exception {
        Account owner = account();
        Account parent = account();
        Account child = account();
        Account removed = account();
        String uid = uuid();
        Upload upload = encrypt(owner, uid, 1, "", MESSAGE, null, owner);
        Permissions parentPermissions = new Permissions(true, true, false);
        send(FILES, owner, upload).andExpect(status().isOk());
        share(uid, owner, grantV2(owner, parent, upload, null, parentPermissions))
                .andExpect(status().isNoContent());
        share(uid, parent, grantV2(parent, child, upload, parent.username, Permissions.DOWNLOAD_ONLY))
                .andExpect(status().isNoContent());
        share(uid, owner, grant(owner, removed, upload.descriptor.manifest(), upload.digest))
                .andExpect(status().isNoContent());

        Upload next = encrypt(owner, uid, 2, upload.digest, MESSAGE, removed.username, owner);
        Envelope parentGrant = grantV2(owner, parent, next, null, parentPermissions);
        Envelope promoted = grantV2(owner, child, next, null, Permissions.DOWNLOAD_ONLY);
        String rotate = FILES + "/" + uid + "/rotate";
        send(rotate, owner, withGrants(next, null, next.descriptor.envelopes().get(0), parentGrant, promoted))
                .andExpect(status().isConflict());
        Envelope childGrant = grantV2(owner, child, next, parent.username, Permissions.DOWNLOAD_ONLY);
        send(rotate, owner, withGrants(next, null, next.descriptor.envelopes().get(0), parentGrant, childGrant))
                .andExpect(status().isOk());
        mvc.perform(auth(get(FILE, uid), child)).andExpect(status().isOk())
                .andExpect(jsonPath("$.envelope.issuer").value(owner.username))
                .andExpect(jsonPath("$.envelope.delegatedBy").value(parent.username))
                .andExpect(jsonPath("$.grantParent.username").value(parent.username));
        mvc.perform(auth(get(FILE + "/content", uid), child)).andExpect(status().isOk())
                .andExpect(content().bytes(next.content));
        mvc.perform(auth(get(FILE, uid), removed)).andExpect(status().isForbidden());
    }

    @Test
    void aLostWitnessResponseLeavesAReadableVersionAndAllowsAnIdenticalRetry() throws Exception {
        Account owner = account();
        Upload upload = encrypt(owner, uuid(), 1, "", MESSAGE, null, owner);
        String uid = upload.descriptor.manifest().fileUid();
        loseAdvanceResponse.set(true);
        send(FILES, owner, upload).andExpect(status().isServiceUnavailable());
        mvc.perform(auth(get(FILE, uid), owner)).andExpect(status().isOk())
                .andExpect(jsonPath("$.digest").value(upload.digest));
        send(FILES, owner, upload).andExpect(status().isOk())
                .andExpect(jsonPath("$.digest").value(upload.digest));
    }

    @Test
    void concurrentRevocationsDoNotPublishTwoDifferentHeadsForTheSameVersion() throws Exception {
        Account owner = account();
        Account recipient = account();
        String uid = uuid();
        Upload first = encrypt(owner, uid, 1, "", MESSAGE, null, owner);
        send(FILES, owner, first).andExpect(status().isOk());
        share(uid, owner, grant(owner, recipient, first.descriptor.manifest(), first.digest))
                .andExpect(status().isNoContent());
        Upload left = encrypt(owner, uid, 2, first.digest, MESSAGE, recipient.username, owner);
        Upload right = encrypt(owner, uid, 2, first.digest, MESSAGE, recipient.username, owner);

        String rotate = FILES + "/" + uid + "/rotate";
        CountDownLatch start = new CountDownLatch(1);
        var executor = Executors.newFixedThreadPool(2);
        try {
            var a = executor.submit(rotation(start, rotate, owner, left));
            var b = executor.submit(rotation(start, rotate, owner, right));
            start.countDown();
            assertThat(List.of(a.get(15, TimeUnit.SECONDS), b.get(15, TimeUnit.SECONDS)))
                    .containsExactlyInAnyOrder(200, 409);
        } finally {
            executor.shutdownNow();
        }
        assertThat(heads.get(uid).digest()).isIn(left.digest, right.digest);
        mvc.perform(auth(get(FILE, uid), owner)).andExpect(status().isOk())
                .andExpect(jsonPath("$.manifest.version").value(2));
        mvc.perform(auth(get(FILE, uid), recipient)).andExpect(status().isForbidden());
    }

    private Callable<Integer> rotation(CountDownLatch start, String url, Account owner, Upload upload) {
        return () -> {
            start.await();
            return send(url, owner, upload).andReturn().getResponse().getStatus();
        };
    }

    private Account account() throws Exception {
        String username = "e2ee-" + uuid().substring(0, 12);
        var signing = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var encryption = KeyPairGenerator.getInstance("X25519").generateKeyPair();
        Keys keys = new Keys(rawKey(encryption.getPublic().getEncoded()), rawKey(signing.getPublic().getEncoded()));
        JsonNode session = response(mvc.perform(post("/api/auth/register").contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(Map.of("username", username, "password", "client-crypto-password"))))
                .andExpect(status().isOk()));
        Account account = new Account(username, session.path("token").asText(), signing.getPrivate(), keys);
        mvc.perform(auth(post("/api/e2ee/keys/me"), account).contentType(MediaType.APPLICATION_JSON)
                        .content(json.writeValueAsString(account.keys)))
                .andExpect(status().isOk());
        return account;
    }

    private Upload encrypt(Account owner, String uid, int version, String previous, byte[] plaintext,
                           String removed, Account... recipients) throws Exception {
        byte[] secret = random(32);
        byte[] prefix = random(8);
        List<byte[]> chunks = new ArrayList<>();
        ByteArrayOutputStream content = new ByteArrayOutputStream();
        int count = Math.max(1, (plaintext.length + CHUNK_SIZE - 1) / CHUNK_SIZE);
        for (int i = 0; i < count; i++) {
            byte[] nonce = ByteBuffer.allocate(12).put(prefix).putInt(i).array();
            Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
            aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(secret, "AES"), new GCMParameterSpec(128, nonce));
            aes.updateAAD(fields("CloudVault E2EE chunk v1", uid, version, i));
            int offset = i * CHUNK_SIZE;
            byte[] chunk = aes.doFinal(plaintext, offset, Math.min(CHUNK_SIZE, plaintext.length - offset));
            chunks.add(chunk);
            content.write(chunk);
        }
        Manifest manifest = new Manifest(uid, version, previous, owner.username, "proof-🧪.bin",
                "application/octet-stream", plaintext.length, CHUNK_SIZE, base64(prefix), root(chunks));
        byte[] document = fields("CloudVault E2EE v1", manifest.fileUid(), manifest.version(), manifest.previous(),
                manifest.owner(), manifest.originalName(), manifest.contentType(), manifest.plaintextSize(),
                manifest.chunkSize(), manifest.nonce(), manifest.root());
        String signature = sign(owner.signer, document);
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        digest.update(document);
        String id = hex(digest.digest(Base64.getUrlDecoder().decode(signature)));
        List<Envelope> envelopes = new ArrayList<>();
        for (Account recipient : recipients) envelopes.add(grant(owner, recipient, manifest, id));
        return new Upload(new Descriptor(manifest, signature, envelopes, removed), id, chunks, content.toByteArray());
    }

    private Envelope grant(Account owner, Account recipient, Manifest manifest, String digest) throws Exception {
        String enc = base64(random(32));
        String ciphertext = base64(random(48));
        String signature = sign(owner.signer, fields("CloudVault E2EE grant v1", manifest.fileUid(),
                manifest.version(), digest, recipient.username, enc, ciphertext));
        return new Envelope(recipient.username, enc, ciphertext, signature);
    }

    private Envelope grantV2(Account issuer, Account recipient, Upload upload, String delegatedBy,
                             Permissions permissions) throws Exception {
        Manifest manifest = upload.descriptor.manifest();
        String enc = base64(random(32));
        String ciphertext = base64(random(48));
        String signature = sign(issuer.signer, fields("CloudVault E2EE grant v2", manifest.fileUid(),
                manifest.version(), upload.digest, recipient.username, enc, ciphertext, issuer.username, delegatedBy,
                permissions.download(), permissions.reshare(), permissions.deleteForEveryone()));
        return new Envelope(recipient.username, enc, ciphertext, signature, issuer.username, delegatedBy, permissions);
    }

    private Upload withGrants(Upload upload, String permissionChange, Envelope... grants) {
        Descriptor source = upload.descriptor;
        return new Upload(new Descriptor(source.manifest(), source.signature(), List.of(grants),
                source.revokedUsername(), permissionChange), upload.digest, upload.chunks, upload.content);
    }

    private ResultActions deleteAs(String uid, Account actor, Upload upload) throws Exception {
        int version = upload.descriptor.manifest().version();
        Deletion deletion = new Deletion(version, upload.digest,
                sign(actor.signer, fields("CloudVault E2EE delete v1", uid, version, upload.digest)));
        return mvc.perform(auth(delete(FILE, uid), actor).contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(deletion)));
    }

    private byte[] fields(Object... values) throws Exception {
        return json.writeValueAsString(values).getBytes(StandardCharsets.UTF_8);
    }

    private static String sign(PrivateKey key, byte[] fields) throws Exception {
        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(key);
        signer.update(fields);
        return base64(signer.sign());
    }

    private ResultActions send(String path, Account actor, Upload upload) throws Exception {
        return mvc.perform(auth(multipart(path)
                .file(new MockMultipartFile("ciphertext", "object", "application/octet-stream", upload.content))
                .param("descriptor", json.writeValueAsString(upload.descriptor)), actor));
    }

    private ResultActions share(String uid, Account actor, Envelope envelope) throws Exception {
        return mvc.perform(auth(post(FILE + "/shares", uid), actor).contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(envelope)));
    }

    private MockHttpServletRequestBuilder auth(MockHttpServletRequestBuilder request, Account actor) {
        return request.header("Authorization", "Bearer " + actor.token);
    }

    private JsonNode response(ResultActions result) throws Exception {
        return json.readTree(result.andReturn().getResponse().getContentAsByteArray());
    }

    private static String root(List<byte[]> chunks) throws Exception {
        List<byte[]> level = new ArrayList<>();
        for (byte[] chunk : chunks) level.add(hash(0, chunk));
        while (level.size() > 1) {
            List<byte[]> next = new ArrayList<>();
            for (int at = 0; at < level.size(); at += 2) {
                next.add(at + 1 == level.size() ? level.get(at) : hash(1, level.get(at), level.get(at + 1)));
            }
            level = next;
        }
        return hex(level.get(0));
    }

    private static final HexFormat HEX = HexFormat.of();

    private static byte[] hash(int prefix, byte[]... contents) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        digest.update((byte) prefix);
        for (byte[] content : contents) digest.update(content);
        return digest.digest();
    }

    private static String hex(byte[] bytes) { return HEX.formatHex(bytes); }

    private static String rawKey(byte[] spki) {
        return base64(Arrays.copyOfRange(spki, spki.length - 32, spki.length));
    }

    private static byte[] random(int size) {
        byte[] result = new byte[size];
        RANDOM.nextBytes(result);
        return result;
    }

    private static String base64(byte[] bytes) { return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes); }

    private static String uuid() { return UUID.randomUUID().toString(); }

    private ResponseStatusException unavailable() {
        return new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "The freshness witness is unavailable");
    }

    private ResponseStatusException witnessConflict() {
        return new ResponseStatusException(HttpStatus.CONFLICT, "Witness conflict");
    }

    private record Account(String username, String token, PrivateKey signer, Keys keys) {}
    private record Upload(Descriptor descriptor, String digest, List<byte[]> chunks, byte[] content) {}
}
