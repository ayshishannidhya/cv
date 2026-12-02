package com.cloudsecurity.service;

import com.cloudsecurity.config.ServerKeyConfig;
import com.cloudsecurity.model.EncryptedFile;
import com.cloudsecurity.model.MerkleMetadata;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

class ServerKeyPersistenceTest {

    @TempDir
    Path workspace;

    @Test
    void newServerKeyContextCanUnwrapExistingKeyAndVerifyExistingReceipt() throws Exception {
        CryptoService crypto = new CryptoService();
        ServerKeyConfig firstStartup = startKeyContext();
        var key = crypto.generateAESKey();
        String wrapped = new KeyManagementService(crypto, firstStartup).wrapKeyForServer(key);

        var file = new EncryptedFile("fixture.bin", "merkle-12345678-1234-1234-1234-123456789abc",
                0L, "application/octet-stream", crypto.encodeIV(crypto.generateIV()), 1L);
        file.setId(1L);
        var metadata = new MerkleMetadata(1, "SHA-256", 1024, 1L, "1".repeat(64));
        file.setMerkleMetadata(metadata);
        new FileIntegrityService(firstStartup).signAndStoreReceipt(file);

        ServerKeyConfig restarted = startKeyContext();
        var unwrapped = new KeyManagementService(crypto, restarted).unwrapServerKey(wrapped);
        assertThat(unwrapped.getEncoded()).containsExactly(key.getEncoded());
        assertThat(new FileIntegrityService(restarted).authenticatedMetadata(file)).isEqualTo(metadata);
    }

    private ServerKeyConfig startKeyContext() throws Exception {
        var config = new ServerKeyConfig();
        ReflectionTestUtils.setField(config, "keystorePath", workspace.resolve("server.p12").toString());
        config.init();
        return config;
    }
}
