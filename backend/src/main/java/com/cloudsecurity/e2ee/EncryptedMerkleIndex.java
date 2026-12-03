package com.cloudsecurity.e2ee;

import com.cloudsecurity.e2ee.EncryptedFileProtocol.Manifest;
import com.cloudsecurity.e2ee.EncryptedFileProtocol.ProofStep;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

final class EncryptedMerkleIndex {
    private static final HexFormat HEX = HexFormat.of();
    private static final int DIGEST_HEX_SIZE = 64;

    private EncryptedMerkleIndex() {}

    static String index(InputStream source, OutputStream destination, Manifest manifest) throws IOException {
        List<byte[]> level = new ArrayList<>(manifest.chunkCount());
        for (int i = 0; i < manifest.chunkCount(); i++) {
            int length = manifest.chunkLength(i);
            byte[] chunk = source.readNBytes(length);
            if (chunk.length != length) throw corrupt();
            destination.write(chunk);
            level.add(leaf(chunk));
        }
        if (source.read() != -1) throw corrupt();

        StringBuilder hashes = new StringBuilder();
        while (level.size() > 1) {
            level.forEach(hash -> hashes.append(HEX.formatHex(hash)));
            List<byte[]> parents = new ArrayList<>((level.size() + 1) / 2);
            for (int index = 0; index < level.size(); index += 2) {
                byte[] left = level.get(index);
                parents.add(index + 1 == level.size() ? left : parent(left, level.get(index + 1)));
            }
            level = parents;
        }
        String root = HEX.formatHex(level.get(0));
        if (!root.equals(manifest.root())) throw corrupt();
        return hashes.append(root).toString();
    }

    static List<ProofStep> proof(String index, int chunkIndex, int chunkCount) {
        List<ProofStep> proof = new ArrayList<>();
        int levelStart = 0;
        int levelSize = chunkCount;
        int cursor = chunkIndex;
        while (levelSize > 1) {
            int sibling = cursor ^ 1;
            if (sibling < levelSize) {
                int position = (levelStart + sibling) * DIGEST_HEX_SIZE;
                if (index == null || position + DIGEST_HEX_SIZE > index.length()) throw corrupt();
                String hash = index.substring(position, position + DIGEST_HEX_SIZE);
                if (!EncryptedFileSignatures.isDigest(hash)) throw corrupt();
                proof.add(new ProofStep(sibling < cursor ? "left" : "right", hash));
            }
            cursor /= 2;
            levelStart += levelSize;
            levelSize = (levelSize + 1) / 2;
        }
        return List.copyOf(proof);
    }

    static void verify(byte[] chunk, List<ProofStep> proof, String expectedRoot) {
        byte[] current = leaf(chunk);
        for (ProofStep step : proof) {
            byte[] sibling = HEX.parseHex(step.hash());
            current = "left".equals(step.side()) ? parent(sibling, current) : parent(current, sibling);
        }
        if (!MessageDigest.isEqual(current, HEX.parseHex(expectedRoot))) throw corrupt();
    }

    private static byte[] leaf(byte[] data) {
        MessageDigest hash = sha256();
        hash.update((byte) 0);
        return hash.digest(data);
    }

    private static byte[] parent(byte[] left, byte[] right) {
        MessageDigest hash = sha256();
        hash.update((byte) 1);
        hash.update(left);
        return hash.digest(right);
    }

    static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException failure) {
            throw new IllegalStateException("SHA-256 is unavailable", failure);
        }
    }

    static IntegrityFailure corrupt() {
        return new IntegrityFailure();
    }

    static final class IntegrityFailure extends ResponseStatusException {
        private IntegrityFailure() {
            super(HttpStatus.CONFLICT, "Encrypted file integrity verification failed");
        }
    }
}
