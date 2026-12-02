package com.cloudsecurity.service;

import com.cloudsecurity.exception.FileIntegrityException;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

final class MerkleTree {

    static final String HASH_ALGORITHM = "SHA-256";
    static final int MAX_CHUNK_SIZE = 16 * 1024 * 1024;

    private static final byte LEAF = 0x00;
    private static final byte PARENT = 0x01;
    private static final byte EMPTY = 0x02;
    private static final int BUFFER_SIZE = 64 * 1024;

    private final MessageDigest parentDigest = sha256();
    private final List<byte[]> levels = new ArrayList<>();

    private MerkleTree() {}

    static Result copyAndHash(InputStream source, OutputStream destination, int chunkSize) throws IOException {
        return copyAndHash(source, destination, chunkSize, Long.MAX_VALUE);
    }

    static Result copyAndHash(InputStream source, OutputStream destination, int chunkSize, long maxBytes)
            throws IOException {
        if (chunkSize < 1 || chunkSize > MAX_CHUNK_SIZE) {
            throw new IllegalArgumentException("Invalid Merkle chunk size");
        }
        MerkleTree tree = new MerkleTree();
        MessageDigest leafDigest = sha256();
        leafDigest.update(LEAF);

        byte[] buffer = new byte[BUFFER_SIZE];
        int leafBytes = 0;
        long chunkCount = 0;
        long byteCount = 0;
        while (true) {
            long remaining = maxBytes - byteCount;
            // Read at most one excess byte so a growing source cannot fill the snapshot disk.
            int readLimit = remaining < buffer.length ? (int) remaining + 1 : buffer.length;
            int size = source.readNBytes(buffer, 0, readLimit);
            if (size == 0) {
                break;
            }
            if (size > remaining) {
                throw new FileIntegrityException();
            }

            destination.write(buffer, 0, size);
            byteCount += size;
            int offset = 0;
            while (offset < size) {
                int amount = Math.min(chunkSize - leafBytes, size - offset);
                leafDigest.update(buffer, offset, amount);
                leafBytes += amount;
                offset += amount;
                if (leafBytes == chunkSize) {
                    tree.addLeaf(leafDigest.digest());
                    chunkCount++;
                    leafDigest.update(LEAF);
                    leafBytes = 0;
                }
            }
        }
        if (leafBytes > 0) {
            tree.addLeaf(leafDigest.digest());
            chunkCount++;
        }
        return new Result(HexFormat.of().formatHex(tree.root()), chunkCount, byteCount);
    }

    private void addLeaf(byte[] hash) {
        // Each slot holds the completed subtree at that height, if one is waiting for a right sibling.
        for (int level = 0; level < levels.size(); level++) {
            byte[] left = levels.get(level);
            if (left == null) {
                levels.set(level, hash);
                return;
            }
            hash = parent(left, hash);
            levels.set(level, null);
        }
        levels.add(hash);
    }

    private byte[] root() {
        if (levels.isEmpty()) {
            parentDigest.update(EMPTY);
            return parentDigest.digest();
        }
        byte[] right = null;
        for (byte[] left : levels) {
            if (left != null) {
                right = right == null ? left : parent(left, right);
            }
        }
        return right;
    }

    private byte[] parent(byte[] left, byte[] right) {
        parentDigest.update(PARENT);
        parentDigest.update(left);
        parentDigest.update(right);
        return parentDigest.digest();
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance(HASH_ALGORITHM);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }

    record Result(String root, long chunkCount, long byteCount) {}
}
