package com.cloudsecurity.service;

import com.cloudsecurity.exception.FileIntegrityException;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class MerkleTreeTest {

    @Test
    void hashesEmptyStreamWithSeparateDomain() throws Exception {
        assertTree(new byte[0], 4, 0, "dbc1b4c900ffe48d575b5da5c638040125f65db0fe3e24494b76ea986457d986");
    }

    @Test
    void usesTheShortChunkAsTheOnlyLeaf() throws Exception {
        assertTree(new byte[] {1, 2, 3}, 4, 1,
                "054edec1d0211f624fed0cbca9d4f9400b0e491c43742af2c5b0abebf0c990d8");
    }

    @Test
    void promotesAnUnpairedNodeAndHashesAShortFinalChunk() throws Exception {
        byte[] input = new byte[11];
        IntStream.range(0, input.length).forEach(i -> input[i] = (byte) i);
        assertTree(input, 2, 6, "e97f1988af77b59b7175e6331545fd76eafa8a0cc7cdf84738880544986a7cf1");
    }

    @Test
    void rejectsStreamsThatExceedTheExpectedSize() {
        ByteArrayOutputStream copy = new ByteArrayOutputStream();
        assertThatThrownBy(() -> MerkleTree.copyAndHash(new ByteArrayInputStream(new byte[4]), copy, 2, 3))
                .isInstanceOf(FileIntegrityException.class);
        assertThat(copy.size()).isLessThanOrEqualTo(3);
    }

    private void assertTree(byte[] input, int chunkSize, long chunkCount, String expectedRoot) throws Exception {
        ByteArrayOutputStream copy = new ByteArrayOutputStream();
        MerkleTree.Result tree = MerkleTree.copyAndHash(new ByteArrayInputStream(input), copy, chunkSize);
        assertThat(tree.root()).isEqualTo(expectedRoot);
        assertThat(tree.chunkCount()).isEqualTo(chunkCount);
        assertThat(tree.byteCount()).isEqualTo(input.length);
        assertThat(copy.toByteArray()).containsExactly(input);
    }
}
