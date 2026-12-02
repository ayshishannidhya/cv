package com.cloudsecurity.model;

import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;

@Embeddable
public record MerkleMetadata(
        @Column(name = "merkle_version") Integer version,
        @Column(name = "merkle_algorithm", length = 16) String algorithm,
        @Column(name = "merkle_chunk_size") Integer chunkSize,
        @Column(name = "merkle_chunk_count") Long chunkCount,
        @Column(name = "merkle_root", length = 64) String root
) {}
