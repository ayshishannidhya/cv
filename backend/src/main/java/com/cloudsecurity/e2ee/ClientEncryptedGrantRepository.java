package com.cloudsecurity.e2ee;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface ClientEncryptedGrantRepository extends JpaRepository<ClientEncryptedGrant, String> {
    List<ClientEncryptedGrant> findAllByVersionDigest(String digest);
}
