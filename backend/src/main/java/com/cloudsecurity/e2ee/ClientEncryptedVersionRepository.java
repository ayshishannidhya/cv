package com.cloudsecurity.e2ee;

import org.springframework.data.jpa.repository.JpaRepository;

public interface ClientEncryptedVersionRepository extends JpaRepository<ClientEncryptedVersion, String> {}
