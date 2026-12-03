package com.cloudsecurity.e2ee;

import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;

public interface ClientEncryptedFileRepository extends JpaRepository<ClientEncryptedFile, String> {
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select file from ClientEncryptedFile file where file.uid = :uid")
    Optional<ClientEncryptedFile> lockFile(@Param("uid") String uid);

    @Query("""
           select file.uid from ClientEncryptedFile file
           where file.username = :username or exists (
               select grant.id from ClientEncryptedGrant grant
               where grant.fileUid = file.uid and grant.username = :username
           )
           """)
    List<String> accessibleCandidates(@Param("username") String username);
}
