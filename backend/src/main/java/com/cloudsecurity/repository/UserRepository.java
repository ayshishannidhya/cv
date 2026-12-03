package com.cloudsecurity.repository;

import com.cloudsecurity.model.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface UserRepository extends JpaRepository<User, Long> {
    boolean existsByIdAndUsername(Long id, String username);
    Optional<User> findByUsername(String username);
    Optional<User> findByEmail(String email);
    boolean existsByUsername(String username);
    boolean existsByEmail(String email);

    @Modifying
    @Query("""
            update User account set account.passwordHash = :upgraded
            where account.id = :id and account.passwordHash = :previous
            """)
    int upgradePasswordHash(@Param("id") long userId, @Param("previous") String previous,
                            @Param("upgraded") String upgraded);
}
