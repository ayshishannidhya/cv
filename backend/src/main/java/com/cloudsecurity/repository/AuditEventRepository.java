package com.cloudsecurity.repository;

import com.cloudsecurity.model.AuditEvent;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Slice;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.Repository;
import org.springframework.data.repository.query.Param;

public interface AuditEventRepository extends Repository<AuditEvent, Long> {
    AuditEvent save(AuditEvent event);

    @Query("""
            select audit from AuditEvent audit
            where audit.actorUserId = :userId or audit.ownerUserId = :userId or audit.recipientUserId = :userId
            order by audit.occurredAt desc, audit.id desc
            """)
    Slice<AuditEvent> findParticipantEvents(@Param("userId") Long userId, Pageable pageable);
}
