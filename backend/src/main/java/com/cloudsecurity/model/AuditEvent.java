package com.cloudsecurity.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import org.hibernate.annotations.Immutable;

import java.time.Instant;

@Entity
@Immutable
@Table(name = "audit_events", indexes = {
        @Index(name = "audit_actor_history_idx", columnList = "actor_user_id, occurred_at DESC, id DESC"),
        @Index(name = "audit_owner_history_idx", columnList = "owner_user_id, occurred_at DESC, id DESC"),
        @Index(name = "audit_recipient_history_idx", columnList = "recipient_user_id, occurred_at DESC, id DESC")
})
public class AuditEvent {
    public enum EventType {
        FILE_UPLOADED, FILE_SHARED, FILE_DOWNLOADED, ACCESS_REVOKED, FILE_DELETED, SIGN_IN, ACCOUNT_CREATED
    }

    public enum Outcome {
        AUTHORIZED, SUCCESS, DENIED, FAILED, INTEGRITY_FAILED
    }

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 32)
    private EventType eventType;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 24)
    private Outcome outcome;

    @Column(name = "occurred_at", nullable = false)
    private Instant occurredAt;

    @Column(name = "actor_user_id")
    private Long actorUserId;

    @Column(name = "owner_user_id")
    private Long ownerUserId;

    @Column(name = "recipient_user_id")
    private Long recipientUserId;

    private Long fileId;

    @Column(columnDefinition = "TEXT")
    private String filename;

    protected AuditEvent() {
    }

    public AuditEvent(EventType eventType, Outcome outcome, Long actorUserId,
                      Long ownerUserId, Long recipientUserId, Long fileId, String filename) {
        this.eventType = eventType;
        this.outcome = outcome;
        this.occurredAt = Instant.now();
        this.actorUserId = actorUserId;
        this.ownerUserId = ownerUserId;
        this.recipientUserId = recipientUserId;
        this.fileId = fileId;
        this.filename = filename;
    }

    public Long getId() { return id; }
    public EventType getEventType() { return eventType; }
    public Outcome getOutcome() { return outcome; }
    public Instant getOccurredAt() { return occurredAt; }
    public Long getActorUserId() { return actorUserId; }
    public Long getOwnerUserId() { return ownerUserId; }
    public Long getRecipientUserId() { return recipientUserId; }
    public Long getFileId() { return fileId; }
    public String getFilename() { return filename; }
}
