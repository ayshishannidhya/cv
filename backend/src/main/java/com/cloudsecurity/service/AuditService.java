package com.cloudsecurity.service;

import com.cloudsecurity.model.AuditEvent;
import com.cloudsecurity.model.AuditEvent.EventType;
import com.cloudsecurity.model.AuditEvent.Outcome;
import com.cloudsecurity.model.User;
import com.cloudsecurity.repository.AuditEventRepository;
import com.cloudsecurity.repository.UserRepository;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Slice;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

@Service
public class AuditService {
    private static final int MAX_PAGE_SIZE = 100;

    private final AuditEventRepository auditEvents;
    private final UserRepository users;

    public AuditService(AuditEventRepository auditEvents, UserRepository users) {
        this.auditEvents = auditEvents;
        this.users = users;
    }

    @Transactional
    public void record(EventType type, Outcome outcome, Long actorUserId, Long ownerUserId,
                       Long recipientUserId, Long fileId, String filename) {
        auditEvents.save(new AuditEvent(type, outcome, actorUserId, ownerUserId, recipientUserId, fileId, filename));
    }

    @Transactional(readOnly = true)
    public AuditHistory getHistory(Long userId, int page, int size) {
        if (page < 0 || size < 1) {
            throw new IllegalArgumentException("Page must be nonnegative and size must be positive");
        }
        PageRequest pageRequest = PageRequest.of(page, Math.min(size, MAX_PAGE_SIZE));
        Slice<AuditEvent> history = auditEvents.findParticipantEvents(userId, pageRequest);
        Set<Long> participantIds = history.getContent().stream()
                .flatMap(event -> Stream.of(event.getActorUserId(), event.getOwnerUserId(), event.getRecipientUserId()))
                .filter(Objects::nonNull)
                .collect(Collectors.toSet());

        Map<Long, String> usernames = new HashMap<>();
        for (User user : users.findAllById(participantIds)) {
            usernames.put(user.getId(), user.getUsername());
        }

        List<AuditRecord> events = history.getContent().stream().map(event -> new AuditRecord(
                event.getId(), event.getEventType(), event.getOutcome(), event.getOccurredAt(),
                usernames.get(event.getActorUserId()), usernames.get(event.getOwnerUserId()),
                usernames.get(event.getRecipientUserId()), event.getFileId(), event.getFilename())).toList();
        return new AuditHistory(events, history.hasNext());
    }

    public record AuditHistory(List<AuditRecord> events, boolean hasMore) {}

    public record AuditRecord(Long id, EventType eventType, Outcome outcome, Instant occurredAt,
                              String actorUsername, String ownerUsername, String recipientUsername,
                              Long fileId, String filename) {}
}
