package com.idsf.dto;

import com.idsf.entity.AuditLog;
import java.time.Instant;
import java.util.UUID;

public record AuditLogDto(
        UUID id, Instant createdAt, String actorUsername, String action, String resourceType, String resourceId, String details) {

    public static AuditLogDto from(AuditLog log) {
        return new AuditLogDto(
                log.getId(),
                log.getCreatedAt(),
                log.getActorUsername(),
                log.getAction(),
                log.getResourceType(),
                log.getResourceId(),
                log.getDetails());
    }
}
