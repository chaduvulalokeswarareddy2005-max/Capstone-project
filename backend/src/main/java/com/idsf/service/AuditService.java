package com.idsf.service;

import com.idsf.entity.AuditLog;
import com.idsf.repository.AuditLogRepository;
import java.time.Instant;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuditService {

    private final AuditLogRepository auditLogRepository;
    private final JdbcTemplate jdbc;

    public AuditService(AuditLogRepository auditLogRepository, JdbcTemplate jdbc) {
        this.auditLogRepository = auditLogRepository;
        this.jdbc = jdbc;
    }

    @Transactional
    public void record(String username, String action, String resourceType, String resourceId, String detailsJson) {
        AuditLog log = new AuditLog();
        log.setId(UUID.randomUUID());
        log.setActorUsername(username);
        log.setAction(action);
        log.setResourceType(resourceType);
        log.setResourceId(resourceId);
        log.setDetails(detailsJson == null ? "{}" : detailsJson);
        log.setCreatedAt(Instant.now());
        auditLogRepository.save(log);
    }

    @Transactional
    public void recordTenant(
            UUID organizationId, String username, String action, String resourceType, String resourceId, String detailsJson) {
        jdbc.update(
                """
                INSERT INTO tenant_audit_logs
                    (organization_id, actor_id, actor_username, action, resource_type, resource_id, details)
                SELECT ?, id, ?, ?, ?, ?, ?::jsonb
                FROM users WHERE username = ?
                """,
                organizationId,
                username,
                action,
                resourceType,
                resourceId,
                detailsJson == null ? "{}" : detailsJson,
                username);
    }
}
