package com.idsf.controller;

import com.idsf.service.RetentionCleanupService;
import com.idsf.service.TenantAccessService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.ConnectionCallback;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.Authentication;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/organizations/{organizationId}/settings/data-retention")
public class OrganizationRetentionController {

    private final JdbcTemplate jdbc;
    private final TenantAccessService tenantAccess;
    private final RetentionCleanupService cleanup;
    private final boolean enforcementEnabled;

    public OrganizationRetentionController(
            JdbcTemplate jdbc,
            TenantAccessService tenantAccess,
            RetentionCleanupService cleanup,
            @Value("${IDSF_RETENTION_ENFORCEMENT_ENABLED:false}") boolean enforcementEnabled) {
        this.jdbc = jdbc;
        this.tenantAccess = tenantAccess;
        this.cleanup = cleanup;
        this.enforcementEnabled = enforcementEnabled;
    }

    @GetMapping
    public Map<String, Object> getPolicy(
            @PathVariable UUID organizationId, Authentication authentication) {
        tenantAccess.requireRole(organizationId, authentication.getName(), "OWNER", "ADMIN");
        List<Map<String, Object>> rows = jdbc.queryForList(
                """
                SELECT retention_days AS "retentionDays", legal_hold AS "legalHold"
                FROM organizations WHERE id = ?
                """,
                organizationId);
        if (rows.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Organization not found");
        }
        Map<String, Object> policy = rows.getFirst();
        return Map.of(
                "organizationId", organizationId.toString(),
                "retentionDays", ((Number) policy.get("retentionDays")).intValue(),
                "legalHold", Boolean.TRUE.equals(policy.get("legalHold")),
                "enforcementEnabled", enforcementEnabled);
    }

    @PatchMapping
    @Transactional
    public Map<String, Object> updatePolicy(
            @PathVariable UUID organizationId,
            Authentication authentication,
            @Valid @RequestBody RetentionUpdateRequest request) {
        tenantAccess.requireRole(organizationId, authentication.getName(), "OWNER", "ADMIN");
        Map<String, Object> current = policy(organizationId);
        int oldDays = ((Number) current.get("retentionDays")).intValue();
        jdbc.update("UPDATE organizations SET retention_days = ? WHERE id = ?", request.retentionDays(), organizationId);
        insertAudit(
                organizationId,
                authentication.getName(),
                "ORGANIZATION_RETENTION_UPDATED",
                "{\"oldRetentionDays\":" + oldDays + ",\"newRetentionDays\":" + request.retentionDays() + "}");
        return getPolicy(organizationId, authentication);
    }

    @PutMapping("/legal-hold")
    @Transactional
    public Map<String, Object> updateLegalHold(
            @PathVariable UUID organizationId,
            Authentication authentication,
            @Valid @RequestBody LegalHoldRequest request) {
        tenantAccess.requireRole(organizationId, authentication.getName(), "OWNER", "ADMIN");
        Map<String, Object> current = policy(organizationId);
        boolean oldValue = Boolean.TRUE.equals(current.get("legalHold"));
        jdbc.update("UPDATE organizations SET legal_hold = ? WHERE id = ?", request.legalHold(), organizationId);
        if (oldValue != request.legalHold()) {
            insertAudit(
                    organizationId,
                    authentication.getName(),
                    request.legalHold() ? "ORGANIZATION_LEGAL_HOLD_ENABLED" : "ORGANIZATION_LEGAL_HOLD_REMOVED",
                    "{\"oldLegalHold\":" + oldValue + ",\"newLegalHold\":" + request.legalHold() + "}");
        }
        return getPolicy(organizationId, authentication);
    }

    @GetMapping("/preview")
    public Map<String, Object> preview(
            @PathVariable UUID organizationId, Authentication authentication) {
        tenantAccess.requireRole(organizationId, authentication.getName(), "OWNER", "ADMIN");
        return cleanup.preview(organizationId);
    }

    private Map<String, Object> policy(UUID organizationId) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT retention_days AS \"retentionDays\", legal_hold AS \"legalHold\" FROM organizations WHERE id = ?",
                organizationId);
        if (rows.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Organization not found");
        }
        return rows.getFirst();
    }

    private void insertAudit(UUID organizationId, String username, String action, String details) {
        UUID actorId = jdbc.query(
                "SELECT id FROM users WHERE username = ? AND enabled = TRUE",
                result -> result.next() ? result.getObject(1, UUID.class) : null,
                username);
        boolean postgres = Boolean.TRUE.equals(jdbc.execute((ConnectionCallback<Boolean>) connection ->
                "PostgreSQL".equalsIgnoreCase(connection.getMetaData().getDatabaseProductName())));
        String detailsExpression = postgres ? "?::jsonb" : "?";
        jdbc.update(
                """
                INSERT INTO tenant_audit_logs
                    (organization_id, actor_id, actor_username, action, resource_type, resource_id, details)
                VALUES (?, ?, ?, ?, 'organization_settings', ?, %s)
                """.formatted(detailsExpression),
                organizationId,
                actorId,
                username,
                action,
                organizationId.toString(),
                details);
    }

    public record RetentionUpdateRequest(@Min(30) @Max(365) int retentionDays) {}

    public record LegalHoldRequest(boolean legalHold) {}
}
