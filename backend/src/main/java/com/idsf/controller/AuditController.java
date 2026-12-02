package com.idsf.controller;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import com.idsf.service.TenantAccessService;

@RestController
@RequestMapping("/api/audit")
public class AuditController {

    private final JdbcTemplate jdbc;
    private final TenantAccessService tenantAccess;

    public AuditController(JdbcTemplate jdbc, TenantAccessService tenantAccess) {
        this.jdbc = jdbc;
        this.tenantAccess = tenantAccess;
    }

    @GetMapping
    public List<Map<String, Object>> list(
            @RequestHeader("X-Organization-ID") UUID organizationId, Authentication authentication) {
        tenantAccess.requireRole(organizationId, authentication.getName(), "OWNER", "ADMIN", "AUDITOR");
        return jdbc.queryForList(
                """
                SELECT id, created_at AS "createdAt", actor_username AS "actorUsername", action,
                       resource_type AS "resourceType", resource_id AS "resourceId", details::text AS details
                FROM tenant_audit_logs
                WHERE organization_id = ?
                ORDER BY created_at DESC
                LIMIT 500
                """,
                organizationId);
    }
}
