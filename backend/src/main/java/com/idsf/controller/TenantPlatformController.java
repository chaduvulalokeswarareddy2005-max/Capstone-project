package com.idsf.controller;

import com.idsf.entity.UserRole;
import com.idsf.security.JwtService;
import com.idsf.security.SessionCookieService;
import com.idsf.service.TenantAccessService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import jakarta.validation.constraints.Pattern;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.core.Authentication;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api")
public class TenantPlatformController {

    private static final SecureRandom RANDOM = new SecureRandom();
    private final JdbcTemplate jdbc;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final SessionCookieService sessionCookies;
    private final TenantAccessService access;

    public TenantPlatformController(
            JdbcTemplate jdbc,
            PasswordEncoder passwordEncoder,
            JwtService jwtService,
            SessionCookieService sessionCookies,
            TenantAccessService access) {
        this.jdbc = jdbc;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.sessionCookies = sessionCookies;
        this.access = access;
    }

    @PostMapping("/organizations/register")
    @Transactional
    public Map<String, Object> register(
            @Valid @RequestBody RegistrationRequest request, HttpServletResponse response) {
        if (request.password().length() < 14) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Password must contain at least 14 characters");
        }
        UUID userId = UUID.randomUUID();
        UUID organizationId = UUID.randomUUID();
        try {
            jdbc.update(
                    "INSERT INTO users (id, username, password_hash, role, enabled, mfa_enabled, created_at) VALUES (?, ?, ?, ?, TRUE, FALSE, now())",
                    userId,
                    request.username(),
                    passwordEncoder.encode(request.password()),
                    UserRole.ANALYST.name());
            jdbc.update("INSERT INTO organizations (id, name) VALUES (?, ?)", organizationId, request.organizationName());
            jdbc.update(
                    "INSERT INTO organization_memberships (organization_id, user_id, role) VALUES (?, ?, 'OWNER')",
                    organizationId,
                    userId);
            seedDefaultResponsePolicy(organizationId);
            tenantAudit(organizationId, userId, request.username(), "ORGANIZATION_CREATED", "organization", organizationId);
        } catch (org.springframework.dao.DuplicateKeyException exception) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Username is already registered");
        }
        sessionCookies.issue(response, jwtService.issue(userId, request.username(), UserRole.ANALYST));
        return Map.of(
                "username", request.username(),
                "organizationId", organizationId.toString(),
                "role", "OWNER",
                "mfaSetupRequired", true);
    }

    @GetMapping("/organizations")
    public List<Map<String, Object>> organizations(Authentication auth) {
        return jdbc.queryForList(
                """
                SELECT o.id AS "organizationId", o.name, m.role AS "role"
                FROM organizations o
                JOIN organization_memberships m ON m.organization_id = o.id
                JOIN users u ON u.id = m.user_id
                WHERE u.username = ? AND u.enabled = TRUE
                ORDER BY o.name
                """,
                auth.getName());
    }

    private void seedDefaultResponsePolicy(UUID organizationId) {
        Boolean exists = jdbc.execute((org.springframework.jdbc.core.ConnectionCallback<Boolean>) connection -> {
            var meta = connection.getMetaData();
            try (var rs = meta.getTables(connection.getCatalog(), null, "organization_response_policies", new String[]{"TABLE"})) {
                if (rs.next()) {
                    return true;
                }
            }
            try (var rs = meta.getTables(connection.getCatalog(), null, "ORGANIZATION_RESPONSE_POLICIES", new String[]{"TABLE"})) {
                return rs.next();
            }
        });
        if (Boolean.TRUE.equals(exists)) {
            jdbc.update(
                    "INSERT INTO organization_response_policies (organization_id) VALUES (?) ON CONFLICT (organization_id) DO NOTHING",
                    organizationId);
        }
    }

    @PostMapping("/organizations/{organizationId}/invitations")
    @Transactional
    public Map<String, Object> invite(
            @PathVariable UUID organizationId,
            Authentication auth,
            @Valid @RequestBody InvitationRequest request) {
        access.requireRole(organizationId, auth.getName(), "OWNER", "ADMIN");
        UUID inviterId = userId(auth.getName());
        if (jdbc.queryForObject("SELECT COUNT(*) FROM users WHERE username = ?", Integer.class, request.username()) == 0) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Invitee must create an IDSF account first");
        }
        String rawToken = randomToken();
        jdbc.update(
                """
                INSERT INTO organization_invitations
                    (organization_id, invited_username, role, token_hash, expires_at, created_by)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                organizationId,
                request.username(),
                request.role(),
                sha256(rawToken),
                Timestamp.from(Instant.now().plusSeconds(86_400)),
                inviterId);
        tenantAudit(organizationId, inviterId, auth.getName(), "TEAM_INVITATION_CREATED", "invitation", null);
        return Map.of("invitedUsername", request.username(), "role", request.role(), "token", rawToken, "expiresInSeconds", 86_400);
    }

    @PostMapping("/organizations/invitations/accept")
    @Transactional
    public Map<String, Object> acceptInvitation(Authentication auth, @Valid @RequestBody AcceptInvitationRequest request) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                """
                SELECT id, organization_id, invited_username, role
                FROM organization_invitations
                WHERE token_hash = ? AND accepted_at IS NULL AND expires_at > now()
                FOR UPDATE
                """,
                sha256(request.token()));
        if (rows.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invitation is invalid, expired, or already used");
        }
        Map<String, Object> row = rows.get(0);
        if (!auth.getName().equals(row.get("invited_username"))) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Invitation is for another account");
        }
        UUID organizationId = (UUID) row.get("organization_id");
        UUID userId = userId(auth.getName());
        jdbc.update(
                "INSERT INTO organization_memberships (organization_id, user_id, role) VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
                organizationId,
                userId,
                row.get("role"));
        jdbc.update("UPDATE organization_invitations SET accepted_at = now() WHERE id = ?", row.get("id"));
        tenantAudit(organizationId, userId, auth.getName(), "TEAM_INVITATION_ACCEPTED", "membership", userId);
        return Map.of("organizationId", organizationId.toString(), "role", row.get("role"));
    }

    @PostMapping("/organizations/{organizationId}/databases")
    @Transactional
    public Map<String, Object> addDatabase(
            @PathVariable UUID organizationId,
            Authentication auth,
            @Valid @RequestBody DatabaseRequest request) {
        access.requireRole(organizationId, auth.getName(), "OWNER", "ADMIN");
        if (!request.authorizationConfirmed() || request.authorizationReference().trim().length() < 10) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST, "Written customer authorization is required before registering a database");
        }
        UUID databaseId = UUID.randomUUID();
        jdbc.update(
                """
                INSERT INTO monitored_databases
                    (id, organization_id, name, database_type, state, authorization_confirmed, authorization_reference)
                VALUES (?, ?, ?, 'POSTGRESQL', 'PENDING_SETUP', TRUE, ?)
                """,
                databaseId,
                organizationId,
                request.name(),
                request.authorizationReference().trim());
        tenantAudit(
                organizationId,
                userId(auth.getName()),
                auth.getName(),
                "POSTGRES_DATABASE_REGISTERED",
                "monitored_database",
                databaseId);
        return Map.of(
                "id", databaseId.toString(),
                "organizationId", organizationId.toString(),
                "name", request.name(),
                "databaseType", "POSTGRESQL",
                "state", "PENDING_SETUP");
    }

    @GetMapping("/organizations/{organizationId}/databases")
    public List<Map<String, Object>> databases(@PathVariable UUID organizationId, Authentication auth) {
        access.requireRole(organizationId, auth.getName(), "OWNER", "ADMIN", "ANALYST", "AUDITOR");
        return jdbc.queryForList(
                """
                SELECT d.id, d.name, d.database_type AS "databaseType", d.state,
                       o.retention_days AS "retentionDays",
                       d.created_at AS "createdAt"
                FROM monitored_databases d
                JOIN organizations o ON o.id = d.organization_id
                WHERE d.organization_id = ?
                ORDER BY d.created_at DESC
                """,
                organizationId);
    }

    @GetMapping("/organizations/{organizationId}/connectors")
    public List<Map<String, Object>> connectors(@PathVariable UUID organizationId, Authentication auth) {
        access.requireRole(organizationId, auth.getName(), "OWNER", "ADMIN", "ANALYST", "AUDITOR");
        return jdbc.queryForList(
                """
                SELECT c.id, c.database_id AS "databaseId", c.version, c.status,
                       c.enrolled_at AS "enrolledAt", c.last_heartbeat_at AS "lastHeartbeatAt",
                       c.monitoring_status AS "monitoringStatus", c.last_log_file AS "lastLogFile",
                       c.last_log_offset AS "lastLogOffset", c.last_event_at AS "lastEventAt",
                       c.parsing_error_count AS "parsingErrorCount", c.log_gap_count AS "logGapCount",
                       c.duplicate_event_count AS "duplicateEventCount",
                       c.configuration_change_count AS "configurationChangeCount",
                       CASE
                           WHEN c.status = 'REVOKED' THEN 'REVOKED'
                           WHEN c.monitoring_status IN ('DEGRADED', 'ERROR') THEN c.monitoring_status
                           WHEN c.last_heartbeat_at IS NULL OR c.last_heartbeat_at < now() - interval '2 minutes'
                               THEN 'DEGRADED'
                           ELSE c.monitoring_status
                       END AS "healthStatus"
                FROM connector_registrations c
                WHERE c.organization_id = ?
                ORDER BY c.enrolled_at DESC
                """,
                organizationId);
    }

    @PostMapping("/organizations/{organizationId}/connectors/{connectorId}/revoke")
    @Transactional
    public Map<String, Object> revokeConnector(
            @PathVariable UUID organizationId, @PathVariable UUID connectorId, Authentication auth) {
        access.requireRole(organizationId, auth.getName(), "OWNER", "ADMIN");
        int updated = jdbc.update(
                """
                UPDATE connector_registrations
                SET status = 'REVOKED', revoked_at = now()
                WHERE id = ? AND organization_id = ? AND status = 'ACTIVE'
                """,
                connectorId,
                organizationId);
        if (updated != 1) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Active connector not found in this organization");
        }
        tenantAudit(
                organizationId,
                userId(auth.getName()),
                auth.getName(),
                "CONNECTOR_REVOKED",
                "connector",
                connectorId);
        return Map.of("connectorId", connectorId.toString(), "status", "REVOKED");
    }

    @PostMapping("/organizations/{organizationId}/databases/{databaseId}/enrollment")
    @Transactional
    public Map<String, Object> createEnrollment(
            @PathVariable UUID organizationId,
            @PathVariable UUID databaseId,
            Authentication auth) {
        access.requireRole(organizationId, auth.getName(), "OWNER", "ADMIN");
        if (jdbc.queryForObject(
                        "SELECT COUNT(*) FROM monitored_databases WHERE id = ? AND organization_id = ? AND authorization_confirmed = TRUE",
                        Integer.class,
                        databaseId,
                        organizationId)
                != 1) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Authorized PostgreSQL database not found");
        }
        String token = randomToken();
        Instant expires = Instant.now().plusSeconds(900);
        jdbc.update(
                """
                INSERT INTO connector_enrollment_tokens
                    (organization_id, database_id, token_hash, expires_at, created_by)
                VALUES (?, ?, ?, ?, ?)
                """,
                organizationId,
                databaseId,
                sha256(token),
                Timestamp.from(expires),
                userId(auth.getName()));
        tenantAudit(organizationId, userId(auth.getName()), auth.getName(), "CONNECTOR_ENROLLMENT_CREATED", "monitored_database", databaseId);
        return Map.of("token", token, "expiresAt", expires.toString(), "oneTime", true);
    }

    private UUID userId(String username) {
        return jdbc.query(
                "SELECT id FROM users WHERE username = ? AND enabled = TRUE",
                result -> result.next() ? result.getObject(1, UUID.class) : null,
                username);
    }

    private void tenantAudit(UUID organizationId, UUID actorId, String username, String action, String type, UUID resourceId) {
        jdbc.update(
                """
                INSERT INTO tenant_audit_logs (organization_id, actor_id, actor_username, action, resource_type, resource_id)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                organizationId,
                actorId,
                username,
                action,
                type,
                resourceId == null ? null : resourceId.toString());
    }

    static String randomToken() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    static String sha256(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            return java.util.HexFormat.of().formatHex(digest);
        } catch (java.security.NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }

    public record RegistrationRequest(
            @NotBlank @Size(max = 160) String organizationName,
            @NotBlank @Size(min = 3, max = 64) String username,
            @NotBlank @Size(min = 14, max = 256) String password) {}

    public record InvitationRequest(
            @NotBlank @Size(min = 3, max = 64) String username,
            @NotBlank @Pattern(regexp = "ADMIN|ANALYST|AUDITOR") String role) {}

    public record AcceptInvitationRequest(@NotBlank @Size(max = 128) String token) {}

    public record DatabaseRequest(
            @NotBlank @Size(max = 160) String name,
            boolean authorizationConfirmed,
            @NotBlank @Size(max = 500) String authorizationReference) {}

}
