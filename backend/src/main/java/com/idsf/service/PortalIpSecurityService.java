package com.idsf.service;

import com.idsf.security.IpMatcher;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.ConnectionCallback;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Tracks portal authentication attempts with resolved client IP addresses and temporarily blocks
 * non-exempt source IPs after repeated failed login/MFA attempts (default >= 3 within 15 minutes).
 */
@Service
public class PortalIpSecurityService {

    public static final int DEFAULT_FAILED_THRESHOLD = 3;
    public static final int DEFAULT_WINDOW_MINUTES = 15;

    private final JdbcTemplate jdbc;
    private final ObjectProvider<BlockedEntityService> blocklistProvider;
    private final ObjectProvider<AlertNotificationService> notificationsProvider;
    private final int loginBlockMinutes;
    private final IpMatcher exemptCidrs;

    public PortalIpSecurityService(
            JdbcTemplate jdbc,
            ObjectProvider<BlockedEntityService> blocklistProvider,
            ObjectProvider<AlertNotificationService> notificationsProvider,
            @Value("${IDSF_LOGIN_BLOCK_MINUTES:15}") int loginBlockMinutes,
            @Value("${IDSF_PORTAL_BLOCK_EXEMPT_CIDRS:127.0.0.0/8,::1}") String exemptCidrsRaw) {
        this.jdbc = jdbc;
        this.blocklistProvider = blocklistProvider;
        this.notificationsProvider = notificationsProvider;
        this.loginBlockMinutes = Math.max(1, loginBlockMinutes);
        this.exemptCidrs = new IpMatcher(exemptCidrsRaw);
    }

    public boolean isIpBlocked(String clientIp) {
        return findActiveIpBlock(clientIp).isPresent();
    }

    public Optional<ActiveIpBlock> findActiveIpBlock(String clientIp) {
        if (clientIp == null || clientIp.isBlank() || "unknown".equals(clientIp) || !tableExists("blocked_entities")) {
            return Optional.empty();
        }
        boolean hasExpiry = hasColumn("blocked_entities", "expires_at");
        Instant now = Instant.now();
        String sql = hasExpiry
                ? """
                SELECT expires_at, reason
                FROM blocked_entities
                WHERE target_type = 'IP'
                  AND active = TRUE
                  AND (expires_at IS NULL OR expires_at > ?)
                  AND lower(target_value) = lower(?)
                ORDER BY expires_at DESC NULLS FIRST
                LIMIT 1
                """
                : """
                SELECT NULL AS expires_at, reason
                FROM blocked_entities
                WHERE target_type = 'IP'
                  AND active = TRUE
                  AND lower(target_value) = lower(?)
                LIMIT 1
                """;
        List<ActiveIpBlock> rows = hasExpiry
                ? jdbc.query(
                        sql,
                        (rs, rowNum) -> new ActiveIpBlock(
                                clientIp.strip(),
                                rs.getTimestamp("expires_at") == null ? null : rs.getTimestamp("expires_at").toInstant(),
                                rs.getString("reason")),
                        Timestamp.from(now),
                        clientIp.strip())
                : jdbc.query(
                        sql,
                        (rs, rowNum) -> new ActiveIpBlock(clientIp.strip(), null, rs.getString("reason")),
                        clientIp.strip());
        return rows.isEmpty() ? Optional.empty() : Optional.of(rows.getFirst());
    }

    public boolean isPortalBlockExempt(String clientIp) {
        if (clientIp == null || clientIp.isBlank() || "unknown".equals(clientIp)) {
            return true;
        }
        return IpMatcher.isLoopback(clientIp) || exemptCidrs.matches(clientIp);
    }

    @Transactional
    public void recordBlockedAccessAttempt(String clientIp, ActiveIpBlock block) {
        String expiryText = block != null && block.expiresAt() != null ? block.expiresAt().toString() : "manual-unblock";
        String details = String.format(
                "{\"clientIp\":\"%s\",\"expiresAt\":\"%s\"}",
                escapeJson(clientIp),
                escapeJson(expiryText));
        if (tableExists("audit_logs")) {
            boolean postgres = isPostgresql();
            String detailsExpr = postgres ? "?::jsonb" : "?";
            jdbc.update(
                    """
                    INSERT INTO audit_logs (id, actor_username, action, resource_type, resource_id, details, created_at)
                    VALUES (?, ?, 'PORTAL_BLOCKED_IP_REJECTED', 'auth', ?, %s, ?)
                    """.formatted(detailsExpr),
                    UUID.randomUUID(),
                    "ip:" + clientIp,
                    clientIp,
                    details,
                    Timestamp.from(Instant.now()));
        }
        recordTenantAccessEvent("ip:" + clientIp, "PORTAL_BLOCKED_IP_REJECTED", details);
    }

    @Transactional
    public void recordLoginSuccess(String username, String clientIp) {
        if (clientIp == null || clientIp.isBlank()) {
            return;
        }
        String details = String.format(
                "{\"clientIp\":\"%s\",\"username\":\"%s\"}",
                escapeJson(clientIp),
                escapeJson(username));
        recordTenantAccessEvent(username, "LOGIN_SUCCESS", details);
    }

    @Transactional
    public boolean recordFailedAttempt(String username, String clientIp, String reason) {
        if (clientIp == null || clientIp.isBlank() || "unknown".equals(clientIp)) {
            return false;
        }
        String safeUser = username == null ? "unknown" : username.strip();
        String details = String.format(
                "{\"clientIp\":\"%s\",\"username\":\"%s\",\"reason\":\"%s\"}",
                escapeJson(clientIp),
                escapeJson(safeUser),
                escapeJson(reason == null ? "Invalid credentials" : reason));
        recordTenantAccessEvent(safeUser, "LOGIN_FAILED", details);

        if (isPortalBlockExempt(clientIp)) {
            return false;
        }
        if (!tableExists("blocked_entities") || !tableExists("tenant_audit_logs")) {
            return false;
        }

        List<UUID> targetOrgs = resolveOrganizationScope(safeUser);
        if (targetOrgs.isEmpty()) {
            return false;
        }

        int threshold = resolveThreshold(targetOrgs.getFirst());
        int windowMinutes = resolveWindowMinutes(targetOrgs.getFirst());
        Instant since = computeWindowStart(clientIp, windowMinutes, targetOrgs);
        int recentFailures = countRecentFailuresForIp(clientIp, since);
        if (recentFailures < threshold) {
            return false;
        }

        BlockedEntityService blocklist = blocklistProvider.getIfAvailable();
        if (blocklist == null) {
            return false;
        }
        Instant expiresAt = Instant.now().plus(loginBlockMinutes, ChronoUnit.MINUTES);
        String blockReason = String.format(
                "Auto-blocked IP for %dm after %d failed login attempts (%s) until %s",
                loginBlockMinutes,
                recentFailures,
                safeUser,
                expiresAt);
        boolean newlyBlocked = false;
        for (UUID orgId : targetOrgs) {
            boolean inserted = blocklist.blockAutomatic(
                    orgId, "IP", clientIp, blockReason, null, recentFailures, expiresAt);
            if (inserted) {
                newlyBlocked = true;
                notifyAdmins(orgId, clientIp, safeUser, recentFailures, windowMinutes, expiresAt);
            }
        }
        return newlyBlocked;
    }

    private void notifyAdmins(
            UUID organizationId, String clientIp, String username, int attempts, int windowMinutes, Instant expiresAt) {
        AlertNotificationService notifications = notificationsProvider.getIfAvailable();
        if (notifications == null) {
            return;
        }
        notifications.sendPortalIpBlockAlert(organizationId, clientIp, username, attempts, windowMinutes, expiresAt);
    }

    private Instant computeWindowStart(String clientIp, int windowMinutes, List<UUID> orgIds) {
        Instant windowStart = Instant.now().minus(windowMinutes, ChronoUnit.MINUTES);
        BlockedEntityService blocklist = blocklistProvider.getIfAvailable();
        if (blocklist != null) {
            for (UUID orgId : orgIds) {
                Instant unblocked = blocklist.latestUnblockedAt(orgId, "IP", clientIp);
                if (unblocked != null && unblocked.isAfter(windowStart)) {
                    windowStart = unblocked;
                }
            }
        }
        Instant lastSuccess = latestLoginSuccessFromIp(clientIp);
        if (lastSuccess != null && lastSuccess.isAfter(windowStart)) {
            windowStart = lastSuccess;
        }
        Instant lastExpiredBlock = latestExpiredBlockForIp(clientIp);
        if (lastExpiredBlock != null && lastExpiredBlock.isAfter(windowStart)) {
            windowStart = lastExpiredBlock;
        }
        return windowStart;
    }

    private Instant latestExpiredBlockForIp(String clientIp) {
        if (!tableExists("blocked_entities") || !hasColumn("blocked_entities", "expires_at")) {
            return null;
        }
        List<Timestamp> rows = jdbc.query(
                """
                SELECT MAX(expires_at) AS latest
                FROM blocked_entities
                WHERE target_type = 'IP'
                  AND lower(target_value) = lower(?)
                  AND expires_at IS NOT NULL
                  AND expires_at <= ?
                """,
                (rs, rowNum) -> rs.getTimestamp("latest"),
                clientIp.strip(),
                Timestamp.from(Instant.now()));
        if (rows.isEmpty() || rows.getFirst() == null) {
            return null;
        }
        return rows.getFirst().toInstant();
    }

    private Instant latestLoginSuccessFromIp(String clientIp) {
        if (!tableExists("audit_logs")) {
            return null;
        }
        boolean postgres = isPostgresql();
        String sql = postgres
                ? """
                SELECT MAX(created_at) AS latest
                FROM audit_logs
                WHERE action = 'LOGIN_SUCCESS'
                  AND details->>'clientIp' = ?
                """
                : """
                SELECT MAX(created_at) AS latest
                FROM audit_logs
                WHERE action = 'LOGIN_SUCCESS'
                  AND CAST(details AS VARCHAR(2000)) LIKE ?
                """;
        String param = postgres ? clientIp.strip() : "%\"clientIp\":\"" + escapeJson(clientIp) + "\"%";
        List<Timestamp> rows = jdbc.query(sql, (rs, rowNum) -> rs.getTimestamp("latest"), param);
        if (rows.isEmpty() || rows.getFirst() == null) {
            return null;
        }
        return rows.getFirst().toInstant();
    }

    private int countRecentFailuresForIp(String clientIp, Instant since) {
        if (!tableExists("audit_logs")) {
            return 0;
        }
        boolean postgres = isPostgresql();
        String sql = postgres
                ? """
                SELECT COUNT(*)
                FROM audit_logs
                WHERE action IN ('LOGIN_FAILED', 'MFA_FAILED')
                  AND created_at >= ?
                  AND details->>'clientIp' = ?
                """
                : """
                SELECT COUNT(*)
                FROM audit_logs
                WHERE action IN ('LOGIN_FAILED', 'MFA_FAILED')
                  AND created_at >= ?
                  AND CAST(details AS VARCHAR(2000)) LIKE ?
                """;
        String param = postgres ? clientIp.strip() : "%\"clientIp\":\"" + escapeJson(clientIp) + "\"%";
        Integer count = jdbc.queryForObject(sql, Integer.class, Timestamp.from(since), param);
        return count == null ? 0 : count;
    }

    private int resolveThreshold(UUID organizationId) {
        if (!tableExists("organization_response_policies")) {
            return DEFAULT_FAILED_THRESHOLD;
        }
        List<Integer> values = jdbc.query(
                "SELECT ip_repeat_threshold FROM organization_response_policies WHERE organization_id = ?",
                (rs, rowNum) -> rs.getInt(1),
                organizationId);
        if (values.isEmpty() || values.getFirst() == null || values.getFirst() < DEFAULT_FAILED_THRESHOLD) {
            return DEFAULT_FAILED_THRESHOLD;
        }
        return values.getFirst();
    }

    private int resolveWindowMinutes(UUID organizationId) {
        if (!tableExists("organization_response_policies")) {
            return DEFAULT_WINDOW_MINUTES;
        }
        List<Integer> values = jdbc.query(
                "SELECT window_minutes FROM organization_response_policies WHERE organization_id = ?",
                (rs, rowNum) -> rs.getInt(1),
                organizationId);
        return values.isEmpty() || values.getFirst() == null ? DEFAULT_WINDOW_MINUTES : values.getFirst();
    }

    private List<UUID> resolveOrganizationScope(String username) {
        Set<UUID> orgs = new LinkedHashSet<>();
        if (username != null && !username.isBlank()
                && tableExists("users") && tableExists("organization_memberships")) {
            orgs.addAll(jdbc.query(
                    """
                    SELECT m.organization_id
                    FROM organization_memberships m
                    JOIN users u ON u.id = m.user_id
                    WHERE u.username = ?
                    """,
                    (rs, rowNum) -> rs.getObject(1, UUID.class),
                    username));
        }
        if (orgs.isEmpty() && tableExists("organizations")) {
            orgs.addAll(jdbc.query(
                    "SELECT id FROM organizations LIMIT 5",
                    (rs, rowNum) -> rs.getObject(1, UUID.class)));
        }
        return new ArrayList<>(orgs);
    }

    private void recordTenantAccessEvent(String username, String action, String detailsJson) {
        if (!tableExists("tenant_audit_logs")) {
            return;
        }
        List<UUID> orgIds = resolveOrganizationScope(username);
        if (orgIds.isEmpty()) {
            return;
        }
        UUID actorId = tableExists("users")
                ? jdbc.query(
                        "SELECT id FROM users WHERE username = ?",
                        result -> result.next() ? result.getObject(1, UUID.class) : null,
                        username)
                : null;
        boolean postgres = isPostgresql();
        String detailsExpr = postgres ? "?::jsonb" : "?";
        String safeUser = username == null || username.isBlank() ? "unknown" : username.strip();
        for (UUID orgId : orgIds) {
            jdbc.update(
                    """
                    INSERT INTO tenant_audit_logs
                        (organization_id, actor_id, actor_username, action, resource_type, resource_id, details)
                    VALUES (?, ?, ?, ?, 'auth', ?, %s)
                    """.formatted(detailsExpr),
                    orgId,
                    actorId,
                    safeUser,
                    action,
                    safeUser,
                    detailsJson);
        }
    }

    private boolean isPostgresql() {
        return Boolean.TRUE.equals(jdbc.execute((ConnectionCallback<Boolean>) connection ->
                "PostgreSQL".equalsIgnoreCase(connection.getMetaData().getDatabaseProductName())));
    }

    private boolean tableExists(String tableName) {
        return Boolean.TRUE.equals(jdbc.execute((ConnectionCallback<Boolean>) connection -> {
            var meta = connection.getMetaData();
            try (var rs = meta.getTables(connection.getCatalog(), null, tableName, new String[]{"TABLE"})) {
                if (rs.next()) {
                    return true;
                }
            }
            try (var rs = meta.getTables(connection.getCatalog(), null, tableName.toUpperCase(Locale.ROOT), new String[]{"TABLE"})) {
                return rs.next();
            }
        }));
    }

    private boolean hasColumn(String tableName, String columnName) {
        return Boolean.TRUE.equals(jdbc.execute((ConnectionCallback<Boolean>) connection -> {
            var meta = connection.getMetaData();
            try (var rs = meta.getColumns(connection.getCatalog(), null, tableName, columnName)) {
                if (rs.next()) {
                    return true;
                }
            }
            try (var rs = meta.getColumns(connection.getCatalog(), null, tableName.toUpperCase(Locale.ROOT), columnName.toUpperCase(Locale.ROOT))) {
                return rs.next();
            }
        }));
    }

    private static String escapeJson(String value) {
        return value == null ? "" : value.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    public record ActiveIpBlock(String clientIp, Instant expiresAt, String reason) {}
}
