package com.idsf.service;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.ConnectionCallback;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class BlockedEntityService {

    private static final Pattern SAFE_DB_USER = Pattern.compile("^[A-Za-z0-9_.-]{1,64}$");
    private static final Pattern IPV4_OR_CIDR = Pattern.compile(
            "^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(/([0-9]|[12]\\d|3[0-2]))?$");

    private final JdbcTemplate jdbc;

    public BlockedEntityService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public Map<String, Object> list(UUID organizationId) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                """
                SELECT id, target_type AS "targetType", target_value AS "targetValue", reason AS "reason",
                       blocked_by AS "blockedBy", active AS "active", created_at AS "createdAt",
                       unblocked_at AS "unblockedAt", unblocked_by AS "unblockedBy"
                FROM blocked_entities
                WHERE organization_id = ?
                ORDER BY active DESC, created_at DESC
                """,
                organizationId);
        List<Map<String, Object>> items = new ArrayList<>();
        List<String> pgHbaRules = new ArrayList<>();
        List<String> sqlRevokeStatements = new ArrayList<>();
        for (Map<String, Object> row : rows) {
            Map<String, Object> item = new LinkedHashMap<>(row);
            item.put("id", String.valueOf(row.get("id")));
            items.add(item);
            if (Boolean.TRUE.equals(row.get("active"))) {
                String type = String.valueOf(row.get("targetType"));
                String value = String.valueOf(row.get("targetValue"));
                if ("IP".equals(type)) {
                    String cidr = value.contains("/") ? value : (value.contains(":") ? value + "/128" : value + "/32");
                    pgHbaRules.add(String.format("host    all    all    %-24s reject    # IDSF blocked IP", cidr));
                } else if ("USER".equals(type)) {
                    sqlRevokeStatements.add("ALTER ROLE \"" + value.replace("\"", "\"\"") + "\" NOLOGIN;");
                }
            }
        }
        return Map.of(
                "items", items,
                "pgHbaRules", pgHbaRules,
                "sqlRevokeStatements", sqlRevokeStatements);
    }

    public Set<String> activeBlockKeys(UUID organizationId) {
        if (organizationId == null) {
            return Set.of();
        }
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT target_type, target_value FROM blocked_entities WHERE organization_id = ? AND active = TRUE",
                organizationId);
        Set<String> keys = new HashSet<>();
        for (Map<String, Object> row : rows) {
            String type = String.valueOf(row.get("target_type")).toUpperCase(Locale.ROOT);
            String value = String.valueOf(row.get("target_value")).strip().toLowerCase(Locale.ROOT);
            keys.add(type + ":" + value);
        }
        return keys;
    }

    public boolean isBlocked(Set<String> activeKeys, String dbUser, String clientAddr) {
        if (activeKeys == null || activeKeys.isEmpty()) {
            return false;
        }
        if (dbUser != null && activeKeys.contains("USER:" + dbUser.strip().toLowerCase(Locale.ROOT))) {
            return true;
        }
        return clientAddr != null && activeKeys.contains("IP:" + clientAddr.strip().toLowerCase(Locale.ROOT));
    }

    @Transactional
    public Map<String, Object> block(
            UUID organizationId, String targetType, String targetValue, String reason, String actorUsername) {
        String normalizedType = targetType == null ? "" : targetType.strip().toUpperCase(Locale.ROOT);
        String normalizedValue = targetValue == null ? "" : targetValue.strip();
        if (!"USER".equals(normalizedType) && !"IP".equals(normalizedType)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Target type must be USER or IP");
        }
        if ("USER".equals(normalizedType) && !SAFE_DB_USER.matcher(normalizedValue).matches()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid database username");
        }
        if ("IP".equals(normalizedType) && !isValidIpOrCidr(normalizedValue)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid IP address or CIDR");
        }

        List<Map<String, Object>> existing = jdbc.queryForList(
                """
                SELECT id FROM blocked_entities
                WHERE organization_id = ? AND target_type = ? AND lower(target_value) = lower(?) AND active = TRUE
                """,
                organizationId,
                normalizedType,
                normalizedValue);
        if (!existing.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, normalizedType + " is already blocked");
        }

        UUID id = UUID.randomUUID();
        String safeReason = reason == null ? "" : reason.strip();
        if (safeReason.length() > 450) {
            safeReason = safeReason.substring(0, 450);
        }
        jdbc.update(
                """
                INSERT INTO blocked_entities (id, organization_id, target_type, target_value, reason, blocked_by, active, created_at)
                VALUES (?, ?, ?, ?, ?, ?, TRUE, ?)
                """,
                id,
                organizationId,
                normalizedType,
                normalizedValue,
                safeReason.isBlank() ? null : safeReason,
                actorUsername,
                Timestamp.from(Instant.now()));
        insertAudit(organizationId, actorUsername, "ENTITY_BLOCKED", id.toString(), normalizedType, normalizedValue);
        return list(organizationId);
    }

    @Transactional
    public Map<String, Object> unblock(UUID organizationId, UUID blockId, String actorUsername) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                """
                SELECT target_type, target_value, active
                FROM blocked_entities
                WHERE id = ? AND organization_id = ?
                """,
                blockId,
                organizationId);
        if (rows.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Block rule not found");
        }
        Map<String, Object> row = rows.getFirst();
        if (Boolean.TRUE.equals(row.get("active"))) {
            jdbc.update(
                    """
                    UPDATE blocked_entities
                    SET active = FALSE, unblocked_at = ?, unblocked_by = ?
                    WHERE id = ? AND organization_id = ?
                    """,
                    Timestamp.from(Instant.now()),
                    actorUsername,
                    blockId,
                    organizationId);
            insertAudit(
                    organizationId,
                    actorUsername,
                    "ENTITY_UNBLOCKED",
                    blockId.toString(),
                    String.valueOf(row.get("target_type")),
                    String.valueOf(row.get("target_value")));
        }
        return list(organizationId);
    }

    private void insertAudit(
            UUID organizationId,
            String username,
            String action,
            String resourceId,
            String targetType,
            String targetValue) {
        UUID actorId = jdbc.query(
                "SELECT id FROM users WHERE username = ? AND enabled = TRUE",
                result -> result.next() ? result.getObject(1, UUID.class) : null,
                username);
        boolean postgres = Boolean.TRUE.equals(jdbc.execute((ConnectionCallback<Boolean>) connection ->
                "PostgreSQL".equalsIgnoreCase(connection.getMetaData().getDatabaseProductName())));
        String detailsExpr = postgres ? "?::jsonb" : "?";
        String details = String.format(
                "{\"targetType\":\"%s\",\"targetValue\":\"%s\"}",
                escapeJson(targetType),
                escapeJson(targetValue));
        jdbc.update(
                """
                INSERT INTO tenant_audit_logs
                    (organization_id, actor_id, actor_username, action, resource_type, resource_id, details)
                VALUES (?, ?, ?, ?, 'blocked_entity', ?, %s)
                """.formatted(detailsExpr),
                organizationId,
                actorId,
                username,
                action,
                resourceId,
                details);
    }

    private static boolean isValidIpOrCidr(String value) {
        if (IPV4_OR_CIDR.matcher(value).matches()) {
            return true;
        }
        // Also support IPv6 (e.g. ::1 or 2001:db8::1)
        if (!value.contains(":")) {
            return false;
        }
        String addr = value.contains("/") ? value.substring(0, value.indexOf('/')) : value;
        try {
            InetAddress.getByName(addr);
            return true;
        } catch (UnknownHostException error) {
            return false;
        }
    }

    private static String escapeJson(String value) {
        return value == null ? "" : value.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
