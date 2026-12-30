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
        boolean extended = hasExtendedColumns();
        boolean hasExpiry = hasExpiresAtColumn();
        String expirySelect = hasExpiry ? ", expires_at AS \"expiresAt\"" : "";
        String sql = extended
                ? """
                SELECT id, target_type AS "targetType", target_value AS "targetValue", reason AS "reason",
                       blocked_by AS "blockedBy", active AS "active", created_at AS "createdAt",
                       unblocked_at AS "unblockedAt", unblocked_by AS "unblockedBy",
                       auto_blocked AS "autoBlocked", trigger_count AS "triggerCount"%s
                FROM blocked_entities
                WHERE organization_id = ?
                ORDER BY active DESC, created_at DESC
                """.formatted(expirySelect)
                : """
                SELECT id, target_type AS "targetType", target_value AS "targetValue", reason AS "reason",
                       blocked_by AS "blockedBy", active AS "active", created_at AS "createdAt",
                       unblocked_at AS "unblockedAt", unblocked_by AS "unblockedBy"%s
                FROM blocked_entities
                WHERE organization_id = ?
                ORDER BY active DESC, created_at DESC
                """.formatted(expirySelect);
        List<Map<String, Object>> rows = jdbc.queryForList(sql, organizationId);
        List<Map<String, Object>> items = new ArrayList<>();
        List<String> pgHbaRules = new ArrayList<>();
        List<String> sqlRevokeStatements = new ArrayList<>();
        List<String> queryBlockRules = new ArrayList<>();
        Instant now = Instant.now();
        for (Map<String, Object> row : rows) {
            Map<String, Object> item = new LinkedHashMap<>(row);
            item.put("id", String.valueOf(row.get("id")));
            if (!extended) {
                item.put("autoBlocked", "AUTO_RESPONSE".equals(String.valueOf(row.get("blockedBy"))));
                item.put("triggerCount", 1);
            }
            if (!hasExpiry) {
                item.put("expiresAt", null);
            }
            Instant exp = toInstant(row.get("expiresAt"));
            boolean expired = exp != null && !exp.isAfter(now);
            boolean isActive = Boolean.TRUE.equals(row.get("active")) && !expired;
            item.put("active", isActive);
            item.put("expired", expired);
            items.add(item);
            if (isActive) {
                String type = String.valueOf(row.get("targetType"));
                String value = String.valueOf(row.get("targetValue"));
                if ("IP".equals(type)) {
                    String cidr = value.contains("/") ? value : (value.contains(":") ? value + "/128" : value + "/32");
                    pgHbaRules.add(String.format("host    all    all    %-24s reject    # IDSF blocked IP", cidr));
                } else if ("USER".equals(type)) {
                    sqlRevokeStatements.add("ALTER ROLE \"" + value.replace("\"", "\"\"") + "\" NOLOGIN;");
                } else if ("QUERY".equals(type)) {
                    queryBlockRules.add("BLOCK_QUERY: " + value);
                }
            }
        }
        return Map.of(
                "items", items,
                "pgHbaRules", pgHbaRules,
                "sqlRevokeStatements", sqlRevokeStatements,
                "queryBlockRules", queryBlockRules);
    }

    public Set<String> activeBlockKeys(UUID organizationId) {
        if (organizationId == null) {
            return Set.of();
        }
        String sql = hasExpiresAtColumn()
                ? """
                SELECT target_type, target_value FROM blocked_entities
                WHERE organization_id = ? AND active = TRUE
                  AND (expires_at IS NULL OR expires_at > ?)
                """
                : "SELECT target_type, target_value FROM blocked_entities WHERE organization_id = ? AND active = TRUE";
        List<Map<String, Object>> rows = hasExpiresAtColumn()
                ? jdbc.queryForList(sql, organizationId, Timestamp.from(Instant.now()))
                : jdbc.queryForList(sql, organizationId);
        Set<String> keys = new HashSet<>();
        for (Map<String, Object> row : rows) {
            String type = String.valueOf(row.get("target_type")).toUpperCase(Locale.ROOT);
            String value = normalizeTargetValue(type, String.valueOf(row.get("target_value")));
            keys.add(type + ":" + value.toLowerCase(Locale.ROOT));
        }
        return keys;
    }

    public ActiveBlockMatch findActiveMatch(
            Set<String> activeKeys, String dbUser, String clientAddr, String normalizedQuery) {
        if (activeKeys == null || activeKeys.isEmpty()) {
            return null;
        }
        if (dbUser != null && activeKeys.contains("USER:" + dbUser.strip().toLowerCase(Locale.ROOT))) {
            return new ActiveBlockMatch("USER", dbUser.strip());
        }
        if (clientAddr != null && activeKeys.contains("IP:" + clientAddr.strip().toLowerCase(Locale.ROOT))) {
            return new ActiveBlockMatch("IP", clientAddr.strip());
        }
        if (normalizedQuery != null && !normalizedQuery.isBlank()) {
            String normalized = normalizeTargetValue("QUERY", normalizedQuery);
            if (activeKeys.contains("QUERY:" + normalized.toLowerCase(Locale.ROOT))) {
                return new ActiveBlockMatch("QUERY", normalized);
            }
        }
        return null;
    }

    public record ActiveBlockMatch(String targetType, String targetValue) {
        public String description() {
            return switch (targetType) {
                case "USER" -> "user " + targetValue + " is on the blocklist";
                case "IP" -> "IP " + targetValue + " is on the blocklist";
                case "QUERY" -> "query pattern is on the blocklist";
                default -> targetType + " " + targetValue + " is on the blocklist";
            };
        }
    }

    public boolean isBlocked(Set<String> activeKeys, String dbUser, String clientAddr) {
        return isBlocked(activeKeys, dbUser, clientAddr, null);
    }

    public boolean isBlocked(Set<String> activeKeys, String dbUser, String clientAddr, String normalizedQuery) {
        if (activeKeys == null || activeKeys.isEmpty()) {
            return false;
        }
        if (dbUser != null && activeKeys.contains("USER:" + dbUser.strip().toLowerCase(Locale.ROOT))) {
            return true;
        }
        if (clientAddr != null && activeKeys.contains("IP:" + clientAddr.strip().toLowerCase(Locale.ROOT))) {
            return true;
        }
        if (normalizedQuery != null && !normalizedQuery.isBlank()) {
            String normalized = normalizeTargetValue("QUERY", normalizedQuery).toLowerCase(Locale.ROOT);
            return activeKeys.contains("QUERY:" + normalized);
        }
        return false;
    }

    public Instant latestUnblockedAt(UUID organizationId, String targetType, String targetValue) {
        if (organizationId == null || targetValue == null || targetValue.isBlank()) {
            return null;
        }
        String normalizedType = targetType.strip().toUpperCase(Locale.ROOT);
        String normalizedValue = normalizeTargetValue(normalizedType, targetValue);
        List<Timestamp> rows = jdbc.query(
                """
                SELECT MAX(unblocked_at) AS latest
                FROM blocked_entities
                WHERE organization_id = ? AND target_type = ? AND lower(target_value) = lower(?) AND unblocked_at IS NOT NULL
                """,
                (rs, rowNum) -> rs.getTimestamp("latest"),
                organizationId,
                normalizedType,
                normalizedValue);
        if (rows.isEmpty() || rows.getFirst() == null) {
            return null;
        }
        return rows.getFirst().toInstant();
    }

    @Transactional
    public Map<String, Object> block(
            UUID organizationId, String targetType, String targetValue, String reason, String actorUsername) {
        String normalizedType = targetType == null ? "" : targetType.strip().toUpperCase(Locale.ROOT);
        String normalizedValue = validateAndNormalize(normalizedType, targetValue);
        deactivateExpiredForOrg(organizationId);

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
        String safeReason = safeReason(reason);
        if (hasExtendedColumns()) {
            jdbc.update(
                    """
                    INSERT INTO blocked_entities
                        (id, organization_id, target_type, target_value, reason, blocked_by, active, created_at, auto_blocked, trigger_count)
                    VALUES (?, ?, ?, ?, ?, ?, TRUE, ?, FALSE, 1)
                    """,
                    id,
                    organizationId,
                    normalizedType,
                    normalizedValue,
                    safeReason,
                    actorUsername,
                    Timestamp.from(Instant.now()));
        } else {
            jdbc.update(
                    """
                    INSERT INTO blocked_entities (id, organization_id, target_type, target_value, reason, blocked_by, active, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, TRUE, ?)
                    """,
                    id,
                    organizationId,
                    normalizedType,
                    normalizedValue,
                    safeReason,
                    actorUsername,
                    Timestamp.from(Instant.now()));
        }
        insertAudit(organizationId, actorUsername, "ENTITY_BLOCKED", id.toString(), normalizedType, normalizedValue);
        return list(organizationId);
    }

    @Transactional
    public boolean blockAutomatic(
            UUID organizationId,
            String targetType,
            String targetValue,
            String reason,
            UUID sourceEventId,
            int triggerCount) {
        return blockAutomatic(organizationId, targetType, targetValue, reason, sourceEventId, triggerCount, null);
    }

    @Transactional
    public boolean blockAutomatic(
            UUID organizationId,
            String targetType,
            String targetValue,
            String reason,
            UUID sourceEventId,
            int triggerCount,
            Instant expiresAt) {
        if (organizationId == null || targetValue == null || targetValue.isBlank()) {
            return false;
        }
        String normalizedType = targetType == null ? "" : targetType.strip().toUpperCase(Locale.ROOT);
        String normalizedValue;
        try {
            normalizedValue = validateAndNormalize(normalizedType, targetValue);
        } catch (ResponseStatusException ignored) {
            return false;
        }
        deactivateExpiredForOrg(organizationId);

        List<Map<String, Object>> existing = jdbc.queryForList(
                """
                SELECT id FROM blocked_entities
                WHERE organization_id = ? AND target_type = ? AND lower(target_value) = lower(?) AND active = TRUE
                """,
                organizationId,
                normalizedType,
                normalizedValue);
        if (!existing.isEmpty()) {
            return false;
        }

        UUID id = UUID.randomUUID();
        String safeReason = safeReason(reason);
        boolean hasExtended = hasExtendedColumns();
        boolean hasExpiry = hasExpiresAtColumn();
        if (hasExtended && hasExpiry) {
            jdbc.update(
                    """
                    INSERT INTO blocked_entities
                        (id, organization_id, target_type, target_value, reason, blocked_by, active, created_at,
                         auto_blocked, trigger_count, source_event_id, expires_at)
                    VALUES (?, ?, ?, ?, ?, 'AUTO_RESPONSE', TRUE, ?, TRUE, ?, ?, ?)
                    """,
                    id,
                    organizationId,
                    normalizedType,
                    normalizedValue,
                    safeReason,
                    Timestamp.from(Instant.now()),
                    Math.max(1, triggerCount),
                    sourceEventId,
                    expiresAt == null ? null : Timestamp.from(expiresAt));
        } else if (hasExtended) {
            jdbc.update(
                    """
                    INSERT INTO blocked_entities
                        (id, organization_id, target_type, target_value, reason, blocked_by, active, created_at,
                         auto_blocked, trigger_count, source_event_id)
                    VALUES (?, ?, ?, ?, ?, 'AUTO_RESPONSE', TRUE, ?, TRUE, ?, ?)
                    """,
                    id,
                    organizationId,
                    normalizedType,
                    normalizedValue,
                    safeReason,
                    Timestamp.from(Instant.now()),
                    Math.max(1, triggerCount),
                    sourceEventId);
        } else {
            jdbc.update(
                    """
                    INSERT INTO blocked_entities (id, organization_id, target_type, target_value, reason, blocked_by, active, created_at)
                    VALUES (?, ?, ?, ?, ?, 'AUTO_RESPONSE', TRUE, ?)
                    """,
                    id,
                    organizationId,
                    normalizedType,
                    normalizedValue,
                    safeReason,
                    Timestamp.from(Instant.now()));
        }
        insertAudit(
                organizationId,
                "AUTO_RESPONSE",
                "AUTO_" + normalizedType + "_BLOCKED",
                id.toString(),
                normalizedType,
                normalizedValue);
        return true;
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

    @Transactional
    public Map<String, Object> unblockTarget(
            UUID organizationId, String targetType, String targetValue, String actorUsername) {
        String normalizedType = targetType == null ? "" : targetType.strip().toUpperCase(Locale.ROOT);
        String normalizedValue = normalizeTargetValue(normalizedType, targetValue == null ? "" : targetValue);
        List<Map<String, Object>> rows = jdbc.queryForList(
                """
                SELECT id FROM blocked_entities
                WHERE organization_id = ? AND target_type = ? AND lower(target_value) = lower(?) AND active = TRUE
                """,
                organizationId,
                normalizedType,
                normalizedValue);
        if (rows.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "No active block rule for target");
        }
        Instant now = Instant.now();
        for (Map<String, Object> row : rows) {
            UUID blockId = UUID.fromString(String.valueOf(row.get("id")));
            jdbc.update(
                    """
                    UPDATE blocked_entities
                    SET active = FALSE, unblocked_at = ?, unblocked_by = ?
                    WHERE id = ? AND organization_id = ?
                    """,
                    Timestamp.from(now),
                    actorUsername,
                    blockId,
                    organizationId);
            insertAudit(
                    organizationId,
                    actorUsername,
                    "ENTITY_UNBLOCKED",
                    blockId.toString(),
                    normalizedType,
                    normalizedValue);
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

    private String validateAndNormalize(String normalizedType, String targetValue) {
        String normalizedValue = normalizeTargetValue(normalizedType, targetValue == null ? "" : targetValue);
        if (!"USER".equals(normalizedType) && !"IP".equals(normalizedType) && !"QUERY".equals(normalizedType)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Target type must be USER, IP, or QUERY");
        }
        if ("USER".equals(normalizedType) && !SAFE_DB_USER.matcher(normalizedValue).matches()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid database username");
        }
        if ("IP".equals(normalizedType) && !isValidIpOrCidr(normalizedValue)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid IP address or CIDR");
        }
        if ("QUERY".equals(normalizedType) && normalizedValue.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Query pattern is required");
        }
        return normalizedValue;
    }

    public static String normalizeTargetValue(String targetType, String value) {
        if (value == null) {
            return "";
        }
        String stripped = value.strip();
        if ("QUERY".equalsIgnoreCase(targetType)) {
            String collapsed = stripped.replaceAll("\\s+", " ");
            return collapsed.length() > 128 ? collapsed.substring(0, 128) : collapsed;
        }
        return stripped;
    }

    private static String safeReason(String reason) {
        String safeReason = reason == null ? "" : reason.strip();
        if (safeReason.length() > 450) {
            safeReason = safeReason.substring(0, 450);
        }
        return safeReason.isBlank() ? null : safeReason;
    }

    private void deactivateExpiredForOrg(UUID organizationId) {
        if (!hasExpiresAtColumn()) {
            return;
        }
        jdbc.update(
                """
                UPDATE blocked_entities
                SET active = FALSE
                WHERE organization_id = ? AND active = TRUE AND expires_at IS NOT NULL AND expires_at <= ?
                """,
                organizationId,
                Timestamp.from(Instant.now()));
    }

    private boolean hasExtendedColumns() {
        return hasBlockedEntitiesColumn("auto_blocked");
    }

    private boolean hasExpiresAtColumn() {
        return hasBlockedEntitiesColumn("expires_at");
    }

    private boolean hasBlockedEntitiesColumn(String columnName) {
        return Boolean.TRUE.equals(jdbc.execute((ConnectionCallback<Boolean>) connection -> {
            var meta = connection.getMetaData();
            try (var rs = meta.getColumns(connection.getCatalog(), null, "blocked_entities", columnName)) {
                if (rs.next()) {
                    return true;
                }
            }
            try (var rs = meta.getColumns(connection.getCatalog(), null, "BLOCKED_ENTITIES", columnName.toUpperCase(Locale.ROOT))) {
                return rs.next();
            }
        }));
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

    private static Instant toInstant(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof Instant instant) {
            return instant;
        }
        if (value instanceof Timestamp ts) {
            return ts.toInstant();
        }
        if (value instanceof java.time.OffsetDateTime odt) {
            return odt.toInstant();
        }
        return null;
    }

    private static String escapeJson(String value) {
        return value == null ? "" : value.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
