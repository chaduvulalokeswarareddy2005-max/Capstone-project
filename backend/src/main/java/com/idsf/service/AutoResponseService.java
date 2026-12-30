package com.idsf.service;

import com.idsf.entity.EvidenceSufficiency;
import com.idsf.entity.RecommendedAction;
import com.idsf.entity.RiskBand;
import com.idsf.entity.ThreatClass;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.core.ConnectionCallback;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Evaluates automatic class- and risk-based response policies and repeat-offender
 * escalation (Query block -> User block -> IP address block).
 */
@Service
public class AutoResponseService {

    private final JdbcTemplate jdbc;
    private final ObjectProvider<BlockedEntityService> blocklistProvider;

    public AutoResponseService(JdbcTemplate jdbc, ObjectProvider<BlockedEntityService> blocklistProvider) {
        this.jdbc = jdbc;
        this.blocklistProvider = blocklistProvider;
    }

    public ResponseOutcome applyPolicy(
            UUID organizationId,
            UUID eventId,
            String dbUser,
            String clientAddr,
            String normalizedQuery,
            DeterministicEventEvaluator.Evaluation evaluation) {
        if (organizationId == null || eventId == null || evaluation == null || !hasPolicyTable()) {
            return advisoryOutcome(evaluation);
        }

        Policy policy = loadPolicy(organizationId);
        BlockedEntityService blocklist = blocklistProvider.getIfAvailable();
        Set<String> activeKeys = blocklist == null ? Set.of() : blocklist.activeBlockKeys(organizationId);
        BlockedEntityService.ActiveBlockMatch activeMatch = blocklist == null
                ? null
                : blocklist.findActiveMatch(activeKeys, dbUser, clientAddr, normalizedQuery);
        boolean alreadyBlocked = activeMatch != null;

        RecommendedAction action = evaluation.recommendedAction();
        boolean threatMatch = evaluation.evidenceSufficiency() == EvidenceSufficiency.SUPPORTED_RULE_MATCH
                && evaluation.threatClass() != ThreatClass.BENIGN
                && evaluation.threatClass() != ThreatClass.UNKNOWN;

        if (!policy.autoResponseEnabled() && !alreadyBlocked) {
            return advisoryOutcome(evaluation);
        }

        boolean executed = false;
        List<String> autoBlockedTargets = new ArrayList<>();
        List<String> reasons = new ArrayList<>();

        if (alreadyBlocked) {
            if (action == RecommendedAction.MONITOR || action == RecommendedAction.ALERT_ADMINISTRATOR) {
                action = RecommendedAction.BLOCK_QUERY;
            }
            executed = true;
            reasons.add(String.format(
                    "Response: %s because %s (class remains %s)",
                    action.name(),
                    activeMatch.description(),
                    evaluation.threatClass().name()));
        }

        if (policy.autoResponseEnabled() && threatMatch) {
            boolean shouldAutoAct = switch (evaluation.threatClass()) {
                case SQL_INJECTION -> policy.autoBlockSqlInjection();
                case NOSQL_INJECTION -> policy.autoBlockNosqlInjection()
                        && (action == RecommendedAction.BLOCK_QUERY || evaluation.riskScore() >= 0.70);
                case PRIVILEGE_ABUSE -> policy.autoRollbackPrivilegeAbuse();
                case ABNORMAL_QUERY -> policy.autoBlockAbnormalHigh()
                        && evaluation.riskBand() == RiskBand.HIGH
                        && (action == RecommendedAction.RESTRICT_SESSION || evaluation.riskScore() >= 0.70);
                default -> false;
            };
            if (shouldAutoAct) {
                executed = true;
                reasons.add(evaluation.threatClass().name() + " (" + evaluation.riskBand().name() + ") triggered " + action.name());
            }

            Instant now = Instant.now();
            Instant defaultWindowStart = now.minus(policy.windowMinutes(), ChronoUnit.MINUTES);

            if (blocklist != null && normalizedQuery != null && !normalizedQuery.isBlank()) {
                Instant querySince = maxInstant(defaultWindowStart,
                        blocklist.latestUnblockedAt(organizationId, "QUERY", normalizedQuery));
                int queryHits = countQueryHits(organizationId, normalizedQuery, querySince);
                if (queryHits >= policy.queryRepeatThreshold()) {
                    if (action == RecommendedAction.MONITOR || action == RecommendedAction.ALERT_ADMINISTRATOR) {
                        action = RecommendedAction.BLOCK_QUERY;
                    }
                    executed = true;
                    String blockReason = String.format(
                            "Auto-blocked after %d repeated %s queries within %dm",
                            queryHits,
                            evaluation.threatClass().name(),
                            policy.windowMinutes());
                    if (blocklist.blockAutomatic(organizationId, "QUERY", normalizedQuery, blockReason, eventId, queryHits)) {
                        autoBlockedTargets.add("QUERY");
                    }
                    reasons.add(blockReason);
                }
            }

            if (blocklist != null && dbUser != null && !dbUser.isBlank()) {
                Instant userSince = maxInstant(defaultWindowStart,
                        blocklist.latestUnblockedAt(organizationId, "USER", dbUser));
                int userHits = countUserHits(organizationId, dbUser, userSince);
                if (userHits >= policy.userRepeatThreshold()) {
                    if (action == RecommendedAction.MONITOR || action == RecommendedAction.ALERT_ADMINISTRATOR) {
                        action = RecommendedAction.BLOCK_QUERY;
                    }
                    executed = true;
                    String blockReason = String.format(
                            "Auto-blocked user after %d threat detections (%s) within %dm",
                            userHits,
                            evaluation.threatClass().name(),
                            policy.windowMinutes());
                    if (blocklist.blockAutomatic(organizationId, "USER", dbUser, blockReason, eventId, userHits)) {
                        autoBlockedTargets.add("USER:" + dbUser.strip());
                    }
                    reasons.add(blockReason);
                }
            }

            if (blocklist != null && clientAddr != null && !clientAddr.isBlank() && !"[local]".equals(clientAddr.strip())) {
                Instant ipSince = maxInstant(defaultWindowStart,
                        blocklist.latestUnblockedAt(organizationId, "IP", clientAddr));
                int ipHits = countIpHits(organizationId, clientAddr, ipSince);
                if (ipHits >= policy.ipRepeatThreshold()) {
                    if (action == RecommendedAction.MONITOR || action == RecommendedAction.ALERT_ADMINISTRATOR) {
                        action = RecommendedAction.BLOCK_QUERY;
                    }
                    executed = true;
                    String blockReason = String.format(
                            "Auto-blocked IP after %d threat detections (%s) within %dm",
                            ipHits,
                            evaluation.threatClass().name(),
                            policy.windowMinutes());
                    if (blocklist.blockAutomatic(organizationId, "IP", clientAddr, blockReason, eventId, ipHits)) {
                        autoBlockedTargets.add("IP:" + clientAddr.strip());
                    }
                    reasons.add(blockReason);
                }
            }
        }

        boolean enforcementEnabled = policy.autoResponseEnabled() || executed;
        String rationale;
        if (executed) {
            String combinedReason = reasons.isEmpty() ? evaluation.ruleId() : String.join("; ", reasons);
            rationale = alreadyBlocked
                    ? combinedReason + "."
                    : "Response: " + action.name() + " applied in IDSF (" + combinedReason + ").";
            if (hasActionsTable()) {
                recordAction(
                        organizationId,
                        eventId,
                        evaluation,
                        action,
                        dbUser,
                        clientAddr,
                        normalizedQuery,
                        autoBlockedTargets,
                        combinedReason);
            }
        } else if (threatMatch) {
            rationale = "Auto-response monitoring active; " + action.name()
                    + " recorded without blocking until repeat or high-risk thresholds are met. "
                    + evaluation.explanation();
        } else {
            rationale = "Auto-response active; no threat indicators matched. Monitored normally.";
        }

        return new ResponseOutcome(
                enforcementEnabled,
                executed,
                action,
                rationale.length() > 800 ? rationale.substring(0, 800) : rationale,
                alreadyBlocked,
                List.copyOf(autoBlockedTargets));
    }

    public Map<String, Object> getPolicyAndActions(UUID organizationId) {
        Policy policy = hasPolicyTable() ? loadPolicy(organizationId) : Policy.defaultDisabled(organizationId);
        List<Map<String, Object>> recentActions = hasActionsTable()
                ? listRecentActions(organizationId, 40)
                : List.of();
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("organizationId", organizationId.toString());
        result.put("autoResponseEnabled", policy.autoResponseEnabled());
        result.put("autoBlockSqlInjection", policy.autoBlockSqlInjection());
        result.put("autoBlockNosqlInjection", policy.autoBlockNosqlInjection());
        result.put("autoRollbackPrivilegeAbuse", policy.autoRollbackPrivilegeAbuse());
        result.put("autoBlockAbnormalHigh", policy.autoBlockAbnormalHigh());
        result.put("queryRepeatThreshold", policy.queryRepeatThreshold());
        result.put("userRepeatThreshold", policy.userRepeatThreshold());
        result.put("ipRepeatThreshold", policy.ipRepeatThreshold());
        result.put("windowMinutes", policy.windowMinutes());
        result.put("updatedBy", policy.updatedBy());
        result.put("updatedAt", policy.updatedAt());
        result.put("recentActions", recentActions);
        return result;
    }

    public boolean isAutoResponseEnabled(UUID organizationId) {
        if (organizationId == null || !hasPolicyTable()) {
            return false;
        }
        return loadPolicy(organizationId).autoResponseEnabled();
    }

    @Transactional
    public Map<String, Object> updatePolicy(UUID organizationId, PolicyUpdate update, String actorUsername) {
        Instant now = Instant.now();
        int updated = jdbc.update(
                """
                UPDATE organization_response_policies
                SET auto_response_enabled = ?,
                    auto_block_sql_injection = ?,
                    auto_block_nosql_injection = ?,
                    auto_rollback_privilege_abuse = ?,
                    auto_block_abnormal_high = ?,
                    query_repeat_threshold = ?,
                    user_repeat_threshold = ?,
                    ip_repeat_threshold = ?,
                    window_minutes = ?,
                    updated_by = ?,
                    updated_at = ?
                WHERE organization_id = ?
                """,
                update.autoResponseEnabled(),
                update.autoBlockSqlInjection(),
                update.autoBlockNosqlInjection(),
                update.autoRollbackPrivilegeAbuse(),
                update.autoBlockAbnormalHigh(),
                update.queryRepeatThreshold(),
                update.userRepeatThreshold(),
                update.ipRepeatThreshold(),
                update.windowMinutes(),
                actorUsername,
                Timestamp.from(now),
                organizationId);
        if (updated == 0) {
            jdbc.update(
                    """
                    INSERT INTO organization_response_policies (
                        organization_id, auto_response_enabled, auto_block_sql_injection,
                        auto_block_nosql_injection, auto_rollback_privilege_abuse,
                        auto_block_abnormal_high, query_repeat_threshold,
                        user_repeat_threshold, ip_repeat_threshold, window_minutes,
                        updated_by, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    organizationId,
                    update.autoResponseEnabled(),
                    update.autoBlockSqlInjection(),
                    update.autoBlockNosqlInjection(),
                    update.autoRollbackPrivilegeAbuse(),
                    update.autoBlockAbnormalHigh(),
                    update.queryRepeatThreshold(),
                    update.userRepeatThreshold(),
                    update.ipRepeatThreshold(),
                    update.windowMinutes(),
                    actorUsername,
                    Timestamp.from(now));
        }
        insertAudit(organizationId, actorUsername, update);
        return getPolicyAndActions(organizationId);
    }

    private Policy loadPolicy(UUID organizationId) {
        List<Policy> rows = jdbc.query(
                """
                SELECT organization_id, auto_response_enabled, auto_block_sql_injection,
                       auto_block_nosql_injection, auto_rollback_privilege_abuse,
                       auto_block_abnormal_high, query_repeat_threshold,
                       user_repeat_threshold, ip_repeat_threshold, window_minutes,
                       updated_by, updated_at
                FROM organization_response_policies
                WHERE organization_id = ?
                """,
                (rs, rowNum) -> new Policy(
                        rs.getObject("organization_id", UUID.class),
                        rs.getBoolean("auto_response_enabled"),
                        rs.getBoolean("auto_block_sql_injection"),
                        rs.getBoolean("auto_block_nosql_injection"),
                        rs.getBoolean("auto_rollback_privilege_abuse"),
                        rs.getBoolean("auto_block_abnormal_high"),
                        rs.getInt("query_repeat_threshold"),
                        rs.getInt("user_repeat_threshold"),
                        rs.getInt("ip_repeat_threshold"),
                        rs.getInt("window_minutes"),
                        rs.getString("updated_by"),
                        rs.getTimestamp("updated_at") == null ? null : rs.getTimestamp("updated_at").toInstant()),
                organizationId);
        if (rows.isEmpty()) {
            return new Policy(organizationId, false, true, true, true, true, 2, 3, 3, 15, null, null);
        }
        return rows.getFirst();
    }

    private int countQueryHits(UUID organizationId, String normalizedQuery, Instant since) {
        String signature = BlockedEntityService.normalizeTargetValue("QUERY", normalizedQuery);
        Integer count = jdbc.queryForObject(
                """
                SELECT COUNT(*)
                FROM monitored_events e
                JOIN detection_results d ON d.event_id = e.id
                WHERE e.organization_id = ?
                  AND e.ingested_at >= ?
                  AND d.threat_class NOT IN ('BENIGN', 'UNKNOWN')
                  AND lower(coalesce(e.normalized_query_metadata, '')) LIKE lower(?)
                """,
                Integer.class,
                organizationId,
                Timestamp.from(since),
                escapeLike(signature) + "%");
        return count == null ? 0 : count;
    }

    private int countUserHits(UUID organizationId, String dbUser, Instant since) {
        Integer count = jdbc.queryForObject(
                """
                SELECT COUNT(*)
                FROM monitored_events e
                JOIN detection_results d ON d.event_id = e.id
                WHERE e.organization_id = ?
                  AND e.ingested_at >= ?
                  AND d.threat_class NOT IN ('BENIGN', 'UNKNOWN')
                  AND lower(e.db_user) = lower(?)
                """,
                Integer.class,
                organizationId,
                Timestamp.from(since),
                dbUser.strip());
        return count == null ? 0 : count;
    }

    private int countIpHits(UUID organizationId, String clientAddr, Instant since) {
        Integer count = jdbc.queryForObject(
                """
                SELECT COUNT(*)
                FROM monitored_events e
                JOIN detection_results d ON d.event_id = e.id
                WHERE e.organization_id = ?
                  AND e.ingested_at >= ?
                  AND d.threat_class NOT IN ('BENIGN', 'UNKNOWN')
                  AND lower(coalesce(e.client_addr, '')) = lower(?)
                """,
                Integer.class,
                organizationId,
                Timestamp.from(since),
                clientAddr.strip());
        return count == null ? 0 : count;
    }

    private void recordAction(
            UUID organizationId,
            UUID eventId,
            DeterministicEventEvaluator.Evaluation evaluation,
            RecommendedAction action,
            String dbUser,
            String clientAddr,
            String normalizedQuery,
            List<String> autoBlockedTargets,
            String triggerReason) {
        String snippet = normalizedQuery == null
                ? null
                : BlockedEntityService.normalizeTargetValue("QUERY", normalizedQuery);
        String targets = autoBlockedTargets.isEmpty() ? null : String.join(", ", autoBlockedTargets);
        String reason = triggerReason.length() > 480 ? triggerReason.substring(0, 480) : triggerReason;
        jdbc.update(
                """
                INSERT INTO auto_response_actions (
                    id, organization_id, event_id, threat_class, risk_band, risk_score,
                    action_taken, executed, db_user, client_addr, query_pattern,
                    auto_blocked_targets, trigger_reason, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, TRUE, ?, ?, ?, ?, ?, ?)
                """,
                UUID.randomUUID(),
                organizationId,
                eventId,
                evaluation.threatClass().name(),
                evaluation.riskBand().name(),
                BigDecimal.valueOf(evaluation.riskScore()).setScale(5, RoundingMode.HALF_UP),
                action.name(),
                dbUser == null || dbUser.isBlank() ? "UNKNOWN" : dbUser.strip(),
                clientAddr == null || clientAddr.isBlank() ? null : clientAddr.strip(),
                snippet,
                targets,
                reason,
                Timestamp.from(Instant.now()));
    }

    private List<Map<String, Object>> listRecentActions(UUID organizationId, int limit) {
        int clamped = Math.max(1, Math.min(200, limit));
        List<Map<String, Object>> rows = jdbc.queryForList(
                """
                SELECT id, event_id AS "eventId", threat_class AS "threatClass",
                       risk_band AS "riskBand", risk_score AS "riskScore",
                       action_taken AS "actionTaken", executed AS "executed",
                       db_user AS "dbUser", client_addr AS "clientAddr",
                       query_pattern AS "queryPattern",
                       auto_blocked_targets AS "autoBlockedTargets",
                       trigger_reason AS "triggerReason", created_at AS "createdAt"
                FROM auto_response_actions
                WHERE organization_id = ?
                ORDER BY created_at DESC
                LIMIT ?
                """,
                organizationId,
                clamped);
        List<Map<String, Object>> items = new ArrayList<>();
        for (Map<String, Object> row : rows) {
            Map<String, Object> item = new LinkedHashMap<>(row);
            item.put("id", String.valueOf(row.get("id")));
            item.put("eventId", row.get("eventId") == null ? null : String.valueOf(row.get("eventId")));
            items.add(item);
        }
        return items;
    }

    private void insertAudit(UUID organizationId, String username, PolicyUpdate update) {
        UUID actorId = jdbc.query(
                "SELECT id FROM users WHERE username = ? AND enabled = TRUE",
                result -> result.next() ? result.getObject(1, UUID.class) : null,
                username);
        boolean postgres = Boolean.TRUE.equals(jdbc.execute((ConnectionCallback<Boolean>) connection ->
                "PostgreSQL".equalsIgnoreCase(connection.getMetaData().getDatabaseProductName())));
        String detailsExpr = postgres ? "?::jsonb" : "?";
        String details = String.format(
                Locale.ROOT,
                "{\"autoResponseEnabled\":%s,\"queryRepeatThreshold\":%d,\"userRepeatThreshold\":%d,\"ipRepeatThreshold\":%d,\"windowMinutes\":%d}",
                update.autoResponseEnabled(),
                update.queryRepeatThreshold(),
                update.userRepeatThreshold(),
                update.ipRepeatThreshold(),
                update.windowMinutes());
        jdbc.update(
                """
                INSERT INTO tenant_audit_logs
                    (organization_id, actor_id, actor_username, action, resource_type, resource_id, details)
                VALUES (?, ?, ?, 'RESPONSE_POLICY_UPDATED', 'response_policy', ?, %s)
                """.formatted(detailsExpr),
                organizationId,
                actorId,
                username,
                organizationId.toString(),
                details);
    }

    private boolean hasPolicyTable() {
        return tableExists("organization_response_policies");
    }

    private boolean hasActionsTable() {
        return tableExists("auto_response_actions");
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

    private static ResponseOutcome advisoryOutcome(DeterministicEventEvaluator.Evaluation evaluation) {
        RecommendedAction action = evaluation == null ? RecommendedAction.MONITOR : evaluation.recommendedAction();
        String rationale = evaluation == null
                ? "Recommendation-only; no action was executed."
                : "Recommendation-only; no action was executed. " + evaluation.ruleId() + ": " + evaluation.explanation();
        return new ResponseOutcome(false, false, action, rationale, false, List.of());
    }

    private static Instant maxInstant(Instant left, Instant right) {
        if (right == null) {
            return left;
        }
        return right.isAfter(left) ? right : left;
    }

    private static String escapeLike(String value) {
        return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
    }

    private record Policy(
            UUID organizationId,
            boolean autoResponseEnabled,
            boolean autoBlockSqlInjection,
            boolean autoBlockNosqlInjection,
            boolean autoRollbackPrivilegeAbuse,
            boolean autoBlockAbnormalHigh,
            int queryRepeatThreshold,
            int userRepeatThreshold,
            int ipRepeatThreshold,
            int windowMinutes,
            String updatedBy,
            Instant updatedAt) {
        static Policy defaultDisabled(UUID organizationId) {
            return new Policy(organizationId, false, true, true, true, true, 2, 3, 3, 15, null, null);
        }
    }

    public record PolicyUpdate(
            boolean autoResponseEnabled,
            boolean autoBlockSqlInjection,
            boolean autoBlockNosqlInjection,
            boolean autoRollbackPrivilegeAbuse,
            boolean autoBlockAbnormalHigh,
            int queryRepeatThreshold,
            int userRepeatThreshold,
            int ipRepeatThreshold,
            int windowMinutes) {}

    public record ResponseOutcome(
            boolean enforcementEnabled,
            boolean executed,
            RecommendedAction actionTaken,
            String rationale,
            boolean alreadyBlocked,
            List<String> autoBlockedTargets) {}
}
