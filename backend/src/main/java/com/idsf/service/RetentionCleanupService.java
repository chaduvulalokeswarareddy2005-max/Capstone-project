package com.idsf.service;

import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class RetentionCleanupService {

    private static final Logger logger = LoggerFactory.getLogger(RetentionCleanupService.class);
    private final JdbcTemplate jdbc;
    private final boolean enforcementEnabled;
    private final boolean dryRun;

    public RetentionCleanupService(
            JdbcTemplate jdbc,
            @Value("${IDSF_RETENTION_ENFORCEMENT_ENABLED:false}") boolean enforcementEnabled,
            @Value("${IDSF_RETENTION_DRY_RUN:true}") boolean dryRun) {
        this.jdbc = jdbc;
        this.enforcementEnabled = enforcementEnabled;
        this.dryRun = dryRun;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> preview(UUID organizationId) {
        return preview(organizationId, null, null, null);
    }

    @Transactional
    public Map<String, Object> cleanupOrganization(UUID organizationId, boolean requestedDryRun) {
        List<Map<String, Object>> policyRows = jdbc.queryForList(
                """
                SELECT retention_days AS "retentionDays", legal_hold AS "legalHold"
                FROM organizations
                WHERE id = ?
                FOR UPDATE
                """,
                organizationId);
        if (policyRows.isEmpty()) {
            return Map.of("organizationId", organizationId.toString(), "status", "NOT_FOUND");
        }
        Map<String, Object> policy = policyRows.getFirst();
        int retentionDays = ((Number) policy.get("retentionDays")).intValue();
        boolean legalHold = Boolean.TRUE.equals(policy.get("legalHold"));
        Instant cutoff = Instant.now().minus(retentionDays, ChronoUnit.DAYS);
        Map<String, Object> counts = countExpired(organizationId, cutoff);
        Map<String, Object> result = baseResult(
                organizationId, retentionDays, legalHold, cutoff, counts, requestedDryRun);
        if (legalHold || requestedDryRun || !enforcementEnabled) {
            if (!enforcementEnabled && !legalHold) {
                result.put("status", "ENFORCEMENT_DISABLED");
            }
            return result;
        }

        jdbc.update(
                "DELETE FROM monitored_events WHERE organization_id = ? AND event_time < ?",
                organizationId,
                Timestamp.from(cutoff));
        jdbc.update(
                "DELETE FROM connector_events WHERE organization_id = ? AND received_at < ?",
                organizationId,
                Timestamp.from(cutoff));
        jdbc.update(
                "DELETE FROM tenant_audit_logs WHERE organization_id = ? AND created_at < ?",
                organizationId,
                Timestamp.from(cutoff));
        jdbc.update(
                "DELETE FROM audit_logs WHERE organization_id = ? AND created_at < ?",
                organizationId,
                Timestamp.from(cutoff));

        result.put("status", "DELETED");
        result.put("dryRun", false);
        return result;
    }

    @Transactional
    public List<Map<String, Object>> cleanupAll(boolean requestedDryRun) {
        List<UUID> organizationIds = jdbc.query(
                "SELECT id FROM organizations ORDER BY id",
                (result, row) -> result.getObject(1, UUID.class));
        List<Map<String, Object>> results = new ArrayList<>();
        for (UUID organizationId : organizationIds) {
            results.add(cleanupOrganization(organizationId, requestedDryRun));
        }
        return results;
    }

    @Scheduled(cron = "${IDSF_RETENTION_CLEANUP_CRON:0 30 2 * * *}")
    @Transactional
    public void scheduledCleanup() {
        if (!enforcementEnabled) {
            return;
        }
        List<Map<String, Object>> results = cleanupAll(dryRun);
        long deletedTenants = results.stream().filter(row -> "DELETED".equals(row.get("status"))).count();
        logger.info(
                "Retention cleanup completed: dryRun={}, organizationsProcessed={}, organizationsDeleted={}",
                dryRun,
                results.size(),
                deletedTenants);
    }

    private Map<String, Object> preview(
            UUID organizationId,
            Integer retentionDays,
            Boolean legalHold,
            Instant cutoff) {
        List<Map<String, Object>> policies = jdbc.queryForList(
                """
                SELECT retention_days AS "retentionDays", legal_hold AS "legalHold"
                FROM organizations WHERE id = ?
                """,
                organizationId);
        if (policies.isEmpty()) {
            return Map.of("organizationId", organizationId.toString(), "status", "NOT_FOUND");
        }
        Map<String, Object> policy = policies.getFirst();
        int days = retentionDays == null
                ? ((Number) policy.get("retentionDays")).intValue()
                : retentionDays;
        boolean held = legalHold == null ? Boolean.TRUE.equals(policy.get("legalHold")) : legalHold;
        Instant effectiveCutoff = cutoff == null ? Instant.now().minus(days, ChronoUnit.DAYS) : cutoff;
        Map<String, Object> counts = countExpired(organizationId, effectiveCutoff);
        return baseResult(organizationId, days, held, effectiveCutoff, counts, true);
    }

    private Map<String, Object> countExpired(UUID organizationId, Instant cutoff) {
        Timestamp threshold = Timestamp.from(cutoff);
        Map<String, Object> counts = new LinkedHashMap<>();
        counts.put(
                "monitoredEvents",
                count(
                        "SELECT COUNT(*) FROM monitored_events WHERE organization_id = ? AND event_time < ?",
                        organizationId,
                        threshold));
        counts.put(
                "detectionResults",
                count(
                        """
                        SELECT COUNT(*) FROM detection_results d
                        JOIN monitored_events e ON e.id = d.event_id
                        WHERE e.organization_id = ? AND e.event_time < ?
                        """,
                        organizationId,
                        threshold));
        counts.put(
                "riskAssessments",
                count(
                        """
                        SELECT COUNT(*) FROM risk_assessments r
                        JOIN monitored_events e ON e.id = r.event_id
                        WHERE e.organization_id = ? AND e.event_time < ?
                        """,
                        organizationId,
                        threshold));
        counts.put(
                "responseDecisions",
                count(
                        """
                        SELECT COUNT(*) FROM response_decisions d
                        JOIN monitored_events e ON e.id = d.event_id
                        WHERE e.organization_id = ? AND e.event_time < ?
                        """,
                        organizationId,
                        threshold));
        counts.put(
                "connectorEvents",
                count(
                        "SELECT COUNT(*) FROM connector_events WHERE organization_id = ? AND received_at < ?",
                        organizationId,
                        threshold));
        counts.put(
                "tenantAuditRecords",
                count(
                        "SELECT COUNT(*) FROM tenant_audit_logs WHERE organization_id = ? AND created_at < ?",
                        organizationId,
                        threshold));
        counts.put(
                "auditRecords",
                count(
                        "SELECT COUNT(*) FROM audit_logs WHERE organization_id = ? AND created_at < ?",
                        organizationId,
                        threshold));
        return counts;
    }

    private long count(String sql, UUID organizationId, Timestamp cutoff) {
        Long result = jdbc.queryForObject(sql, Long.class, organizationId, cutoff);
        return result == null ? 0 : result;
    }

    private Map<String, Object> baseResult(
            UUID organizationId,
            int retentionDays,
            boolean legalHold,
            Instant cutoff,
            Map<String, Object> counts,
            boolean requestedDryRun) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("organizationId", organizationId.toString());
        result.put("retentionDays", retentionDays);
        result.put("legalHold", legalHold);
        result.put("cutoff", cutoff.toString());
        result.put("dryRun", requestedDryRun || !enforcementEnabled);
        result.put("enforcementEnabled", enforcementEnabled);
        result.put("records", counts);
        result.put("totalRecords", counts.values().stream().mapToLong(value -> ((Number) value).longValue()).sum());
        result.put("status", legalHold ? "LEGAL_HOLD" : "DRY_RUN");
        return result;
    }
}
