package com.idsf.service;

import com.idsf.entity.RecommendedAction;
import com.idsf.entity.RiskBand;
import com.idsf.entity.ThreatClass;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.core.ConnectionCallback;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.lang.NonNull;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class CanonicalEventEvaluationService {

    private static final String EVALUATION_VERSION = "rules-v1";

    private final JdbcTemplate jdbc;
    private final DeterministicEventEvaluator evaluator;
    private final ObjectProvider<AlertNotificationService> alertNotifications;
    private final ObjectProvider<AutoResponseService> autoResponseService;

    public CanonicalEventEvaluationService(
            JdbcTemplate jdbc,
            DeterministicEventEvaluator evaluator,
            ObjectProvider<AlertNotificationService> alertNotifications,
            ObjectProvider<AutoResponseService> autoResponseService) {
        this.jdbc = jdbc;
        this.evaluator = evaluator;
        this.alertNotifications = alertNotifications;
        this.autoResponseService = autoResponseService;
    }

    @Transactional
    public void evaluate(UUID sourceEventId, UUID organizationId, UUID databaseId, UUID connectorId) {
        List<EventFacts> events = jdbc.query(
                """
                SELECT id, db_user, db_role, client_addr, source_database, asset_name, operation_type, object_type,
                       normalized_query_metadata, asset_sensitivity, query_evidence
                FROM monitored_events
                WHERE connector_event_id = ?
                  AND organization_id = ?
                  AND database_id = ?
                  AND connector_id = ?
                """,
                (result, row) -> new EventFacts(
                        result.getObject("id", UUID.class),
                        result.getString("db_user"),
                        result.getString("db_role"),
                        result.getString("client_addr"),
                        result.getString("source_database"),
                        result.getString("asset_name"),
                        result.getString("operation_type"),
                        result.getString("object_type"),
                        result.getString("normalized_query_metadata"),
                        result.getBigDecimal("asset_sensitivity"),
                        result.getString("query_evidence")),
                sourceEventId,
                organizationId,
                databaseId,
                connectorId);
        if (events.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Connector event is not in the authenticated scope");
        }
        EventFacts event = events.getFirst();
        DeterministicEventEvaluator.Evaluation evaluation = evaluator.evaluate(
                event.dbRole(),
                event.operationType(),
                event.objectType(),
                event.normalizedQueryMetadata(),
                event.assetSensitivity(),
                parseIndicators(event.queryEvidence()));
        boolean postgres = Boolean.TRUE.equals(jdbc.execute((ConnectionCallback<Boolean>) connection ->
                "PostgreSQL".equalsIgnoreCase(connection.getMetaData().getDatabaseProductName())));

        UUID detectionId = stableId("detection", event.id());
        jdbc.update(
                detectionInsertSql(postgres),
                detectionId,
                event.id(),
                evaluation.threatClass().name(),
                decimal(evaluation.ruleScore()),
                decimal(evaluation.anomalyScore()),
                decimal(evaluation.combinedScore()),
                EVALUATION_VERSION,
                evaluation.ruleId(),
                evaluation.explanation(),
                Timestamp.from(Instant.now()),
                evaluation.evidenceSufficiency().name(),
                event.id(),
                EVALUATION_VERSION);
        UUID persistedDetectionId = jdbc.queryForObject(
                "SELECT id FROM detection_results WHERE event_id = ? AND model_version = ?",
                UUID.class,
                event.id(),
                EVALUATION_VERSION);

        UUID riskId = stableId("risk", event.id());
        jdbc.update(
                riskInsertSql(postgres),
                riskId,
                event.id(),
                persistedDetectionId,
                decimal(evaluation.roleFactor()),
                decimal(evaluation.evidenceConfidenceFactor()),
                decimal(evaluation.assetSensitivityFactor()),
                decimal(evaluation.impactFactor()),
                decimal(evaluation.riskScore()),
                Timestamp.from(Instant.now()),
                evaluation.riskBand().name(),
                EVALUATION_VERSION,
                event.id(),
                EVALUATION_VERSION);
        UUID persistedRiskId = jdbc.queryForObject(
                "SELECT id FROM risk_assessments WHERE event_id = ? AND evaluation_version = ?",
                UUID.class,
                event.id(),
                EVALUATION_VERSION);

        AutoResponseService autoResponse = autoResponseService.getIfAvailable();
        AutoResponseService.ResponseOutcome outcome = autoResponse == null
                ? new AutoResponseService.ResponseOutcome(
                        false,
                        false,
                        evaluation.recommendedAction(),
                        rationale(evaluation),
                        false,
                        List.of())
                : autoResponse.applyPolicy(
                        organizationId,
                        event.id(),
                        event.dbUser(),
                        event.clientAddr(),
                        event.normalizedQueryMetadata(),
                        evaluation);

        String decisionRationale = outcome.rationale();
        UUID responseId = stableId("response", event.id());
        jdbc.update(
                responseInsertSql(postgres),
                responseId,
                event.id(),
                persistedRiskId,
                outcome.actionTaken().name(),
                outcome.enforcementEnabled(),
                outcome.executed(),
                decisionRationale,
                Timestamp.from(Instant.now()),
                EVALUATION_VERSION,
                event.id(),
                EVALUATION_VERSION);
        alertNotifications.ifAvailable(service -> service.onEventEvaluated(
                organizationId,
                event.id(),
                event.dbUser(),
                event.dbRole(),
                event.clientAddr(),
                event.sourceDatabase(),
                event.assetName(),
                event.operationType(),
                event.normalizedQueryMetadata(),
                decisionRationale,
                evaluation,
                outcome));
    }

    private @NonNull String detectionInsertSql(boolean postgres) {
        String sql = """
                INSERT INTO detection_results (
                    id, event_id, threat_class, rule_score, anomaly_score, combined_score,
                    model_version, rule_id, explanation, created_at, evidence_sufficiency
                )
                SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                WHERE NOT EXISTS (
                    SELECT 1 FROM detection_results WHERE event_id = ? AND model_version = ?
                )
                """;
        if (postgres) {
            return sql + " ON CONFLICT (event_id) WHERE model_version = '" + EVALUATION_VERSION + "' DO NOTHING";
        }
        return sql;
    }

    private @NonNull String riskInsertSql(boolean postgres) {
        String sql = """
                INSERT INTO risk_assessments (
                    id, event_id, detection_id, role_factor, anomaly_factor, asset_sensitivity,
                    impact_factor, risk_score, created_at, risk_band, evaluation_version
                )
                SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                WHERE NOT EXISTS (
                    SELECT 1 FROM risk_assessments WHERE event_id = ? AND evaluation_version = ?
                )
                """;
        if (postgres) {
            return sql + " ON CONFLICT (event_id) WHERE evaluation_version = '" + EVALUATION_VERSION + "' DO NOTHING";
        }
        return sql;
    }

    private @NonNull String responseInsertSql(boolean postgres) {
        String sql = """
                INSERT INTO response_decisions (
                    id, event_id, risk_id, recommended_action, enforcement_enabled, executed,
                    rationale, created_at, evaluation_version
                )
                SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?
                WHERE NOT EXISTS (
                    SELECT 1 FROM response_decisions WHERE event_id = ? AND evaluation_version = ?
                )
                """;
        if (postgres) {
            return sql + " ON CONFLICT (event_id) WHERE evaluation_version = '" + EVALUATION_VERSION + "' DO NOTHING";
        }
        return sql;
    }

    private String rationale(DeterministicEventEvaluator.Evaluation evaluation) {
        return "Recommendation-only; no action was executed. "
                + evaluation.ruleId()
                + ": "
                + evaluation.explanation();
    }

    private static UUID stableId(String kind, UUID eventId) {
        return UUID.nameUUIDFromBytes(("idsf:" + EVALUATION_VERSION + ":" + kind + ":" + eventId)
                .getBytes(StandardCharsets.UTF_8));
    }

    private static BigDecimal decimal(double value) {
        return BigDecimal.valueOf(value).setScale(5, RoundingMode.HALF_UP);
    }

    private record EventFacts(
            UUID id,
            String dbUser,
            String dbRole,
            String clientAddr,
            String sourceDatabase,
            String assetName,
            String operationType,
            String objectType,
            String normalizedQueryMetadata,
            BigDecimal assetSensitivity,
            String queryEvidence) {}

    private static java.util.Set<ThreatIndicator> parseIndicators(String codes) {
        java.util.Set<ThreatIndicator> indicators = java.util.EnumSet.noneOf(ThreatIndicator.class);
        if (codes != null) {
            for (String code : codes.split(",")) {
                ThreatIndicator.fromCode(code).ifPresent(indicators::add);
            }
        }
        return indicators;
    }
}
