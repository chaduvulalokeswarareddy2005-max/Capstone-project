package com.idsf;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.idsf.entity.RecommendedAction;
import com.idsf.entity.RiskBand;
import com.idsf.entity.ThreatClass;
import com.idsf.service.AlertNotificationService;
import com.idsf.service.AutoResponseService;
import com.idsf.service.BlockedEntityService;
import com.idsf.service.DeterministicEventEvaluator;
import java.math.BigDecimal;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.jdbc.JdbcTest;
import org.springframework.context.annotation.Import;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;

@JdbcTest(properties = "spring.datasource.url=jdbc:h2:mem:alert-cooldown-test;MODE=PostgreSQL;DB_CLOSE_DELAY=-1")
@Import({
    AlertNotificationService.class,
    BlockedEntityService.class,
    DeterministicEventEvaluator.class
})
class AlertCooldownTest {

    @Autowired
    JdbcTemplate jdbc;

    @Autowired
    AlertNotificationService notificationService;

    @Autowired
    DeterministicEventEvaluator evaluator;

    private UUID organizationId;

    @BeforeEach
    void setUp() {
        jdbc.execute("CREATE TABLE IF NOT EXISTS organizations (id UUID PRIMARY KEY, retention_days INTEGER DEFAULT 365)");
        jdbc.execute("""
                CREATE TABLE IF NOT EXISTS monitored_databases (
                    id UUID PRIMARY KEY,
                    organization_id UUID NOT NULL,
                    name VARCHAR(160) NOT NULL,
                    database_type VARCHAR(24) NOT NULL DEFAULT 'POSTGRESQL',
                    state VARCHAR(24) NOT NULL DEFAULT 'PENDING_SETUP',
                    authorization_confirmed BOOLEAN NOT NULL DEFAULT TRUE,
                    authorization_reference VARCHAR(500) NOT NULL,
                    raw_query_collection_enabled BOOLEAN NOT NULL DEFAULT FALSE CHECK (raw_query_collection_enabled = FALSE)
                )
                """);
        jdbc.execute("""
                CREATE TABLE IF NOT EXISTS monitored_events (
                    id UUID PRIMARY KEY,
                    organization_id UUID,
                    event_time TIMESTAMP WITH TIME ZONE NOT NULL
                )
                """);
        jdbc.execute("""
                CREATE TABLE IF NOT EXISTS tenant_audit_logs (
                    id UUID DEFAULT RANDOM_UUID() NOT NULL PRIMARY KEY,
                    organization_id UUID,
                    actor_id UUID,
                    actor_username VARCHAR(64),
                    action VARCHAR(128),
                    resource_type VARCHAR(64),
                    resource_id VARCHAR(64),
                    details CLOB DEFAULT '{}',
                    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
                )
                """);
        jdbc.execute("""
                CREATE TABLE IF NOT EXISTS organization_alert_settings (
                    organization_id UUID PRIMARY KEY,
                    alert_email VARCHAR(255) NOT NULL,
                    mobile_number VARCHAR(32),
                    email_enabled BOOLEAN NOT NULL DEFAULT TRUE,
                    sms_enabled BOOLEAN NOT NULL DEFAULT FALSE,
                    whatsapp_enabled BOOLEAN NOT NULL DEFAULT FALSE,
                    medium_delay_minutes INTEGER NOT NULL DEFAULT 5,
                    updated_by VARCHAR(64),
                    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """);
        jdbc.execute("""
                CREATE TABLE IF NOT EXISTS alert_notifications (
                    id UUID PRIMARY KEY,
                    organization_id UUID NOT NULL,
                    event_id UUID,
                    threat_class VARCHAR(32) NOT NULL,
                    risk_band VARCHAR(16) NOT NULL,
                    risk_score NUMERIC(6,5) NOT NULL,
                    channel VARCHAR(16) NOT NULL,
                    recipient VARCHAR(255) NOT NULL,
                    dispatch_mode VARCHAR(16) NOT NULL CHECK (dispatch_mode IN ('IMMEDIATE', 'DELAYED')),
                    status VARCHAR(24) NOT NULL CHECK (status IN ('PENDING', 'SENT', 'SIMULATED', 'FAILED', 'SUPPRESSED')),
                    scheduled_for TIMESTAMP WITH TIME ZONE NOT NULL,
                    sent_at TIMESTAMP WITH TIME ZONE,
                    subject VARCHAR(255),
                    summary VARCHAR(1000),
                    error_message VARCHAR(500),
                    cooldown_key VARCHAR(255),
                    suppressed_count INTEGER NOT NULL DEFAULT 0,
                    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """);
        jdbc.execute("""
                CREATE TABLE IF NOT EXISTS blocked_entities (
                    id UUID PRIMARY KEY,
                    organization_id UUID NOT NULL,
                    target_type VARCHAR(16) NOT NULL,
                    target_value VARCHAR(128) NOT NULL,
                    reason VARCHAR(500),
                    blocked_by VARCHAR(64) NOT NULL,
                    active BOOLEAN NOT NULL DEFAULT TRUE,
                    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    unblocked_at TIMESTAMP WITH TIME ZONE,
                    unblocked_by VARCHAR(64),
                    auto_blocked BOOLEAN NOT NULL DEFAULT FALSE,
                    trigger_count INTEGER NOT NULL DEFAULT 1,
                    source_event_id UUID,
                    expires_at TIMESTAMP WITH TIME ZONE
                )
                """);

        jdbc.update("DELETE FROM alert_notifications");
        jdbc.update("DELETE FROM monitored_events");
        jdbc.update("DELETE FROM monitored_databases");
        jdbc.update("DELETE FROM organization_alert_settings");
        jdbc.update("DELETE FROM organizations");

        organizationId = UUID.randomUUID();
        jdbc.update("INSERT INTO organizations (id) VALUES (?)", organizationId);
        jdbc.update(
                """
                INSERT INTO organization_alert_settings (organization_id, alert_email, email_enabled, sms_enabled, whatsapp_enabled, medium_delay_minutes)
                VALUES (?, 'secops@example.com', TRUE, FALSE, FALSE, 5)
                """,
                organizationId);
    }

    @Test
    void suppressesDuplicateEmailsWithinCooldownReportsCountAfterExpiryAndDoesNotSuppressDistinctIdentities() {
        String query = "SELECT * FROM users WHERE username = ? OR ? = ?";
        var eval = evaluator.evaluate("app_user", "SELECT", "TABLE", query, new BigDecimal("0.5"), Set.of());
        var outcome = new AutoResponseService.ResponseOutcome(
                true, true, RecommendedAction.BLOCK_QUERY, "Response: BLOCK_QUERY applied in IDSF.", false, List.of());

        // 5 identical alerts for same org/user/ip/query -> 1 dispatched, 4 SUPPRESSED
        for (int i = 0; i < 5; i++) {
            UUID eventId = insertEvent();
            notificationService.onEventEvaluated(
                    organizationId, eventId, "app_user", "app_user", "10.0.0.5",
                    "shopdb", "users", "SELECT", query, outcome.rationale(), eval, outcome);
        }

        List<Map<String, Object>> logs = notificationService.listNotifications(organizationId, 20);
        assertThat(logs).hasSize(5);
        long suppressed = logs.stream().filter(r -> "SUPPRESSED".equals(r.get("status"))).count();
        long sentOrSimulated = logs.stream().filter(r -> "SIMULATED".equals(r.get("status")) || "SENT".equals(r.get("status"))).count();
        assertThat(sentOrSimulated).isEqualTo(1);
        assertThat(suppressed).isEqualTo(4);

        // Different user, different IP, or different pattern is NOT suppressed
        UUID diffUserEvent = insertEvent();
        notificationService.onEventEvaluated(
                organizationId, diffUserEvent, "other_user", "other_user", "10.0.0.5",
                "shopdb", "users", "SELECT", query, outcome.rationale(), eval, outcome);
        UUID diffIpEvent = insertEvent();
        notificationService.onEventEvaluated(
                organizationId, diffIpEvent, "app_user", "app_user", "10.0.0.99",
                "shopdb", "users", "SELECT", query, outcome.rationale(), eval, outcome);
        UUID diffPatternEvent = insertEvent();
        String otherQuery = "SELECT id FROM orders WHERE id = ? UNION SELECT password FROM admin";
        notificationService.onEventEvaluated(
                organizationId, diffPatternEvent, "app_user", "app_user", "10.0.0.5",
                "shopdb", "orders", "SELECT", otherQuery, outcome.rationale(), eval, outcome);

        List<Map<String, Object>> afterDistinct = notificationService.listNotifications(organizationId, 20);
        assertThat(afterDistinct.stream().filter(r -> "SIMULATED".equals(r.get("status"))).count()).isEqualTo(4);

        // Backdate original alerts to simulate cooldown expiry -> next identical alert sends & reports 4 suppressed
        jdbc.update(
                "UPDATE alert_notifications SET created_at = ?",
                Timestamp.from(Instant.now().minus(10, ChronoUnit.MINUTES)));

        UUID afterExpiryEvent = insertEvent();
        notificationService.onEventEvaluated(
                organizationId, afterExpiryEvent, "app_user", "app_user", "10.0.0.5",
                "shopdb", "users", "SELECT", query, outcome.rationale(), eval, outcome);

        List<Map<String, Object>> finalLogs = notificationService.listNotifications(organizationId, 20);
        Map<String, Object> newest = finalLogs.getFirst();
        assertThat(newest.get("status")).isEqualTo("SIMULATED");
        assertThat(String.valueOf(newest.get("summary"))).contains("4 similar alerts suppressed");
        assertThat(((Number) newest.get("suppressedCount")).intValue()).isEqualTo(4);
    }

    @Test
    void databaseConstraintForbidsEnablingRawQueryCollection() {
        assertThatThrownBy(() -> jdbc.update(
                """
                INSERT INTO monitored_databases (id, organization_id, name, authorization_reference, raw_query_collection_enabled)
                VALUES (?, ?, 'bad-db', 'TICKET-123456', TRUE)
                """,
                UUID.randomUUID(),
                organizationId))
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    private UUID insertEvent() {
        UUID eventId = UUID.randomUUID();
        jdbc.update("INSERT INTO monitored_events (id, organization_id, event_time) VALUES (?, ?, ?)",
                eventId, organizationId, Timestamp.from(Instant.now()));
        return eventId;
    }
}
