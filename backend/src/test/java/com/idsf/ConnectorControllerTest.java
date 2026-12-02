package com.idsf;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.assertThat;

import com.idsf.controller.ConnectorController;
import com.idsf.service.ConnectorAuditService;
import com.idsf.service.CanonicalEventEvaluationService;
import com.idsf.service.ConnectorEventProcessingService;
import com.idsf.service.DeterministicEventEvaluator;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.UUID;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.jdbc.JdbcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.server.ResponseStatusException;

@JdbcTest(properties = "spring.datasource.url=jdbc:h2:mem:connector-controller-test;MODE=PostgreSQL;DB_CLOSE_DELAY=-1")
@Import({
    ConnectorController.class,
    ConnectorAuditService.class,
    ConnectorEventProcessingService.class,
    CanonicalEventEvaluationService.class,
    DeterministicEventEvaluator.class
})
class ConnectorControllerTest {

    @Autowired
    JdbcTemplate jdbc;

    @Autowired
    ConnectorController connectors;

    @BeforeEach
    void setup() {
        jdbc.execute("CREATE DOMAIN IF NOT EXISTS JSONB AS JSON");
        jdbc.execute(
                """
                CREATE TABLE IF NOT EXISTS connector_enrollment_tokens (
                    id UUID PRIMARY KEY,
                    organization_id UUID NOT NULL,
                    database_id UUID NOT NULL,
                    token_hash CHAR(64) NOT NULL,
                    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
                    consumed_at TIMESTAMP WITH TIME ZONE
                )
                """);
        jdbc.execute(
                """
                CREATE TABLE IF NOT EXISTS connector_registrations (
                    id UUID PRIMARY KEY,
                    organization_id UUID NOT NULL,
                    database_id UUID NOT NULL,
                    credential_hash CHAR(64) NOT NULL,
                    previous_credential_hash CHAR(64),
                    previous_credential_expires_at TIMESTAMP WITH TIME ZONE,
                    version VARCHAR(64) DEFAULT 'unknown',
                    status VARCHAR(16) DEFAULT 'ACTIVE',
                    enrolled_at TIMESTAMP WITH TIME ZONE DEFAULT now(),
                    last_heartbeat_at TIMESTAMP WITH TIME ZONE,
                    revoked_at TIMESTAMP WITH TIME ZONE,
                    monitoring_status VARCHAR(24) DEFAULT 'CONNECTED',
                    last_log_file VARCHAR(255),
                    last_log_offset BIGINT DEFAULT 0,
                    last_event_at TIMESTAMP WITH TIME ZONE,
                    parsing_error_count BIGINT DEFAULT 0,
                    log_gap_count BIGINT DEFAULT 0,
                    duplicate_event_count BIGINT DEFAULT 0,
                    configuration_change_count BIGINT DEFAULT 0
                )
                """);
        jdbc.execute(
                "CREATE TABLE IF NOT EXISTS monitored_databases (id UUID PRIMARY KEY, organization_id UUID, state VARCHAR(24))");
        jdbc.execute(
                """
                CREATE TABLE IF NOT EXISTS connector_events (
                    id UUID PRIMARY KEY,
                    organization_id UUID,
                    database_id UUID,
                    connector_id UUID,
                    event_time TIMESTAMP WITH TIME ZONE,
                    normalized_query_metadata VARCHAR(2000),
                    db_role VARCHAR(128),
                    masked_values JSON,
                    actor VARCHAR(128),
                    database_name VARCHAR(128),
                    object_type VARCHAR(64),
                    object_name VARCHAR(256),
                    operation_type VARCHAR(32),
                    query_evidence VARCHAR(512) DEFAULT ''
                )
                """);
        jdbc.execute("""
                CREATE TABLE IF NOT EXISTS monitored_events (
                    id UUID PRIMARY KEY,
                    organization_id UUID,
                    source_database VARCHAR(128) NOT NULL,
                    db_user VARCHAR(128) NOT NULL,
                    db_role VARCHAR(128) NOT NULL,
                    session_id VARCHAR(128),
                    client_addr VARCHAR(64),
                    asset_name VARCHAR(256) NOT NULL,
                    asset_sensitivity NUMERIC(4, 3),
                    event_time TIMESTAMP WITH TIME ZONE NOT NULL,
                    ingested_at TIMESTAMP WITH TIME ZONE NOT NULL,
                    fixture_label VARCHAR(64),
                    database_id UUID,
                    connector_id UUID,
                    connector_event_id UUID UNIQUE,
                    object_type VARCHAR(64),
                    operation_type VARCHAR(32),
                    query_evidence VARCHAR(512) DEFAULT '',
                    normalized_query_metadata VARCHAR(2000)
                )
                """);
        jdbc.execute("""
                CREATE TABLE IF NOT EXISTS detection_results (
                    id UUID PRIMARY KEY,
                    event_id UUID NOT NULL,
                    threat_class VARCHAR(32) NOT NULL,
                    evidence_sufficiency VARCHAR(32) NOT NULL DEFAULT 'INSUFFICIENT',
                    rule_score NUMERIC(6, 5) NOT NULL,
                    anomaly_score NUMERIC(6, 5) NOT NULL,
                    combined_score NUMERIC(6, 5) NOT NULL,
                    model_version VARCHAR(32) NOT NULL,
                    rule_id VARCHAR(64),
                    explanation VARCHAR(512),
                    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
                    UNIQUE (event_id)
                )
                """);
        jdbc.execute("""
                CREATE TABLE IF NOT EXISTS risk_assessments (
                    id UUID PRIMARY KEY,
                    event_id UUID NOT NULL,
                    detection_id UUID NOT NULL,
                    role_factor NUMERIC(6, 5) NOT NULL,
                    anomaly_factor NUMERIC(6, 5) NOT NULL,
                    asset_sensitivity NUMERIC(6, 5) NOT NULL,
                    impact_factor NUMERIC(6, 5) NOT NULL,
                    risk_score NUMERIC(6, 5) NOT NULL,
                    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
                    risk_band VARCHAR(16),
                    evaluation_version VARCHAR(32),
                    UNIQUE (event_id)
                )
                """);
        jdbc.execute("""
                CREATE TABLE IF NOT EXISTS response_decisions (
                    id UUID PRIMARY KEY,
                    event_id UUID NOT NULL,
                    risk_id UUID NOT NULL,
                    recommended_action VARCHAR(32) NOT NULL,
                    enforcement_enabled BOOLEAN NOT NULL,
                    executed BOOLEAN NOT NULL,
                    rationale CLOB NOT NULL,
                    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
                    evaluation_version VARCHAR(32),
                    UNIQUE (event_id)
                )
                """);
        jdbc.execute(
                "CREATE TABLE IF NOT EXISTS tenant_audit_logs (id UUID DEFAULT random_uuid() NOT NULL PRIMARY KEY, organization_id UUID, actor_username VARCHAR(64), action VARCHAR(128), resource_type VARCHAR(64), resource_id VARCHAR(64), created_at TIMESTAMP WITH TIME ZONE DEFAULT now())");
        jdbc.update("DELETE FROM connector_enrollment_tokens");
        jdbc.update("DELETE FROM connector_registrations");
        jdbc.update("DELETE FROM monitored_databases");
        jdbc.update("DELETE FROM response_decisions");
        jdbc.update("DELETE FROM risk_assessments");
        jdbc.update("DELETE FROM detection_results");
        jdbc.update("DELETE FROM monitored_events");
        jdbc.update("DELETE FROM connector_events");
        jdbc.update("DELETE FROM tenant_audit_logs");
    }

    @Test
    void expiredOrAlreadyUsedEnrollmentTokenIsRejected() {
        String expired = "expired-enrollment";
        String consumed = "consumed-enrollment";
        jdbc.update(
                """
                INSERT INTO connector_enrollment_tokens
                    (id, organization_id, database_id, token_hash, expires_at, consumed_at)
                VALUES (?, ?, ?, ?, ?, NULL)
                """,
                UUID.randomUUID(),
                UUID.randomUUID(),
                UUID.randomUUID(),
                hash(expired),
                Instant.now().minusSeconds(1));
        jdbc.update(
                """
                INSERT INTO connector_enrollment_tokens
                    (id, organization_id, database_id, token_hash, expires_at, consumed_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                UUID.randomUUID(),
                UUID.randomUUID(),
                UUID.randomUUID(),
                hash(consumed),
                Instant.now().plusSeconds(60),
                Instant.now());
        assertThatThrownBy(() -> connectors.enroll(new ConnectorController.EnrollmentRequest(expired, "test")))
                .isInstanceOf(ResponseStatusException.class)
                .satisfies(error -> org.assertj.core.api.Assertions.assertThat(
                                ((ResponseStatusException) error).getStatusCode())
                        .isEqualTo(HttpStatus.UNAUTHORIZED));
        assertThatThrownBy(() -> connectors.enroll(new ConnectorController.EnrollmentRequest(consumed, "test")))
                .isInstanceOf(ResponseStatusException.class)
                .hasMessageContaining("invalid, expired, or already used");
    }

    @Test
    void enrollmentIsOneTimeAndConnectorCanHeartbeat() {
        UUID organizationId = UUID.randomUUID();
        UUID databaseId = UUID.randomUUID();
        String enrollmentToken = "one-time-enrollment";
        jdbc.update("INSERT INTO monitored_databases (id, organization_id, state) VALUES (?, ?, 'PENDING_SETUP')", databaseId, organizationId);
        jdbc.update(
                """
                INSERT INTO connector_enrollment_tokens
                    (id, organization_id, database_id, token_hash, expires_at, consumed_at)
                VALUES (?, ?, ?, ?, ?, NULL)
                """,
                UUID.randomUUID(),
                organizationId,
                databaseId,
                hash(enrollmentToken),
                Instant.now().plusSeconds(60));

        var enrolled = connectors.enroll(new ConnectorController.EnrollmentRequest(enrollmentToken, "test-version"));
        UUID connectorId = UUID.fromString((String) enrolled.get("connectorId"));
        assertThat(enrolled.get("queryExecution")).isEqualTo(false);

        connectors.heartbeat(
                "Bearer " + enrolled.get("accessToken"),
                heartbeat(organizationId, databaseId, connectorId, 0));
        connectors.heartbeat(
                "Bearer " + enrolled.get("accessToken"),
                heartbeat(organizationId, databaseId, connectorId, 1));
        assertThat(jdbc.queryForObject(
                        "SELECT COUNT(*) FROM tenant_audit_logs WHERE action = 'CONNECTOR_CONFIGURATION_CHANGED'",
                        Integer.class))
                .isEqualTo(1);

        assertThatThrownBy(() -> connectors.enroll(new ConnectorController.EnrollmentRequest(enrollmentToken, "test-version")))
                .isInstanceOf(ResponseStatusException.class)
                .hasMessageContaining("invalid, expired, or already used");
    }

    @Test
    void invalidAndRevokedConnectorCredentialsAreRejected() {
        String revokedCredential = "revoked-credential";
        jdbc.update(
                """
                INSERT INTO connector_registrations (id, organization_id, database_id, credential_hash, status)
                VALUES (?, ?, ?, ?, 'REVOKED')
                """,
                UUID.randomUUID(),
                UUID.randomUUID(),
                UUID.randomUUID(),
                hash(revokedCredential));
        var heartbeat = new ConnectorController.HeartbeatRequest(
                UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(),
                "test", "CONNECTED", null, 0, null, 0, 0, 0, 0);
        assertThatThrownBy(() -> connectors.heartbeat("Bearer invalid", heartbeat))
                .isInstanceOf(ResponseStatusException.class)
                .hasMessageContaining("invalid or revoked");
        assertThatThrownBy(() -> connectors.heartbeat("Bearer " + revokedCredential, heartbeat))
                .isInstanceOf(ResponseStatusException.class)
                .hasMessageContaining("invalid or revoked");
    }

    @Test
    void ingestionStoresOnlyMaskedEventsUnderAuthenticatedConnectorScope() {
        UUID organizationId = UUID.randomUUID();
        UUID databaseId = UUID.randomUUID();
        jdbc.update("INSERT INTO monitored_databases (id, organization_id, state) VALUES (?, ?, 'PENDING_SETUP')", databaseId, organizationId);
        String enrollmentToken = "event-enrollment-token";
        jdbc.update(
                """
                INSERT INTO connector_enrollment_tokens
                    (id, organization_id, database_id, token_hash, expires_at, consumed_at)
                VALUES (?, ?, ?, ?, ?, NULL)
                """,
                UUID.randomUUID(),
                organizationId,
                databaseId,
                hash(enrollmentToken),
                Instant.now().plusSeconds(60));
        var enrolled = connectors.enroll(new ConnectorController.EnrollmentRequest(enrollmentToken, "test-version"));
        UUID connectorId = UUID.fromString((String) enrolled.get("connectorId"));
        UUID eventId = UUID.randomUUID();
        var event = new ConnectorController.ConnectorEvent(
                eventId,
                Instant.now(),
                "SELECT * FROM accounts WHERE id = ?",
                "reporting_ro",
                "synthetic",
                "reporting_ro",
                "TABLE",
                "public.accounts",
                "SELECT",
                List.of("[REDACTED]"), null);
        var request = new ConnectorController.EventBatchRequest(
                organizationId, databaseId, connectorId, "test-version", List.of(event));

        assertThat(connectors.ingest("Bearer " + enrolled.get("accessToken"), request).get("received")).isEqualTo(1);
        var saved = jdbc.queryForMap(
                "SELECT organization_id, database_id, actor, database_name, operation_type FROM connector_events WHERE id = ?",
                eventId);
        assertThat(saved.get("organization_id")).isEqualTo(organizationId);
        assertThat(saved.get("database_id")).isEqualTo(databaseId);
        assertThat(saved.get("actor")).isEqualTo("reporting_ro");
        assertThat(saved.get("database_name")).isEqualTo("synthetic");
        assertThat(saved.get("operation_type")).isEqualTo("SELECT");
        assertThat(jdbc.queryForObject(
                        "SELECT COUNT(*) FROM detection_results WHERE event_id IN (SELECT id FROM monitored_events WHERE connector_event_id = ?)",
                        Integer.class,
                        eventId))
                .isEqualTo(1);
        assertThat(jdbc.queryForObject(
                        "SELECT COUNT(*) FROM risk_assessments WHERE event_id IN (SELECT id FROM monitored_events WHERE connector_event_id = ?)",
                        Integer.class,
                        eventId))
                .isEqualTo(1);
        assertThat(jdbc.queryForObject(
                        "SELECT COUNT(*) FROM response_decisions WHERE event_id IN (SELECT id FROM monitored_events WHERE connector_event_id = ?)",
                        Integer.class,
                        eventId))
                .isEqualTo(1);

        var crossTenant = new ConnectorController.EventBatchRequest(
                UUID.randomUUID(), databaseId, connectorId, "test-version", List.of(event));
        assertThatThrownBy(() -> connectors.ingest("Bearer " + enrolled.get("accessToken"), crossTenant))
                .isInstanceOf(ResponseStatusException.class)
                .satisfies(error -> assertThat(((ResponseStatusException) error).getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN));

        var rawValue = new ConnectorController.ConnectorEvent(
                UUID.randomUUID(),
                Instant.now(),
                "SELECT * FROM accounts WHERE email = 'private@example.invalid'",
                "reporting_ro",
                "synthetic",
                "reporting_ro",
                "TABLE",
                "public.accounts",
                "SELECT",
                List.of(), null);
        var rawRequest = new ConnectorController.EventBatchRequest(
                organizationId, databaseId, connectorId, "test-version", List.of(rawValue));
        assertThatThrownBy(() -> connectors.ingest("Bearer " + enrolled.get("accessToken"), rawRequest))
                .isInstanceOf(ResponseStatusException.class)
                .hasMessageContaining("unmasked value");
        var futureEvent = new ConnectorController.ConnectorEvent(
                UUID.randomUUID(),
                Instant.now().plusSeconds(3600),
                "SELECT * FROM accounts WHERE id = ?",
                "reporting_ro",
                "synthetic",
                "reporting_ro",
                "TABLE",
                "public.accounts",
                "SELECT",
                List.of(), null);
        var futureRequest = new ConnectorController.EventBatchRequest(
                organizationId, databaseId, connectorId, "test-version", List.of(futureEvent));
        assertThatThrownBy(() -> connectors.ingest("Bearer " + enrolled.get("accessToken"), futureRequest))
                .isInstanceOf(ResponseStatusException.class)
                .hasMessageContaining("future");
        assertThat(jdbc.queryForObject(
                        "SELECT COUNT(*) FROM tenant_audit_logs WHERE action = 'CONNECTOR_INGESTION_REJECTED'",
                        Integer.class))
                .isEqualTo(3);
    }

    private ConnectorController.HeartbeatRequest heartbeat(
            UUID organizationId, UUID databaseId, UUID connectorId, long configurationChanges) {
        return new ConnectorController.HeartbeatRequest(
                organizationId, databaseId, connectorId, "test-version", "MONITORING", "postgresql.log",
                512, null, 0, 0, 0, configurationChanges);
    }

    private String hash(String value) {
        try {
            return java.util.HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (java.security.NoSuchAlgorithmException exception) {
            throw new IllegalStateException(exception);
        }
    }
}
