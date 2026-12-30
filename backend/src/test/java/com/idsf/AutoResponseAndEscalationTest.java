package com.idsf;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.idsf.controller.BlocklistController;
import com.idsf.controller.ResponsePolicyController;
import com.idsf.entity.RecommendedAction;
import com.idsf.entity.ThreatClass;
import com.idsf.service.AlertNotificationService;
import com.idsf.service.AutoResponseService;
import com.idsf.service.BlockedEntityService;
import com.idsf.service.DeterministicEventEvaluator;
import com.idsf.service.TenantAccessService;
import java.math.BigDecimal;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.jdbc.JdbcTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.web.server.ResponseStatusException;

@JdbcTest(properties = "spring.datasource.url=jdbc:h2:mem:auto-response-test;MODE=PostgreSQL;DB_CLOSE_DELAY=-1")
@Import({
    ResponsePolicyController.class,
    BlocklistController.class,
    AutoResponseService.class,
    BlockedEntityService.class,
    AlertNotificationService.class,
    TenantAccessService.class,
    DeterministicEventEvaluator.class
})
class AutoResponseAndEscalationTest {

    @Autowired
    JdbcTemplate jdbc;

    @Autowired
    AutoResponseService autoResponse;

    @Autowired
    BlockedEntityService blocklist;

    @Autowired
    ResponsePolicyController policyController;

    @Autowired
    DeterministicEventEvaluator evaluator;

    private UUID organizationId;
    private TestingAuthenticationToken admin;
    private TestingAuthenticationToken analyst;

    @BeforeEach
    void setUp() {
        jdbc.execute("CREATE TABLE IF NOT EXISTS users (id UUID PRIMARY KEY, username VARCHAR(64), enabled BOOLEAN)");
        jdbc.execute("CREATE TABLE IF NOT EXISTS organizations (id UUID PRIMARY KEY, retention_days INTEGER DEFAULT 365)");
        jdbc.execute("CREATE TABLE IF NOT EXISTS organization_memberships (organization_id UUID NOT NULL, user_id UUID NOT NULL, role VARCHAR(16) NOT NULL)");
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
                CREATE TABLE IF NOT EXISTS monitored_events (
                    id UUID PRIMARY KEY,
                    organization_id UUID,
                    db_user VARCHAR(128) NOT NULL,
                    client_addr VARCHAR(64),
                    normalized_query_metadata VARCHAR(2000),
                    event_time TIMESTAMP WITH TIME ZONE NOT NULL,
                    ingested_at TIMESTAMP WITH TIME ZONE NOT NULL
                )
                """);
        jdbc.execute("""
                CREATE TABLE IF NOT EXISTS detection_results (
                    id UUID PRIMARY KEY,
                    event_id UUID NOT NULL,
                    threat_class VARCHAR(32) NOT NULL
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
                    source_event_id UUID
                )
                """);
        jdbc.execute("""
                CREATE TABLE IF NOT EXISTS organization_response_policies (
                    organization_id UUID PRIMARY KEY,
                    auto_response_enabled BOOLEAN NOT NULL DEFAULT TRUE,
                    auto_block_sql_injection BOOLEAN NOT NULL DEFAULT TRUE,
                    auto_block_nosql_injection BOOLEAN NOT NULL DEFAULT TRUE,
                    auto_rollback_privilege_abuse BOOLEAN NOT NULL DEFAULT TRUE,
                    auto_block_abnormal_high BOOLEAN NOT NULL DEFAULT TRUE,
                    query_repeat_threshold INTEGER NOT NULL DEFAULT 2,
                    user_repeat_threshold INTEGER NOT NULL DEFAULT 3,
                    ip_repeat_threshold INTEGER NOT NULL DEFAULT 3,
                    window_minutes INTEGER NOT NULL DEFAULT 15,
                    updated_by VARCHAR(64),
                    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """);
        jdbc.execute("""
                CREATE TABLE IF NOT EXISTS auto_response_actions (
                    id UUID PRIMARY KEY,
                    organization_id UUID NOT NULL,
                    event_id UUID NOT NULL,
                    threat_class VARCHAR(32) NOT NULL,
                    risk_band VARCHAR(16) NOT NULL,
                    risk_score NUMERIC(6,5) NOT NULL,
                    action_taken VARCHAR(32) NOT NULL,
                    executed BOOLEAN NOT NULL DEFAULT TRUE,
                    db_user VARCHAR(128) NOT NULL,
                    client_addr VARCHAR(64),
                    query_pattern VARCHAR(512),
                    auto_blocked_targets VARCHAR(255),
                    trigger_reason VARCHAR(500) NOT NULL,
                    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """);

        organizationId = UUID.randomUUID();
        UUID adminId = UUID.randomUUID();
        UUID analystId = UUID.randomUUID();
        jdbc.update("DELETE FROM auto_response_actions");
        jdbc.update("DELETE FROM blocked_entities");
        jdbc.update("DELETE FROM detection_results");
        jdbc.update("DELETE FROM monitored_events");
        jdbc.update("DELETE FROM organization_response_policies");
        jdbc.update("DELETE FROM tenant_audit_logs");
        jdbc.update("DELETE FROM organization_memberships");
        jdbc.update("DELETE FROM organizations");
        jdbc.update("DELETE FROM users");

        jdbc.update("INSERT INTO users (id, username, enabled) VALUES (?, 'owner', TRUE)", adminId);
        jdbc.update("INSERT INTO users (id, username, enabled) VALUES (?, 'analyst', TRUE)", analystId);
        jdbc.update("INSERT INTO organizations (id) VALUES (?)", organizationId);
        jdbc.update("INSERT INTO organization_memberships (organization_id, user_id, role) VALUES (?, ?, 'OWNER')", organizationId, adminId);
        jdbc.update("INSERT INTO organization_memberships (organization_id, user_id, role) VALUES (?, ?, 'ANALYST')", organizationId, analystId);
        jdbc.update("INSERT INTO organization_response_policies (organization_id) VALUES (?)", organizationId);

        admin = new TestingAuthenticationToken("owner", "n/a");
        analyst = new TestingAuthenticationToken("analyst", "n/a");
    }

    @Test
    void escalatesRepeatedQueryUserAndIpAndResetsWindowWhenAdminUnblocks() {
        String sqli = "SELECT * FROM users WHERE username = ? OR ? = ?";
        var sqliEval = evaluator.evaluate("app_user", "SELECT", "TABLE", sqli, new BigDecimal("0.5"), Set.of());

        // Hit 1: SQLi blocks query automatically, does not yet add repeat blocks
        UUID e1 = recordEvent("app_user", "10.0.0.5", sqli, sqliEval.threatClass(), Instant.now());
        var out1 = autoResponse.applyPolicy(organizationId, e1, "app_user", "10.0.0.5", sqli, sqliEval);
        assertThat(out1.executed()).isTrue();
        assertThat(out1.actionTaken()).isEqualTo(RecommendedAction.BLOCK_QUERY);
        assertThat(out1.autoBlockedTargets()).isEmpty();

        // Hit 2 (same query): triggers QUERY auto-block (threshold=2)
        UUID e2 = recordEvent("app_user", "10.0.0.5", sqli, sqliEval.threatClass(), Instant.now());
        var out2 = autoResponse.applyPolicy(organizationId, e2, "app_user", "10.0.0.5", sqli, sqliEval);
        assertThat(out2.executed()).isTrue();
        assertThat(out2.autoBlockedTargets()).containsExactly("QUERY");

        // Hit 3 (same user + same IP): triggers USER + IP auto-block (threshold=3)
        String privQuery = "GRANT SELECT ON TABLE accounts TO intern_user";
        var privEval = evaluator.evaluate("app_user", "GRANT", "TABLE", privQuery, new BigDecimal("0.5"), Set.of());
        UUID e3 = recordEvent("app_user", "10.0.0.5", privQuery, privEval.threatClass(), Instant.now());
        var out3 = autoResponse.applyPolicy(organizationId, e3, "app_user", "10.0.0.5", privQuery, privEval);
        assertThat(out3.executed()).isTrue();
        assertThat(out3.actionTaken()).isEqualTo(RecommendedAction.ROLL_BACK_TRANSACTION);
        assertThat(out3.autoBlockedTargets()).containsExactlyInAnyOrder("USER:app_user", "IP:10.0.0.5");

        // Subsequent benign query from blocked user/IP is automatically blocked by active block rule
        String benign = "SELECT name FROM customers WHERE id = ?";
        var benignEval = evaluator.evaluate("app_user", "SELECT", "TABLE", benign, new BigDecimal("0.5"), Set.of());
        UUID e4 = recordEvent("app_user", "10.0.0.5", benign, ThreatClass.BENIGN, Instant.now());
        var out4 = autoResponse.applyPolicy(organizationId, e4, "app_user", "10.0.0.5", benign, benignEval);
        assertThat(out4.alreadyBlocked()).isTrue();
        assertThat(out4.executed()).isTrue();
        assertThat(out4.actionTaken()).isEqualTo(RecommendedAction.BLOCK_QUERY);
        assertThat(out4.rationale()).contains("Response: BLOCK_QUERY because user app_user is on the blocklist (class remains BENIGN)");

        // Admin unblocks USER and IP -> sliding counter resets cleanly
        blocklist.unblockTarget(organizationId, "USER", "app_user", "owner");
        blocklist.unblockTarget(organizationId, "IP", "10.0.0.5", "owner");
        UUID e5 = recordEvent("app_user", "10.0.0.5", "DELETE FROM audit_logs", ThreatClass.ABNORMAL_QUERY, Instant.now());
        var abnormalEval = evaluator.evaluate("app_user", "DELETE", "TABLE", "DELETE FROM audit_logs", new BigDecimal("0.5"), Set.of());
        var out5 = autoResponse.applyPolicy(organizationId, e5, "app_user", "10.0.0.5", "DELETE FROM audit_logs", abnormalEval);
        assertThat(out5.alreadyBlocked()).isFalse();
        assertThat(out5.autoBlockedTargets()).isEmpty();
    }

    @Test
    void policyControllerEnforcesAdminRoleAndUpdatesThresholds() {
        var initial = policyController.getPolicy(organizationId, analyst);
        assertThat(initial.get("autoResponseEnabled")).isEqualTo(true);
        assertThat(initial.get("userRepeatThreshold")).isEqualTo(3);

        var req = new ResponsePolicyController.ResponsePolicyRequest(
                false, true, true, true, false, 3, 5, 4, 30);
        assertThatThrownBy(() -> policyController.updatePolicy(organizationId, analyst, req))
                .isInstanceOf(ResponseStatusException.class);

        Map<String, Object> updated = policyController.updatePolicy(organizationId, admin, req);
        assertThat(updated.get("autoResponseEnabled")).isEqualTo(false);
        assertThat(updated.get("userRepeatThreshold")).isEqualTo(5);
        assertThat(updated.get("ipRepeatThreshold")).isEqualTo(4);
    }

    private UUID recordEvent(String user, String ip, String query, ThreatClass threatClass, Instant at) {
        UUID eventId = UUID.randomUUID();
        jdbc.update(
                """
                INSERT INTO monitored_events (id, organization_id, db_user, client_addr, normalized_query_metadata, event_time, ingested_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                eventId, organizationId, user, ip, query, Timestamp.from(at), Timestamp.from(at));
        jdbc.update(
                "INSERT INTO detection_results (id, event_id, threat_class) VALUES (?, ?, ?)",
                UUID.randomUUID(), eventId, threatClass.name());
        return eventId;
    }
}
