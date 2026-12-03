package com.idsf;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.idsf.controller.AlertSettingsController;
import com.idsf.controller.BlocklistController;
import com.idsf.entity.EvidenceSufficiency;
import com.idsf.entity.RecommendedAction;
import com.idsf.entity.RiskBand;
import com.idsf.entity.ThreatClass;
import com.idsf.service.AlertNotificationService;
import com.idsf.service.BlockedEntityService;
import com.idsf.service.DeterministicEventEvaluator;
import com.idsf.service.TenantAccessService;
import com.sun.net.httpserver.HttpServer;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.jdbc.JdbcTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.web.server.ResponseStatusException;

@JdbcTest(properties = "spring.datasource.url=jdbc:h2:mem:alerts-blocklist-test;MODE=PostgreSQL;DB_CLOSE_DELAY=-1")
@Import({
    AlertSettingsController.class,
    BlocklistController.class,
    AlertNotificationService.class,
    BlockedEntityService.class,
    TenantAccessService.class
})
class AlertNotificationAndBlocklistTest {

    @Autowired
    JdbcTemplate jdbc;

    @Autowired
    AlertSettingsController alertSettings;

    @Autowired
    BlocklistController blocklistController;

    @Autowired
    AlertNotificationService notificationService;

    @Autowired
    BlockedEntityService blockedEntityService;

    private UUID organizationId;
    private UUID adminUserId;
    private TestingAuthenticationToken admin;
    private TestingAuthenticationToken analyst;

    @BeforeEach
    void setUp() {
        jdbc.execute("CREATE TABLE IF NOT EXISTS users (id UUID PRIMARY KEY, username VARCHAR(64), enabled BOOLEAN)");
        jdbc.execute("CREATE TABLE IF NOT EXISTS organizations (id UUID PRIMARY KEY, retention_days INTEGER DEFAULT 365)");
        jdbc.execute("""
                CREATE TABLE IF NOT EXISTS organization_memberships (
                    organization_id UUID NOT NULL,
                    user_id UUID NOT NULL,
                    role VARCHAR(16) NOT NULL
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
                    dispatch_mode VARCHAR(16) NOT NULL,
                    status VARCHAR(24) NOT NULL,
                    scheduled_for TIMESTAMP WITH TIME ZONE NOT NULL,
                    sent_at TIMESTAMP WITH TIME ZONE,
                    subject VARCHAR(255),
                    summary VARCHAR(1000),
                    error_message VARCHAR(500),
                    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE (event_id, channel)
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
                    unblocked_by VARCHAR(64)
                )
                """);
        jdbc.update("DELETE FROM blocked_entities");
        jdbc.update("DELETE FROM alert_notifications");
        jdbc.update("DELETE FROM organization_alert_settings");
        jdbc.update("DELETE FROM tenant_audit_logs");
        jdbc.update("DELETE FROM monitored_events");
        jdbc.update("DELETE FROM organization_memberships");
        jdbc.update("DELETE FROM organizations");
        jdbc.update("DELETE FROM users");

        organizationId = UUID.randomUUID();
        adminUserId = UUID.randomUUID();
        UUID analystId = UUID.randomUUID();
        jdbc.update("INSERT INTO organizations (id) VALUES (?)", organizationId);
        jdbc.update("INSERT INTO users (id, username, enabled) VALUES (?, 'org-admin', TRUE)", adminUserId);
        jdbc.update("INSERT INTO users (id, username, enabled) VALUES (?, 'org-analyst', TRUE)", analystId);
        jdbc.update(
                "INSERT INTO organization_memberships (organization_id, user_id, role) VALUES (?, ?, 'ADMIN')",
                organizationId,
                adminUserId);
        jdbc.update(
                "INSERT INTO organization_memberships (organization_id, user_id, role) VALUES (?, ?, 'ANALYST')",
                organizationId,
                analystId);
        admin = new TestingAuthenticationToken("org-admin", "unused");
        analyst = new TestingAuthenticationToken("org-analyst", "unused");
    }

    @Test
    void emailIsMandatoryAndRiskControlsImmediateVsFiveMinuteDelay() {
        assertThatThrownBy(() -> alertSettings.updateSettings(
                        organizationId,
                        admin,
                        new AlertSettingsController.AlertSettingsRequest("secops@outlook.com", "", false, false, false, 5)))
                .isInstanceOf(ResponseStatusException.class)
                .hasMessageContaining("Email alerting is mandatory");

        assertThatThrownBy(() -> alertSettings.updateSettings(
                        organizationId,
                        admin,
                        new AlertSettingsController.AlertSettingsRequest("secops@outlook.com", "", true, true, false, 5)))
                .isInstanceOf(ResponseStatusException.class)
                .hasMessageContaining("Mobile number is required");

        assertThatThrownBy(() -> alertSettings.updateSettings(
                        organizationId,
                        analyst,
                        new AlertSettingsController.AlertSettingsRequest("secops@outlook.com", "", true, false, false, 5)))
                .isInstanceOf(ResponseStatusException.class)
                .hasMessageContaining("Insufficient organization role");

        var saved = alertSettings.updateSettings(
                organizationId,
                admin,
                new AlertSettingsController.AlertSettingsRequest(
                        "secops@outlook.com", "+919876543210", true, true, true, 5));
        assertThat(saved.get("configured")).isEqualTo(true);
        assertThat(saved.get("alertEmail")).isEqualTo("secops@outlook.com");

        UUID criticalEventId = UUID.randomUUID();
        UUID mediumEventId = UUID.randomUUID();
        jdbc.update("INSERT INTO monitored_events (id, organization_id, event_time) VALUES (?, ?, ?)",
                criticalEventId, organizationId, Instant.now());
        jdbc.update("INSERT INTO monitored_events (id, organization_id, event_time) VALUES (?, ?, ?)",
                mediumEventId, organizationId, Instant.now());

        notificationService.onEventEvaluated(
                organizationId,
                criticalEventId,
                "app_user",
                "shopdb",
                "users",
                "SELECT",
                new DeterministicEventEvaluator.Evaluation(
                        ThreatClass.SQL_INJECTION,
                        EvidenceSufficiency.SUPPORTED_RULE_MATCH,
                        "SQLI_TAUTOLOGY",
                        "Tautology",
                        0.92,
                        0.0,
                        0.55,
                        0.5,
                        0.92,
                        0.5,
                        1.0,
                        0.776,
                        RiskBand.CRITICAL,
                        RecommendedAction.BLOCK_QUERY));

        notificationService.onEventEvaluated(
                organizationId,
                mediumEventId,
                "app_user",
                "shopdb",
                "information_schema.columns",
                "SELECT",
                new DeterministicEventEvaluator.Evaluation(
                        ThreatClass.ABNORMAL_QUERY,
                        EvidenceSufficiency.SUPPORTED_RULE_MATCH,
                        "ABNORMAL_SYSTEM_CATALOG",
                        "Catalog recon",
                        0.0,
                        0.60,
                        0.24,
                        0.5,
                        0.60,
                        0.5,
                        0.35,
                        0.485,
                        RiskBand.MEDIUM,
                        RecommendedAction.ALERT_ADMINISTRATOR));

        List<Map<String, Object>> history = alertSettings.listNotifications(organizationId, 20, admin);
        assertThat(history).hasSize(6); // 3 channels for critical + 3 channels for medium
        assertThat(history.stream().filter(row -> criticalEventId.toString().equals(row.get("eventId"))))
                .allSatisfy(row -> {
                    assertThat(row.get("dispatchMode")).isEqualTo("IMMEDIATE");
                    assertThat(row.get("status")).isEqualTo("SIMULATED");
                });
        assertThat(history.stream().filter(row -> mediumEventId.toString().equals(row.get("eventId"))))
                .allSatisfy(row -> {
                    assertThat(row.get("dispatchMode")).isEqualTo("DELAYED_5M");
                    assertThat(row.get("status")).isEqualTo("PENDING");
                });
    }

    @Test
    void blocklistSupportsOptionalUserAndIpBlockingWithPgHbaGeneration() {
        var afterUserBlock = blocklistController.block(
                organizationId,
                admin,
                new BlocklistController.BlockRequest("USER", "intruder_app", "Repeated SQLi attempts"));
        blocklistController.block(
                organizationId,
                admin,
                new BlocklistController.BlockRequest("IP", "10.0.0.5", "Suspicious client host"));

        var listing = blocklistController.list(organizationId, analyst);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> items = (List<Map<String, Object>>) listing.get("items");
        @SuppressWarnings("unchecked")
        List<String> pgHba = (List<String>) listing.get("pgHbaRules");
        @SuppressWarnings("unchecked")
        List<String> sqlRevoke = (List<String>) listing.get("sqlRevokeStatements");

        assertThat(items).hasSize(2);
        assertThat(pgHba).anyMatch(rule -> rule.contains("10.0.0.5/32") && rule.contains("reject"));
        assertThat(sqlRevoke).anyMatch(stmt -> stmt.contains("ALTER ROLE \"intruder_app\" NOLOGIN;"));

        var activeKeys = blockedEntityService.activeBlockKeys(organizationId);
        assertThat(blockedEntityService.isBlocked(activeKeys, "intruder_app", null)).isTrue();
        assertThat(blockedEntityService.isBlocked(activeKeys, "safe_user", "10.0.0.5")).isTrue();
        assertThat(blockedEntityService.isBlocked(activeKeys, "safe_user", "10.0.0.9")).isFalse();

        UUID firstId = UUID.fromString(String.valueOf(items.get(0).get("id")));
        blocklistController.unblock(organizationId, firstId, admin);
        assertThat(afterUserBlock).isNotEmpty();
    }

    @Test
    void nodeMailerIntegrationDispatchesImmediateEmailAndReportsSentStatus() throws Exception {
        AtomicReference<String> receivedBody = new AtomicReference<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/health", exchange -> {
            byte[] resp = "{\"status\":\"UP\",\"configured\":true}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, resp.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(resp);
            }
        });
        server.createContext("/send", exchange -> {
            receivedBody.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] resp = "{\"ok\":true,\"messageId\":\"msg-1\"}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, resp.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(resp);
            }
        });
        server.start();
        try {
            String mailerUrl = "http://127.0.0.1:" + server.getAddress().getPort();
            ObjectProvider<JavaMailSender> noMailSender = new SimpleObjectProvider<>(null);
            ObjectProvider<BlockedEntityService> noBlocklist = new SimpleObjectProvider<>(null);
            ObjectProvider<ObjectMapper> mapperProvider = new SimpleObjectProvider<>(new ObjectMapper());
            AlertNotificationService liveService = new AlertNotificationService(
                    jdbc, noMailSender, noBlocklist, mapperProvider, true, "alerts@example.com", mailerUrl, "secret-tok", "", "", "", "");

            assertThat(liveService.providerStatus().get("emailLive")).isEqualTo(true);

            alertSettings.updateSettings(
                    organizationId,
                    admin,
                    new AlertSettingsController.AlertSettingsRequest("secops@gmail.com", "", true, false, false, 5));
            List<Map<String, Object>> sent = liveService.sendTestAlert(organizationId, "org-admin", "PRIVILEGE_ABUSE");

            assertThat(sent).hasSize(1);
            assertThat(sent.get(0).get("status")).isEqualTo("SENT");
            assertThat(sent.get(0).get("threatClass")).isEqualTo("PRIVILEGE_ABUSE");
            assertThat(receivedBody.get()).contains("secops@gmail.com").contains("[IDSF TEST][CRITICAL] PRIVILEGE_ABUSE");
        } finally {
            server.stop(0);
        }
    }

    private static final class SimpleObjectProvider<T> implements ObjectProvider<T> {
        private final T instance;

        SimpleObjectProvider(T instance) {
            this.instance = instance;
        }

        @Override
        public T getObject(Object... args) {
            return instance;
        }

        @Override
        public T getIfAvailable() {
            return instance;
        }

        @Override
        public T getIfUnique() {
            return instance;
        }

        @Override
        public T getObject() {
            return instance;
        }
    }
}
