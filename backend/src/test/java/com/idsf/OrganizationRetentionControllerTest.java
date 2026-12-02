package com.idsf;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.idsf.controller.OrganizationRetentionController;
import com.idsf.service.RetentionCleanupService;
import com.idsf.service.TenantAccessService;
import jakarta.validation.Validation;
import java.time.Instant;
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

@JdbcTest(properties = {
    "spring.datasource.url=jdbc:h2:mem:retention-test;MODE=PostgreSQL;DB_CLOSE_DELAY=-1",
    "IDSF_RETENTION_ENFORCEMENT_ENABLED=false",
    "IDSF_RETENTION_DRY_RUN=true"
})
@Import({OrganizationRetentionController.class, RetentionCleanupService.class, TenantAccessService.class})
class OrganizationRetentionControllerTest {

    @Autowired
    JdbcTemplate jdbc;

    @Autowired
    OrganizationRetentionController controller;

    @Autowired
    RetentionCleanupService cleanup;

    private UUID organizationId;
    private UUID otherOrganizationId;
    private UUID userId;
    private String username;
    private TestingAuthenticationToken admin;

    @BeforeEach
    void setUp() {
        jdbc.execute("CREATE TABLE IF NOT EXISTS users (id UUID PRIMARY KEY, username VARCHAR(64), enabled BOOLEAN)");
        jdbc.execute("""
                CREATE TABLE IF NOT EXISTS organizations (
                    id UUID PRIMARY KEY,
                    retention_days INTEGER NOT NULL DEFAULT 365,
                    legal_hold BOOLEAN NOT NULL DEFAULT FALSE
                )
                """);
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
                CREATE TABLE IF NOT EXISTS detection_results (
                    id UUID PRIMARY KEY,
                    event_id UUID REFERENCES monitored_events(id) ON DELETE CASCADE,
                    created_at TIMESTAMP WITH TIME ZONE NOT NULL
                )
                """);
        jdbc.execute("""
                CREATE TABLE IF NOT EXISTS risk_assessments (
                    id UUID PRIMARY KEY,
                    event_id UUID REFERENCES monitored_events(id) ON DELETE CASCADE,
                    created_at TIMESTAMP WITH TIME ZONE NOT NULL
                )
                """);
        jdbc.execute("""
                CREATE TABLE IF NOT EXISTS response_decisions (
                    id UUID PRIMARY KEY,
                    event_id UUID REFERENCES monitored_events(id) ON DELETE CASCADE,
                    created_at TIMESTAMP WITH TIME ZONE NOT NULL
                )
                """);
        jdbc.execute("""
                CREATE TABLE IF NOT EXISTS connector_events (
                    id UUID PRIMARY KEY,
                    organization_id UUID,
                    received_at TIMESTAMP WITH TIME ZONE NOT NULL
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
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id UUID PRIMARY KEY,
                    organization_id UUID,
                    created_at TIMESTAMP WITH TIME ZONE NOT NULL
                )
                """);
        jdbc.update("DELETE FROM tenant_audit_logs");
        jdbc.update("DELETE FROM audit_logs");
        jdbc.update("DELETE FROM connector_events");
        jdbc.update("DELETE FROM monitored_events");
        jdbc.update("DELETE FROM organization_memberships");
        jdbc.update("DELETE FROM organizations");
        jdbc.update("DELETE FROM users");

        organizationId = UUID.randomUUID();
        otherOrganizationId = UUID.randomUUID();
        userId = UUID.randomUUID();
        username = "retention-admin";
        admin = new TestingAuthenticationToken(username, "not-used");
        jdbc.update("INSERT INTO organizations (id) VALUES (?)", organizationId);
        jdbc.update("INSERT INTO organizations (id) VALUES (?)", otherOrganizationId);
        jdbc.update("INSERT INTO users (id, username, enabled) VALUES (?, ?, TRUE)", userId, username);
        jdbc.update(
                "INSERT INTO organization_memberships (organization_id, user_id, role) VALUES (?, ?, 'ADMIN')",
                organizationId,
                userId);
    }

    @Test
    void organizationsDefaultTo365DaysAndAdminsCanChangePolicyWithAuditDetails() {
        assertThat(controller.getPolicy(organizationId, admin).get("retentionDays")).isEqualTo(365);
        assertThat(controller.preview(organizationId, admin).get("dryRun")).isEqualTo(true);
        controller.updatePolicy(organizationId, admin, new OrganizationRetentionController.RetentionUpdateRequest(45));

        assertThat(controller.getPolicy(organizationId, admin).get("retentionDays")).isEqualTo(45);
        var audit = jdbc.queryForMap(
                "SELECT actor_username, action, details, created_at FROM tenant_audit_logs WHERE organization_id = ?",
                organizationId);
        assertThat(audit.get("actor_username")).isEqualTo(username);
        assertThat(audit.get("action")).isEqualTo("ORGANIZATION_RETENTION_UPDATED");
        assertThat(audit.get("details").toString())
                .contains("\"oldRetentionDays\":365")
                .contains("\"newRetentionDays\":45");
        assertThat(audit.get("created_at")).isNotNull();
    }

    @Test
    void unauthorizedMembersCannotReadOrChangeRetentionPolicy() {
        String analyst = "retention-analyst";
        UUID analystId = UUID.randomUUID();
        jdbc.update("INSERT INTO users (id, username, enabled) VALUES (?, ?, TRUE)", analystId, analyst);
        jdbc.update(
                "INSERT INTO organization_memberships (organization_id, user_id, role) VALUES (?, ?, 'ANALYST')",
                organizationId,
                analystId);
        TestingAuthenticationToken authentication = new TestingAuthenticationToken(analyst, "not-used");

        assertThatThrownBy(() -> controller.getPolicy(organizationId, authentication))
                .isInstanceOf(ResponseStatusException.class)
                .hasMessageContaining("Insufficient organization role");
        assertThatThrownBy(() -> controller.updatePolicy(
                        organizationId, authentication, new OrganizationRetentionController.RetentionUpdateRequest(90)))
                .isInstanceOf(ResponseStatusException.class)
                .hasMessageContaining("Insufficient organization role");
    }

    @Test
    void policyValidationRejectsValuesOutsideThirtyToThreeHundredSixtyFiveDays() {
        var validator = Validation.buildDefaultValidatorFactory().getValidator();
        assertThat(validator.validate(new OrganizationRetentionController.RetentionUpdateRequest(29))).isNotEmpty();
        assertThat(validator.validate(new OrganizationRetentionController.RetentionUpdateRequest(366))).isNotEmpty();
        assertThat(validator.validate(new OrganizationRetentionController.RetentionUpdateRequest(30))).isEmpty();
        assertThat(validator.validate(new OrganizationRetentionController.RetentionUpdateRequest(365))).isEmpty();
    }

    @Test
    void previewIsDryRunAndCountsOnlyExpiredRecordsForRequestedOrganization() {
        setRetentionDays(organizationId, 30);
        seedExpiredEvent(organizationId);
        seedExpiredEvent(otherOrganizationId);
        seedExpiredOtherRecords(organizationId);
        seedExpiredOtherRecords(otherOrganizationId);

        var preview = cleanup.preview(organizationId);
        assertThat(preview.get("dryRun")).isEqualTo(true);
        assertThat(preview.get("totalRecords")).isEqualTo(7L);
        assertThat(((java.util.Map<?, ?>) preview.get("records")).get("monitoredEvents")).isEqualTo(1L);
        assertThat(((java.util.Map<?, ?>) preview.get("records")).get("detectionResults")).isEqualTo(1L);
        assertThat(((java.util.Map<?, ?>) preview.get("records")).get("riskAssessments")).isEqualTo(1L);
        assertThat(((java.util.Map<?, ?>) preview.get("records")).get("responseDecisions")).isEqualTo(1L);
        assertThat(((java.util.Map<?, ?>) preview.get("records")).get("connectorEvents")).isEqualTo(1L);
        assertThat(((java.util.Map<?, ?>) preview.get("records")).get("tenantAuditRecords")).isEqualTo(1L);
        assertThat(((java.util.Map<?, ?>) preview.get("records")).get("auditRecords")).isEqualTo(1L);
        assertThat(cleanup.cleanupOrganization(organizationId, false).get("status")).isEqualTo("ENFORCEMENT_DISABLED");
        assertThat(count("monitored_events", organizationId)).isEqualTo(1);
        assertThat(count("monitored_events", otherOrganizationId)).isEqualTo(1);
    }

    @Test
    void legalHoldPausesCleanupAndAuthorizedAdminCanRemoveIt() {
        setRetentionDays(organizationId, 30);
        seedExpiredEvent(organizationId);
        controller.updateLegalHold(organizationId, admin, new OrganizationRetentionController.LegalHoldRequest(true));
        assertThat(cleanup.cleanupOrganization(organizationId, false).get("status")).isEqualTo("LEGAL_HOLD");
        assertThat(count("monitored_events", organizationId)).isEqualTo(1);

        controller.updateLegalHold(organizationId, admin, new OrganizationRetentionController.LegalHoldRequest(false));
        var holdAudits = jdbc.queryForList(
                "SELECT actor_username, action, details, created_at FROM tenant_audit_logs "
                        + "WHERE organization_id = ? AND action IN "
                        + "('ORGANIZATION_LEGAL_HOLD_ENABLED', 'ORGANIZATION_LEGAL_HOLD_REMOVED') ORDER BY action",
                organizationId);
        assertThat(holdAudits).hasSize(2);
        assertThat(holdAudits).allSatisfy(audit -> {
            assertThat(audit.get("actor_username")).isEqualTo(username);
            assertThat(audit.get("details").toString())
                    .contains("\"oldLegalHold\":")
                    .contains("\"newLegalHold\":");
            assertThat(audit.get("created_at")).isNotNull();
        });
        assertThat(new RetentionCleanupService(jdbc, true, false)
                        .cleanupOrganization(organizationId, false)
                        .get("status"))
                .isEqualTo("DELETED");
        assertThat(count("monitored_events", organizationId)).isZero();
    }

    @Test
    void scheduledDryRunNeverDeletesEvenWhenEnforcementIsEnabled() {
        setRetentionDays(organizationId, 30);
        seedExpiredEvent(organizationId);
        RetentionCleanupService dryRunCleanup = new RetentionCleanupService(jdbc, true, true);

        dryRunCleanup.scheduledCleanup();

        assertThat(count("monitored_events", organizationId)).isEqualTo(1);
        assertThat(countEventChildren("detection_results", organizationId)).isEqualTo(1);
    }

    @Test
    void enabledCleanupDeletesExpiredEventFamilyAndOtherExpiredTenantRowsOnly() {
        setRetentionDays(organizationId, 30);
        setRetentionDays(otherOrganizationId, 30);
        seedExpiredEvent(organizationId);
        seedExpiredEvent(otherOrganizationId);
        seedExpiredOtherRecords(organizationId);
        seedExpiredOtherRecords(otherOrganizationId);
        RetentionCleanupService enforcedCleanup = new RetentionCleanupService(jdbc, true, false);

        var result = enforcedCleanup.cleanupOrganization(organizationId, false);

        assertThat(result.get("status")).isEqualTo("DELETED");
        assertThat(result.get("dryRun")).isEqualTo(false);
        assertThat(count("monitored_events", organizationId)).isZero();
        assertThat(countEventChildren("detection_results", organizationId)).isZero();
        assertThat(countEventChildren("risk_assessments", organizationId)).isZero();
        assertThat(countEventChildren("response_decisions", organizationId)).isZero();
        assertThat(count("connector_events", organizationId)).isZero();
        assertThat(count("tenant_audit_logs", organizationId)).isZero();
        assertThat(count("audit_logs", organizationId)).isZero();
        assertThat(count("monitored_events", otherOrganizationId)).isEqualTo(1);
        assertThat(countEventChildren("detection_results", otherOrganizationId)).isEqualTo(1);
        assertThat(count("connector_events", otherOrganizationId)).isEqualTo(1);
        assertThat(count("tenant_audit_logs", otherOrganizationId)).isEqualTo(1);
        assertThat(count("audit_logs", otherOrganizationId)).isEqualTo(1);
    }

    private void seedExpiredEvent(UUID organization) {
        UUID eventId = UUID.randomUUID();
        Instant oldTime = Instant.now().minusSeconds(40L * 24 * 60 * 60);
        jdbc.update(
                "INSERT INTO monitored_events (id, organization_id, event_time) VALUES (?, ?, ?)",
                eventId,
                organization,
                oldTime);
        jdbc.update(
                "INSERT INTO detection_results (id, event_id, created_at) VALUES (?, ?, ?)",
                UUID.randomUUID(),
                eventId,
                oldTime);
        jdbc.update(
                "INSERT INTO risk_assessments (id, event_id, created_at) VALUES (?, ?, ?)",
                UUID.randomUUID(),
                eventId,
                oldTime);
        jdbc.update(
                "INSERT INTO response_decisions (id, event_id, created_at) VALUES (?, ?, ?)",
                UUID.randomUUID(),
                eventId,
                oldTime);
    }

    private void setRetentionDays(UUID organization, int days) {
        jdbc.update("UPDATE organizations SET retention_days = ? WHERE id = ?", days, organization);
    }

    private void seedExpiredOtherRecords(UUID organization) {
        Instant oldTime = Instant.now().minusSeconds(40L * 24 * 60 * 60);
        jdbc.update(
                "INSERT INTO connector_events (id, organization_id, received_at) VALUES (?, ?, ?)",
                UUID.randomUUID(),
                organization,
                oldTime);
        jdbc.update(
                """
                INSERT INTO tenant_audit_logs
                    (id, organization_id, actor_username, action, resource_type, resource_id, created_at)
                VALUES (?, ?, 'test', 'OLD_TEST', 'test', 'test', ?)
                """,
                UUID.randomUUID(),
                organization,
                oldTime);
        jdbc.update(
                "INSERT INTO audit_logs (id, organization_id, created_at) VALUES (?, ?, ?)",
                UUID.randomUUID(),
                organization,
                oldTime);
    }

    private int count(String table, UUID organization) {
        if (table.equals("detection_results")
                || table.equals("risk_assessments")
                || table.equals("response_decisions")) {
            return countEventChildren(table, organization);
        }
        return jdbc.queryForObject(
                "SELECT COUNT(*) FROM " + table + " WHERE organization_id = ?",
                Integer.class,
                organization);
    }

    private int countEventChildren(String table, UUID organization) {
        return jdbc.queryForObject(
                "SELECT COUNT(*) FROM " + table
                        + " child JOIN monitored_events event ON event.id = child.event_id "
                        + "WHERE event.organization_id = ?",
                Integer.class,
                organization);
    }
}
