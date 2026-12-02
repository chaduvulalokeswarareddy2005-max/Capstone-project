package com.idsf;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.Cookie;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

@SpringBootTest(properties = "spring.datasource.url=jdbc:h2:mem:connector-event-dashboard-test;MODE=PostgreSQL;DB_CLOSE_DELAY=-1")
@AutoConfigureMockMvc
class ConnectorEventDashboardTest {

    @Autowired
    JdbcTemplate jdbc;

    @Autowired
    MockMvc mockMvc;

    @Autowired
    ObjectMapper objectMapper;

    @BeforeEach
    void connectorTables() {
        jdbc.execute("""
                CREATE TABLE IF NOT EXISTS organizations (
                    id UUID PRIMARY KEY,
                    name VARCHAR(160) NOT NULL,
                    retention_days INTEGER NOT NULL DEFAULT 365,
                    legal_hold BOOLEAN NOT NULL DEFAULT FALSE,
                    created_at TIMESTAMP WITH TIME ZONE DEFAULT now()
                )
                """);
        jdbc.execute("""
                CREATE TABLE IF NOT EXISTS organization_memberships (
                    organization_id UUID NOT NULL,
                    user_id UUID NOT NULL,
                    role VARCHAR(16) NOT NULL,
                    created_at TIMESTAMP WITH TIME ZONE DEFAULT now(),
                    PRIMARY KEY (organization_id, user_id)
                )
                """);
        jdbc.execute("""
                CREATE TABLE IF NOT EXISTS tenant_audit_logs (
                    id UUID DEFAULT random_uuid() NOT NULL PRIMARY KEY,
                    organization_id UUID,
                    actor_id UUID,
                    actor_username VARCHAR(64),
                    action VARCHAR(128),
                    resource_type VARCHAR(64),
                    resource_id VARCHAR(64),
                    details CLOB DEFAULT '{}',
                    created_at TIMESTAMP WITH TIME ZONE DEFAULT now()
                )
                """);
        jdbc.execute("""
                CREATE TABLE IF NOT EXISTS monitored_databases (
                    id UUID PRIMARY KEY,
                    organization_id UUID NOT NULL,
                    name VARCHAR(160) NOT NULL,
                    database_type VARCHAR(24) NOT NULL,
                    state VARCHAR(24) NOT NULL,
                    authorization_confirmed BOOLEAN NOT NULL,
                    authorization_reference VARCHAR(500) NOT NULL
                )
                """);
        jdbc.execute("""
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
        jdbc.execute("""
                CREATE TABLE IF NOT EXISTS connector_events (
                    id UUID PRIMARY KEY,
                    organization_id UUID NOT NULL,
                    database_id UUID NOT NULL,
                    connector_id UUID NOT NULL,
                    event_time TIMESTAMP WITH TIME ZONE NOT NULL,
                    received_at TIMESTAMP WITH TIME ZONE DEFAULT now(),
                    normalized_query_metadata VARCHAR(2000) NOT NULL,
                    db_role VARCHAR(128) NOT NULL,
                    masked_values JSONB NOT NULL,
                    actor VARCHAR(128) NOT NULL,
                    database_name VARCHAR(128) NOT NULL,
                    object_type VARCHAR(64) NOT NULL,
                    object_name VARCHAR(256) NOT NULL,
                    operation_type VARCHAR(32) NOT NULL,
                    query_evidence VARCHAR(512) DEFAULT ''
                )
                """);
        jdbc.execute("ALTER TABLE monitored_events ADD COLUMN IF NOT EXISTS database_id UUID");
        jdbc.execute("ALTER TABLE monitored_events ADD COLUMN IF NOT EXISTS query_evidence VARCHAR(512) DEFAULT ''");
        jdbc.execute("ALTER TABLE monitored_events ADD COLUMN IF NOT EXISTS connector_id UUID");
        jdbc.execute("ALTER TABLE monitored_events ADD COLUMN IF NOT EXISTS connector_event_id UUID");
        jdbc.execute("ALTER TABLE monitored_events ADD COLUMN IF NOT EXISTS object_type VARCHAR(64)");
        jdbc.execute("ALTER TABLE monitored_events ADD COLUMN IF NOT EXISTS operation_type VARCHAR(32)");
        jdbc.execute("ALTER TABLE monitored_events ADD COLUMN IF NOT EXISTS normalized_query_metadata VARCHAR(2000)");
        jdbc.execute("ALTER TABLE detection_results ADD COLUMN IF NOT EXISTS rule_id VARCHAR(64)");
        jdbc.execute("ALTER TABLE detection_results ADD COLUMN IF NOT EXISTS explanation VARCHAR(512)");
        jdbc.execute("ALTER TABLE detection_results ADD COLUMN IF NOT EXISTS evidence_sufficiency VARCHAR(32) DEFAULT 'INSUFFICIENT'");
        jdbc.execute("ALTER TABLE risk_assessments ADD COLUMN IF NOT EXISTS risk_band VARCHAR(16)");
        jdbc.execute("ALTER TABLE risk_assessments ADD COLUMN IF NOT EXISTS evaluation_version VARCHAR(32)");
        jdbc.execute("ALTER TABLE response_decisions ADD COLUMN IF NOT EXISTS evaluation_version VARCHAR(32)");
        jdbc.execute("CREATE UNIQUE INDEX IF NOT EXISTS uq_test_detection_event ON detection_results(event_id)");
        jdbc.execute("CREATE UNIQUE INDEX IF NOT EXISTS uq_test_risk_event ON risk_assessments(event_id)");
        jdbc.execute("CREATE UNIQUE INDEX IF NOT EXISTS uq_test_response_event ON response_decisions(event_id)");
    }

    @Test
    void ingestedConnectorEventIsVisibleOnlyToAuthorizedTenantMembersAndIsIdempotent() throws Exception {
        String password = "test-password-long-enough";
        MvcResult ownerRegistration = register("owner-" + UUID.randomUUID(), "Owning organization", password);
        JsonNode owner = objectMapper.readTree(ownerRegistration.getResponse().getContentAsString());
        Cookie ownerCookie = sessionCookie(ownerRegistration);
        enableMfa(ownerCookie, password);
        UUID organizationId = UUID.fromString(owner.get("organizationId").asText());

        MvcResult memberRegistration = register("member-" + UUID.randomUUID(), "Member home organization", password);
        JsonNode member = objectMapper.readTree(memberRegistration.getResponse().getContentAsString());
        Cookie memberCookie = sessionCookie(memberRegistration);
        enableMfa(memberCookie, password);
        UUID memberUserId = jdbc.queryForObject(
                "SELECT id FROM users WHERE username = ?", UUID.class, member.get("username").asText());
        jdbc.update(
                "INSERT INTO organization_memberships (organization_id, user_id, role) VALUES (?, ?, 'ANALYST')",
                organizationId,
                memberUserId);

        MvcResult otherRegistration = register("other-" + UUID.randomUUID(), "Other organization", password);
        JsonNode other = objectMapper.readTree(otherRegistration.getResponse().getContentAsString());
        Cookie otherCookie = sessionCookie(otherRegistration);
        enableMfa(otherCookie, password);
        UUID otherOrganizationId = UUID.fromString(other.get("organizationId").asText());

        UUID databaseId = UUID.randomUUID();
        UUID connectorId = UUID.randomUUID();
        UUID sourceEventId = UUID.randomUUID();
        String credential = "connector-credential-" + UUID.randomUUID();
        String normalizedMetadata = "SELECT * FROM accounts WHERE email = ?";
        Instant eventTime = Instant.parse("2026-03-15T12:34:56Z");
        jdbc.update(
                """
                INSERT INTO monitored_databases
                    (id, organization_id, name, database_type, state, authorization_confirmed, authorization_reference)
                VALUES (?, ?, 'production-ledger', 'POSTGRESQL', 'MONITORING', TRUE, 'approval-ticket-123')
                """,
                databaseId,
                organizationId);
        jdbc.update(
                """
                INSERT INTO connector_registrations
                    (id, organization_id, database_id, credential_hash, version, status)
                VALUES (?, ?, ?, ?, 'test-version', 'ACTIVE')
                """,
                connectorId,
                organizationId,
                databaseId,
                sha256(credential));

        String eventRequest = """
                {
                  "organizationId": "%s",
                  "databaseId": "%s",
                  "connectorId": "%s",
                  "version": "test-version",
                  "events": [{
                    "eventId": "%s",
                    "eventTime": "%s",
                    "normalizedQueryMetadata": "%s",
                    "actor": "reporting_ro",
                    "databaseName": "production-ledger",
                    "dbRole": "reporting_ro",
                    "objectType": "TABLE",
                    "objectName": "public.accounts",
                    "operationType": "SELECT",
                    "maskedSensitiveValues": ["[REDACTED]"]
                  }]
                }
                """.formatted(
                organizationId,
                databaseId,
                connectorId,
                sourceEventId,
                eventTime,
                normalizedMetadata);

        for (int attempt = 0; attempt < 2; attempt++) {
            String delivery = attempt == 0
                    ? eventRequest
                    : eventRequest
                            .replace(normalizedMetadata, "DELETE FROM public.accounts WHERE email = ?")
                            .replace("\"operationType\": \"SELECT\"", "\"operationType\": \"DELETE\"");
            mockMvc.perform(post("/api/connectors/events")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + credential)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(delivery))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.received").value(1));
        }

        assertThat(jdbc.queryForObject(
                        "SELECT COUNT(*) FROM connector_events WHERE id = ?", Integer.class, sourceEventId))
                .isEqualTo(1);
        assertThat(jdbc.queryForObject(
                        "SELECT COUNT(*) FROM monitored_events WHERE connector_event_id = ?",
                        Integer.class,
                        sourceEventId))
                .isEqualTo(1);
        var stored = jdbc.queryForMap(
                """
                SELECT organization_id, database_id, connector_id, source_database, db_user, db_role,
                       asset_name, asset_sensitivity, event_time, object_type, operation_type,
                       normalized_query_metadata
                FROM monitored_events WHERE connector_event_id = ?
                """,
                sourceEventId);
        assertThat(stored.get("organization_id")).isEqualTo(organizationId);
        assertThat(stored.get("database_id")).isEqualTo(databaseId);
        assertThat(stored.get("connector_id")).isEqualTo(connectorId);
        assertThat(stored.get("source_database")).isEqualTo("production-ledger");
        assertThat(stored.get("db_user")).isEqualTo("reporting_ro");
        assertThat(stored.get("db_role")).isEqualTo("reporting_ro");
        assertThat(stored.get("asset_name")).isEqualTo("public.accounts");
        assertThat(stored.get("asset_sensitivity")).isNull();
        assertThat(((java.time.OffsetDateTime) stored.get("event_time")).toInstant()).isEqualTo(eventTime);
        assertThat(stored.get("object_type")).isEqualTo("TABLE");
        assertThat(stored.get("operation_type")).isEqualTo("SELECT");
        assertThat(stored.get("normalized_query_metadata")).isEqualTo(normalizedMetadata);
        assertThat(jdbc.queryForObject(
                        "SELECT normalized_query_metadata FROM connector_events WHERE id = ?",
                        String.class,
                        sourceEventId))
                .doesNotContain("private@example.invalid");
        assertThat(jdbc.queryForObject(
                        "SELECT CAST(masked_values AS VARCHAR) FROM connector_events WHERE id = ?",
                        String.class,
                        sourceEventId))
                .contains("[REDACTED]");
        assertThat(jdbc.queryForObject(
                        "SELECT normalized_query_metadata FROM monitored_events WHERE connector_event_id = ?",
                        String.class,
                        sourceEventId))
                .doesNotContain("private@example.invalid");
        UUID monitoredEventId = jdbc.queryForObject(
                "SELECT id FROM monitored_events WHERE connector_event_id = ?", UUID.class, sourceEventId);
        assertThat(jdbc.queryForObject(
                        "SELECT COUNT(*) FROM detection_results WHERE event_id = ?", Integer.class, monitoredEventId))
                .isEqualTo(1);
        assertThat(jdbc.queryForObject(
                        "SELECT COUNT(*) FROM risk_assessments WHERE event_id = ?", Integer.class, monitoredEventId))
                .isEqualTo(1);
        assertThat(jdbc.queryForObject(
                        "SELECT COUNT(*) FROM response_decisions WHERE event_id = ?", Integer.class, monitoredEventId))
                .isEqualTo(1);
        assertThat(jdbc.queryForObject(
                        "SELECT model_version FROM detection_results WHERE event_id = ?", String.class, monitoredEventId))
                .isEqualTo("rules-v1");
        assertThat(jdbc.queryForObject(
                        "SELECT evidence_sufficiency FROM detection_results WHERE event_id = ?",
                        String.class,
                        monitoredEventId))
                .isEqualTo("NO_INDICATORS_MATCHED");
        assertThat(jdbc.queryForObject(
                        "SELECT executed FROM response_decisions WHERE event_id = ?", Boolean.class, monitoredEventId))
                .isFalse();
        assertThat(jdbc.queryForObject(
                        "SELECT enforcement_enabled FROM response_decisions WHERE event_id = ?", Boolean.class, monitoredEventId))
                .isFalse();

        String canonicalEventId = jdbc.queryForObject(
                "SELECT id FROM monitored_events WHERE connector_event_id = ?", String.class, sourceEventId);
        mockMvc.perform(get("/api/events")
                        .cookie(memberCookie)
                        .header("X-Organization-ID", organizationId))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].id").value(canonicalEventId))
                .andExpect(jsonPath("$[0].sourceDatabase").value("production-ledger"))
                .andExpect(jsonPath("$[0].operationType").value("SELECT"))
                .andExpect(jsonPath("$[0].threatClass").value("BENIGN"))
                .andExpect(jsonPath("$[0].evidenceSufficiency").value("NO_INDICATORS_MATCHED"))
                .andExpect(jsonPath("$[0].riskScore").value(0.17))
                .andExpect(jsonPath("$[0].riskBand").value("LOW"))
                .andExpect(jsonPath("$[0].riskBandQualification").value("QUALIFIED_NO_INDICATORS"))
                .andExpect(jsonPath("$[0].recommendedAction").value("MONITOR"))
                .andExpect(jsonPath("$[0].modelVersion").value("rules-v1"));
        mockMvc.perform(get("/api/events/{id}", canonicalEventId)
                        .cookie(memberCookie)
                        .header("X-Organization-ID", organizationId))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sourceEventId").value(sourceEventId.toString()))
                .andExpect(jsonPath("$.databaseId").value(databaseId.toString()))
                .andExpect(jsonPath("$.connectorId").value(connectorId.toString()))
                .andExpect(jsonPath("$.objectType").value("TABLE"))
                .andExpect(jsonPath("$.operationType").value("SELECT"))
                .andExpect(jsonPath("$.queryMetadata").value(normalizedMetadata))
                .andExpect(jsonPath("$.threatClass").value("BENIGN"))
                .andExpect(jsonPath("$.evidenceSufficiency").value("NO_INDICATORS_MATCHED"))
                .andExpect(jsonPath("$.detectionRuleId").value("NO_THREAT_INDICATORS"))
                .andExpect(jsonPath("$.detectionExplanation").value(
                        "No injection, privilege or abnormal-query indicator matched this query; it is treated as normal activity."))
                .andExpect(jsonPath("$.modelVersion").value("rules-v1"))
                .andExpect(jsonPath("$.riskScore").value(0.17))
                .andExpect(jsonPath("$.riskBand").value("LOW"))
                .andExpect(jsonPath("$.riskBandQualification").value("QUALIFIED_NO_INDICATORS"))
                .andExpect(jsonPath("$.roleFactor").value(0.2))
                .andExpect(jsonPath("$.ruleConfidenceFactor").value(0.0))
                .andExpect(jsonPath("$.assetSensitivityFactor").value(0.5))
                .andExpect(jsonPath("$.impactFactor").value(0.1))
                .andExpect(jsonPath("$.recommendedAction").value("MONITOR"))
                .andExpect(jsonPath("$.enforcementEnabled").value(false))
                .andExpect(jsonPath("$.executed").value(false));
        mockMvc.perform(get("/api/alerts")
                        .cookie(memberCookie)
                        .header("X-Organization-ID", organizationId))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isEmpty());

        UUID privilegeSourceEventId = UUID.randomUUID();
        String privilegeMetadata = "GRANT SELECT ON TABLE public.accounts TO report_reader";
        String privilegeRequest = """
                {
                  "organizationId": "%s",
                  "databaseId": "%s",
                  "connectorId": "%s",
                  "version": "test-version",
                  "events": [{
                    "eventId": "%s",
                    "eventTime": "%s",
                    "normalizedQueryMetadata": "%s",
                    "actor": "dba",
                    "databaseName": "production-ledger",
                    "dbRole": "dba",
                    "objectType": "ROLE",
                    "objectName": "report_reader",
                    "operationType": "GRANT",
                    "maskedSensitiveValues": ["[REDACTED]"]
                  }]
                }
                """.formatted(
                organizationId,
                databaseId,
                connectorId,
                privilegeSourceEventId,
                eventTime,
                privilegeMetadata);
        mockMvc.perform(post("/api/connectors/events")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + credential)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(privilegeRequest))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.received").value(1));
        UUID privilegeCanonicalEventId = jdbc.queryForObject(
                "SELECT id FROM monitored_events WHERE connector_event_id = ?",
                UUID.class,
                privilegeSourceEventId);
        assertThat(jdbc.queryForObject(
                        "SELECT threat_class FROM detection_results WHERE event_id = ?",
                        String.class,
                        privilegeCanonicalEventId))
                .isEqualTo("PRIVILEGE_ABUSE");
        mockMvc.perform(get("/api/alerts")
                        .cookie(memberCookie)
                        .header("X-Organization-ID", organizationId))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(1))
                .andExpect(jsonPath("$[0].id").value(privilegeCanonicalEventId.toString()))
                .andExpect(jsonPath("$[0].evidenceSufficiency").value("SUPPORTED_RULE_MATCH"));
        mockMvc.perform(get("/api/alerts")
                        .cookie(otherCookie)
                        .header("X-Organization-ID", otherOrganizationId))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isEmpty());

        mockMvc.perform(get("/api/events")
                        .cookie(otherCookie)
                        .header("X-Organization-ID", otherOrganizationId))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isEmpty());
        mockMvc.perform(get("/api/events/{id}", canonicalEventId)
                        .header("X-Organization-ID", otherOrganizationId))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/events/{id}", UUID.randomUUID())
                        .cookie(memberCookie)
                        .header("X-Organization-ID", organizationId))
                .andExpect(status().isNotFound());
        mockMvc.perform(get("/api/events/{id}", canonicalEventId)
                        .cookie(otherCookie)
                        .header("X-Organization-ID", otherOrganizationId))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.sourceEventId").doesNotExist())
                .andExpect(jsonPath("$.databaseId").doesNotExist())
                .andExpect(jsonPath("$.connectorId").doesNotExist())
                .andExpect(jsonPath("$.threatClass").doesNotExist())
                .andExpect(jsonPath("$.riskScore").doesNotExist())
                .andExpect(jsonPath("$.recommendedAction").doesNotExist());
        mockMvc.perform(get("/api/events/{id}", canonicalEventId)
                        .cookie(otherCookie)
                        .header("X-Organization-ID", organizationId))
                .andExpect(status().isForbidden());

        assertThat(hasColumn("MONITORED_EVENTS", "QUERY_TEXT")).isFalse();
    }

    private MvcResult register(String username, String organizationName, String password) throws Exception {
        return mockMvc.perform(post("/api/organizations/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new Registration(organizationName, username, password))))
                .andExpect(status().isOk())
                .andReturn();
    }

    private void enableMfa(Cookie cookie, String password) throws Exception {
        JsonNode setup = objectMapper.readTree(mockMvc.perform(post("/api/auth/mfa/enroll")
                        .cookie(cookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new MfaEnrollment(password))))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString());
        long step = Instant.now().getEpochSecond() / 30;
        String code = totpCode(setup.get("secret").asText(), step);
        mockMvc.perform(post("/api/auth/mfa/confirm")
                        .cookie(cookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new MfaConfirmation(code))))
                .andExpect(status().isOk());
    }

    private Cookie sessionCookie(MvcResult result) {
        String header = result.getResponse().getHeader(HttpHeaders.SET_COOKIE);
        String value = header.substring("IDSF_SESSION=".length(), header.indexOf(';'));
        return new Cookie("IDSF_SESSION", value);
    }

    private String totpCode(String secret, long step) throws Exception {
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        byte[] decoded = new byte[secret.length() * 5 / 8];
        int buffer = 0;
        int bits = 0;
        int index = 0;
        for (char character : secret.toCharArray()) {
            buffer = (buffer << 5) | alphabet.indexOf(character);
            bits += 5;
            if (bits >= 8) {
                decoded[index++] = (byte) ((buffer >> (bits - 8)) & 0xff);
                bits -= 8;
            }
        }
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA1");
        mac.init(new javax.crypto.spec.SecretKeySpec(decoded, "HmacSHA1"));
        byte[] digest = mac.doFinal(java.nio.ByteBuffer.allocate(Long.BYTES).putLong(step).array());
        int offset = digest[digest.length - 1] & 0x0f;
        int binary = ((digest[offset] & 0x7f) << 24)
                | ((digest[offset + 1] & 0xff) << 16)
                | ((digest[offset + 2] & 0xff) << 8)
                | (digest[offset + 3] & 0xff);
        return String.format("%06d", binary % 1_000_000);
    }

    private String sha256(String value) {
        try {
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (java.security.NoSuchAlgorithmException exception) {
            throw new IllegalStateException(exception);
        }
    }

    private boolean hasColumn(String table, String column) {
        return jdbc.execute((org.springframework.jdbc.core.ConnectionCallback<Boolean>) connection -> {
            try (var columns = connection.getMetaData().getColumns(null, null, table, column)) {
                return columns.next();
            }
        });
    }

    private record Registration(String organizationName, String username, String password) {}

    private record MfaEnrollment(String password) {}

    private record MfaConfirmation(String code) {}
}
