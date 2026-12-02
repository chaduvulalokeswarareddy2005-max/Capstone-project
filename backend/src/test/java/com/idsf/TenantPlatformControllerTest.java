package com.idsf;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.Cookie;
import java.nio.ByteBuffer;
import java.time.Instant;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.http.HttpHeaders;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

@SpringBootTest(properties = "spring.datasource.url=jdbc:h2:mem:tenant-api-test;MODE=PostgreSQL;DB_CLOSE_DELAY=-1")
@AutoConfigureMockMvc
class TenantPlatformControllerTest {

    @Autowired
    JdbcTemplate jdbc;

    @Autowired
    MockMvc mockMvc;

    @Autowired
    ObjectMapper objectMapper;

    @BeforeEach
    void tenantTables() {
        jdbc.update("DELETE FROM auth_rate_limit_buckets");
        jdbc.execute("""
                CREATE TABLE IF NOT EXISTS organizations (
                    id UUID PRIMARY KEY,
                    name VARCHAR(160),
                    retention_days INTEGER NOT NULL DEFAULT 365,
                    legal_hold BOOLEAN NOT NULL DEFAULT FALSE,
                    created_at TIMESTAMP WITH TIME ZONE DEFAULT now()
                )
                """);
        jdbc.execute(
                "CREATE TABLE IF NOT EXISTS organization_memberships (organization_id UUID, user_id UUID, role VARCHAR(16), created_at TIMESTAMP WITH TIME ZONE DEFAULT now(), PRIMARY KEY (organization_id, user_id))");
        jdbc.execute(
                "CREATE TABLE IF NOT EXISTS tenant_audit_logs (id UUID DEFAULT random_uuid() NOT NULL PRIMARY KEY, organization_id UUID, actor_id UUID, actor_username VARCHAR(64), action VARCHAR(128), resource_type VARCHAR(64), resource_id VARCHAR(64), details CLOB DEFAULT '{}', created_at TIMESTAMP WITH TIME ZONE DEFAULT now())");
    }

    @Test
    void registrationCreatesOwnerAccountAndOrganizationMembership() throws Exception {
        String username = "alpha-" + UUID.randomUUID();
        String password = "test-password-long-enough";
        MvcResult result = register(username, "Alpha workspace", password);
        JsonNode response = objectMapper.readTree(result.getResponse().getContentAsString());
        org.assertj.core.api.Assertions.assertThat(response.has("token")).isFalse();
        String setCookie = result.getResponse().getHeader(HttpHeaders.SET_COOKIE);
        org.assertj.core.api.Assertions.assertThat(setCookie)
                .contains("HttpOnly")
                .contains("SameSite=Strict")
                .doesNotContain("Secure");
        Cookie cookie = sessionCookie(result);
        mockMvc.perform(get("/api/organizations").cookie(cookie))
                .andExpect(status().isForbidden());
        enableMfa(cookie, username, password);
        mockMvc.perform(get("/api/organizations").cookie(cookie))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].organizationId").value(response.get("organizationId").asText()))
                .andExpect(jsonPath("$[0].role").value("OWNER"));
    }

    @Test
    void adminMustEnrollMfaButAnalystDoesNot() throws Exception {
        String password = "test-password-long-enough";
        String adminUsername = "admin-" + UUID.randomUUID();
        MvcResult adminRegistration = register(adminUsername, "Admin MFA org", password);
        jdbc.update(
                "UPDATE organization_memberships SET role = 'ADMIN' WHERE user_id = (SELECT id FROM users WHERE username = ?)",
                adminUsername);
        mockMvc.perform(get("/api/organizations").cookie(sessionCookie(adminRegistration)))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value(
                        "MFA setup is required for organization owners and admins"));

        String analystUsername = "analyst-" + UUID.randomUUID();
        MvcResult analystRegistration = register(analystUsername, "Analyst org", password);
        jdbc.update(
                "UPDATE organization_memberships SET role = 'ANALYST' WHERE user_id = (SELECT id FROM users WHERE username = ?)",
                analystUsername);
        mockMvc.perform(get("/api/organizations").cookie(sessionCookie(analystRegistration)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].role").value("ANALYST"));
    }

    @Test
    void invalidMfaConfirmationDoesNotEnableMfaAndAllowsEnrollmentRetry() throws Exception {
        String username = "mfa-retry-" + UUID.randomUUID();
        String password = "test-password-long-enough";
        MvcResult registration = register(username, "MFA retry org", password);
        Cookie cookie = sessionCookie(registration);
        JsonNode enrollment = objectMapper.readTree(mockMvc.perform(post("/api/auth/mfa/enroll")
                        .cookie(cookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new MfaEnrollment(password))))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString());
        String secret = enrollment.get("secret").asText();
        long currentStep = Instant.now().getEpochSecond() / 30;
        String invalidCode = firstInvalidTotpCode(secret, currentStep);

        mockMvc.perform(post("/api/auth/mfa/confirm")
                        .cookie(cookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new MfaConfirmation(invalidCode))))
                .andExpect(status().isBadRequest());
        mockMvc.perform(get("/api/auth/session").cookie(cookie))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.mfaSetupRequired").value(true));
        mockMvc.perform(get("/api/organizations").cookie(cookie))
                .andExpect(status().isForbidden());

        mockMvc.perform(post("/api/auth/mfa/enroll")
                        .cookie(cookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new MfaEnrollment(password))))
                .andExpect(status().isOk());
    }

    @Test
    void untrustedOriginCannotStartCredentialedApiRequest() throws Exception {
        mockMvc.perform(options("/api/organizations")
                        .header(HttpHeaders.ORIGIN, "https://attacker.example")
                        .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST")
                        .header(HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS, "content-type"))
                .andExpect(status().isForbidden());
    }

    @Test
    void organizationPathCannotCrossTenantBoundary() throws Exception {
        String firstUsername = "alpha-" + UUID.randomUUID();
        String secondUsername = "beta-" + UUID.randomUUID();
        String password = "test-password-long-enough";
        MvcResult firstResult = register(firstUsername, "Alpha", password);
        MvcResult secondResult = register(secondUsername, "Beta", password);
        JsonNode first = objectMapper.readTree(firstResult.getResponse().getContentAsString());
        JsonNode second = objectMapper.readTree(secondResult.getResponse().getContentAsString());
        Cookie firstCookie = sessionCookie(firstResult);
        enableMfa(firstCookie, firstUsername, password);
        enableMfa(sessionCookie(secondResult), secondUsername, password);
        mockMvc.perform(get("/api/organizations/{organizationId}/databases", second.get("organizationId").asText())
                        .cookie(firstCookie))
                .andExpect(status().isForbidden());
    }

    @Test
    void databasePasswordFieldsAreRejectedRatherThanAccepted() throws Exception {
        mockMvc.perform(post("/api/organizations/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "organizationName": "No secrets",
                                  "username": "safe-%s",
                                  "password": "a-long-test-password-value",
                                  "databasePassword": "must-not-be-accepted"
                                }
                                """.formatted(UUID.randomUUID())))
                .andExpect(status().isBadRequest());
    }

    @Test
    void databaseRegistrationRequiresWrittenCustomerAuthorization() throws Exception {
        String username = "owner-" + UUID.randomUUID();
        String password = "test-password-long-enough";
        MvcResult registration = register(username, "Authorized org", password);
        JsonNode owner = objectMapper.readTree(registration.getResponse().getContentAsString());
        Cookie cookie = sessionCookie(registration);
        enableMfa(cookie, username, password);
        mockMvc.perform(post(
                                "/api/organizations/{organizationId}/databases",
                                owner.get("organizationId").asText())
                        .cookie(cookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "name": "production",
                                  "authorizationConfirmed": false,
                                  "authorizationReference": "approval-ticket-123"
                                }
                                """))
                .andExpect(status().isBadRequest());
    }

    @Test
    void retentionEndpointsRequireAdminAndValidateOrganizationPolicyRange() throws Exception {
        String ownerUsername = "retention-owner-" + UUID.randomUUID();
        String password = "test-password-long-enough";
        MvcResult registration = register(ownerUsername, "Retention org", password);
        JsonNode owner = objectMapper.readTree(registration.getResponse().getContentAsString());
        String organizationId = owner.get("organizationId").asText();
        Cookie ownerCookie = sessionCookie(registration);
        enableMfa(ownerCookie, ownerUsername, password);

        mockMvc.perform(get("/api/organizations/{organizationId}/settings/data-retention", organizationId)
                        .cookie(ownerCookie))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.retentionDays").value(365))
                .andExpect(jsonPath("$.legalHold").value(false));
        mockMvc.perform(patch("/api/organizations/{organizationId}/settings/data-retention", organizationId)
                        .cookie(ownerCookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"retentionDays\":29}"))
                .andExpect(status().isBadRequest());
        mockMvc.perform(patch("/api/organizations/{organizationId}/settings/data-retention", organizationId)
                        .cookie(ownerCookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"retentionDays\":366}"))
                .andExpect(status().isBadRequest());
        mockMvc.perform(patch("/api/organizations/{organizationId}/settings/data-retention", organizationId)
                        .cookie(ownerCookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"retentionDays\":120}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.retentionDays").value(120));

        String analystUsername = "retention-analyst-" + UUID.randomUUID();
        MvcResult analystRegistration = register(analystUsername, "Analyst retention org", password);
        JsonNode analyst = objectMapper.readTree(analystRegistration.getResponse().getContentAsString());
        jdbc.update(
                "UPDATE organization_memberships SET role = 'ANALYST' WHERE user_id = (SELECT id FROM users WHERE username = ?)",
                analystUsername);
        mockMvc.perform(get(
                                "/api/organizations/{organizationId}/settings/data-retention",
                                analyst.get("organizationId").asText())
                        .cookie(sessionCookie(analystRegistration)))
                .andExpect(status().isForbidden());

        var audit = jdbc.queryForMap(
                "SELECT actor_username, action, details, created_at FROM tenant_audit_logs "
                        + "WHERE organization_id = ? AND action = 'ORGANIZATION_RETENTION_UPDATED'",
                UUID.fromString(organizationId));
        org.assertj.core.api.Assertions.assertThat(audit.get("actor_username")).isEqualTo(ownerUsername);
        org.assertj.core.api.Assertions.assertThat(audit.get("details").toString())
                .contains("\"oldRetentionDays\":365")
                .contains("\"newRetentionDays\":120");
        org.assertj.core.api.Assertions.assertThat(audit.get("created_at")).isNotNull();
    }

    @Test
    void ownerLoginRequiresFreshTotpAndIssuesHttpOnlyCookie() throws Exception {
        String username = "mfa-" + UUID.randomUUID();
        String password = "test-password-long-enough";
        MvcResult registration = register(username, "MFA org", password);
        JsonNode enrollment = objectMapper.readTree(mockMvc.perform(post("/api/auth/mfa/enroll")
                        .cookie(sessionCookie(registration))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new MfaEnrollment(password))))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString());
        String secret = enrollment.get("secret").asText();
        long currentStep = Instant.now().getEpochSecond() / 30;
        String setupCode = totpCode(secret, currentStep);
        mockMvc.perform(post("/api/auth/mfa/confirm")
                        .cookie(sessionCookie(registration))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new MfaConfirmation(setupCode))))
                .andExpect(status().isOk());

        String freshCode = totpCode(secret, currentStep + 1);
        MvcResult login = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new Login(username, password, freshCode))))
                .andExpect(status().isOk())
                .andReturn();
        String loginCookie = login.getResponse().getHeader(HttpHeaders.SET_COOKIE);
        org.assertj.core.api.Assertions.assertThat(loginCookie)
                .contains("HttpOnly")
                .contains("SameSite=Strict");
        org.assertj.core.api.Assertions.assertThat(login.getResponse().getContentAsString()).doesNotContain("token");

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new Login(username, password, freshCode))))
                .andExpect(status().isUnauthorized());
    }

    private MvcResult register(String username, String organizationName) throws Exception {
        return register(username, organizationName, "test-password-long-enough");
    }

    private MvcResult register(String username, String organizationName, String password) throws Exception {
        return mockMvc.perform(post("/api/organizations/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new Registration(organizationName, username, password))))
                .andExpect(status().isOk())
                .andReturn();
    }

    private Cookie sessionCookie(MvcResult result) {
        String header = result.getResponse().getHeader(HttpHeaders.SET_COOKIE);
        String value = header.substring("IDSF_SESSION=".length(), header.indexOf(';'));
        return new Cookie("IDSF_SESSION", value);
    }

    private void enableMfa(Cookie cookie, String username, String password) throws Exception {
        JsonNode setup = objectMapper.readTree(mockMvc.perform(post("/api/auth/mfa/enroll")
                        .cookie(cookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new MfaEnrollment(password))))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString());
        String code = totpCode(setup.get("secret").asText(), Instant.now().getEpochSecond() / 30);
        mockMvc.perform(post("/api/auth/mfa/confirm")
                        .cookie(cookie)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new MfaConfirmation(code))))
                .andExpect(status().isOk());
    }

    private String totpCode(String secret, long step) throws Exception {
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        ByteBuffer decoded = ByteBuffer.allocate(secret.length() * 5 / 8);
        int buffer = 0;
        int bits = 0;
        for (char character : secret.toCharArray()) {
            buffer = (buffer << 5) | alphabet.indexOf(character);
            bits += 5;
            if (bits >= 8) {
                decoded.put((byte) ((buffer >> (bits - 8)) & 0xff));
                bits -= 8;
            }
        }
        Mac mac = Mac.getInstance("HmacSHA1");
        mac.init(new SecretKeySpec(decoded.array(), "HmacSHA1"));
        byte[] digest = mac.doFinal(ByteBuffer.allocate(Long.BYTES).putLong(step).array());
        int offset = digest[digest.length - 1] & 0x0f;
        int binary = ((digest[offset] & 0x7f) << 24)
                | ((digest[offset + 1] & 0xff) << 16)
                | ((digest[offset + 2] & 0xff) << 8)
                | (digest[offset + 3] & 0xff);
        return String.format("%06d", binary % 1_000_000);
    }

    private String firstInvalidTotpCode(String secret, long currentStep) throws Exception {
        String previousCode = totpCode(secret, currentStep - 1);
        String currentCode = totpCode(secret, currentStep);
        String nextCode = totpCode(secret, currentStep + 1);
        for (int candidate = 0; candidate < 1_000_000; candidate++) {
            String code = String.format("%06d", candidate);
            if (!code.equals(previousCode) && !code.equals(currentCode) && !code.equals(nextCode)) {
                return code;
            }
        }
        throw new IllegalStateException("Could not produce a nonmatching TOTP test code");
    }

    private record Registration(String organizationName, String username, String password) {}

    private record MfaEnrollment(String password) {}

    private record MfaConfirmation(String code) {}

    private record Login(String username, String password, String mfaCode) {}
}
