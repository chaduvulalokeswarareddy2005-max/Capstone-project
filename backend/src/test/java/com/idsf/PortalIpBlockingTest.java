package com.idsf;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.idsf.service.BlockedEntityService;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest(properties = {
    "spring.datasource.url=jdbc:h2:mem:portal-ip-blocking-test;MODE=PostgreSQL;DB_CLOSE_DELAY=-1",
    "IDSF_TRUSTED_PROXIES=172.18.0.0/16",
    "IDSF_LOGIN_BLOCK_MINUTES=15",
    "IDSF_PORTAL_BLOCK_EXEMPT_CIDRS=127.0.0.0/8,::1"
})
@AutoConfigureMockMvc
class PortalIpBlockingTest {

    @Autowired
    MockMvc mockMvc;

    @Autowired
    JdbcTemplate jdbc;

    @Autowired
    PasswordEncoder passwordEncoder;

    @Autowired
    BlockedEntityService blockedEntities;

    private UUID organizationId;

    @BeforeEach
    void setUp() {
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
                CREATE TABLE IF NOT EXISTS blocked_entities (
                    id UUID PRIMARY KEY,
                    organization_id UUID NOT NULL,
                    target_type VARCHAR(16) NOT NULL,
                    target_value VARCHAR(128) NOT NULL,
                    reason VARCHAR(500),
                    blocked_by VARCHAR(64) NOT NULL,
                    active BOOLEAN NOT NULL DEFAULT TRUE,
                    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
                    unblocked_at TIMESTAMP WITH TIME ZONE,
                    unblocked_by VARCHAR(64),
                    auto_blocked BOOLEAN NOT NULL DEFAULT FALSE,
                    trigger_count INTEGER NOT NULL DEFAULT 1,
                    source_event_id UUID,
                    expires_at TIMESTAMP WITH TIME ZONE
                )
                """);
        jdbc.execute("DELETE FROM blocked_entities");
        jdbc.execute("DELETE FROM tenant_audit_logs");
        jdbc.execute("DELETE FROM audit_logs");
        jdbc.execute("DELETE FROM auth_rate_limit_buckets");
        jdbc.execute("DELETE FROM organization_memberships");
        jdbc.execute("DELETE FROM organizations");
        jdbc.execute("DELETE FROM users");

        organizationId = UUID.randomUUID();
        UUID userId = UUID.randomUUID();
        jdbc.update("INSERT INTO organizations (id, name) VALUES (?, 'TestOrg')", organizationId);
        jdbc.update(
                "INSERT INTO users (id, username, password_hash, role, enabled, mfa_enabled, created_at) VALUES (?, 'alice', ?, 'ANALYST', TRUE, FALSE, now())",
                userId,
                passwordEncoder.encode("CorrectPassword123!"));
        jdbc.update(
                "INSERT INTO organization_memberships (organization_id, user_id, role) VALUES (?, ?, 'OWNER')",
                organizationId,
                userId);
    }

    @Test
    void ignoresSpoofedHeadersFromUntrustedPeerAndCountsRealPeerIp() throws Exception {
        String realDirectIp = "198.51.100.44";
        String spoofedHeaderIp = "203.0.113.9";
        String badBody = "{\"username\":\"alice\",\"password\":\"wrong-password\"}";

        for (int i = 0; i < 3; i++) {
            mockMvc.perform(post("/api/auth/login")
                            .with(req -> {
                                req.setRemoteAddr(realDirectIp);
                                return req;
                            })
                            .header("X-Forwarded-For", spoofedHeaderIp)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(badBody))
                    .andExpect(status().isUnauthorized());
        }

        // Spoofed IP must NOT be blocked; real direct peer IP IS blocked
        assertThat(blockedEntities.activeBlockKeys(organizationId)).doesNotContain("IP:" + spoofedHeaderIp);
        assertThat(blockedEntities.activeBlockKeys(organizationId)).contains("IP:" + realDirectIp);

        // Next attempt from spoofed header still blocked as realDirectIp (with expiry message)
        mockMvc.perform(post("/api/auth/login")
                        .with(req -> {
                            req.setRemoteAddr(realDirectIp);
                            return req;
                        })
                        .header("X-Forwarded-For", "198.51.100.99")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(badBody))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.expiresAt").isNotEmpty());
    }

    @Test
    void blocksTrustedProxyClientTemporarilyExpiresAutomaticallyAndSupportsAdminUnblock() throws Exception {
        String attackerIp = "203.0.113.50";
        String badBody = "{\"username\":\"alice\",\"password\":\"wrong-password\"}";
        String goodBody = "{\"username\":\"alice\",\"password\":\"CorrectPassword123!\"}";

        for (int i = 0; i < 3; i++) {
            mockMvc.perform(post("/api/auth/login")
                            .with(req -> {
                                req.setRemoteAddr("172.18.0.5");
                                return req;
                            })
                            .header("X-Forwarded-For", "198.51.100.99, " + attackerIp)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(badBody))
                    .andExpect(status().isUnauthorized());
        }

        assertThat(blockedEntities.activeBlockKeys(organizationId)).contains("IP:" + attackerIp);

        mockMvc.perform(post("/api/auth/login")
                        .with(req -> {
                            req.setRemoteAddr("172.18.0.5");
                            return req;
                        })
                        .header("X-Forwarded-For", attackerIp)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(goodBody))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value(org.hamcrest.Matchers.containsString("temporarily blocked until")));

        // Simulate block expiry -> login succeeds again without manual DB edits
        jdbc.update(
                "UPDATE blocked_entities SET expires_at = ? WHERE target_value = ?",
                Timestamp.from(Instant.now().minus(1, ChronoUnit.MINUTES)),
                attackerIp);

        mockMvc.perform(post("/api/auth/login")
                        .with(req -> {
                            req.setRemoteAddr("172.18.0.5");
                            return req;
                        })
                        .header("X-Forwarded-For", attackerIp)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(goodBody))
                .andExpect(status().isOk());

        // Trigger again and verify Admin unblock still works immediately
        jdbc.update("DELETE FROM audit_logs");
        for (int i = 0; i < 3; i++) {
            mockMvc.perform(post("/api/auth/login")
                            .with(req -> {
                                req.setRemoteAddr("172.18.0.5");
                                return req;
                            })
                            .header("X-Forwarded-For", attackerIp)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(badBody))
                    .andExpect(status().isUnauthorized());
        }
        blockedEntities.unblockTarget(organizationId, "IP", attackerIp, "alice");
        mockMvc.perform(post("/api/auth/login")
                        .with(req -> {
                            req.setRemoteAddr("172.18.0.5");
                            return req;
                        })
                        .header("X-Forwarded-For", attackerIp)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(goodBody))
                .andExpect(status().isOk());
    }

    @Test
    void loopbackAndExemptAddressesAreNeverAutoBlocked() throws Exception {
        String badBody = "{\"username\":\"alice\",\"password\":\"wrong-password\"}";
        for (int i = 0; i < 4; i++) {
            mockMvc.perform(post("/api/auth/login")
                            .with(req -> {
                                req.setRemoteAddr("127.0.0.1");
                                return req;
                            })
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(badBody))
                    .andExpect(status().isUnauthorized());
        }
        assertThat(blockedEntities.activeBlockKeys(organizationId)).doesNotContain("IP:127.0.0.1");
    }
}
