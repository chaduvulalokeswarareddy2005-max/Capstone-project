package com.idsf;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.idsf.service.TenantAccessService;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.jdbc.JdbcTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.server.ResponseStatusException;

@JdbcTest(properties = "spring.datasource.url=jdbc:h2:mem:tenant-access-test;MODE=PostgreSQL;DB_CLOSE_DELAY=-1")
@Import(TenantAccessService.class)
class TenantAccessServiceTest {

    @Autowired
    JdbcTemplate jdbc;

    @Autowired
    TenantAccessService tenantAccess;

    private final UUID userId = UUID.randomUUID();
    private final UUID organizationId = UUID.randomUUID();
    private final UUID otherOrganizationId = UUID.randomUUID();

    @BeforeEach
    void setup() {
        jdbc.execute("CREATE TABLE IF NOT EXISTS users (id UUID PRIMARY KEY, username VARCHAR(64), enabled BOOLEAN)");
        jdbc.execute(
                "CREATE TABLE IF NOT EXISTS organization_memberships (organization_id UUID, user_id UUID, role VARCHAR(16))");
        jdbc.update("DELETE FROM organization_memberships");
        jdbc.update("DELETE FROM users");
        jdbc.update("INSERT INTO users (id, username, enabled) VALUES (?, 'owner', TRUE)", userId);
        jdbc.update(
                "INSERT INTO organization_memberships (organization_id, user_id, role) VALUES (?, ?, 'OWNER')",
                organizationId,
                userId);
    }

    @Test
    void permitsMembershipAndDeniesCrossTenantIdentifiers() {
        assertThat(tenantAccess.requireRole(organizationId, "owner", "OWNER")).isEqualTo("OWNER");
        assertThatThrownBy(() -> tenantAccess.requireRole(otherOrganizationId, "owner", "OWNER"))
                .isInstanceOf(ResponseStatusException.class)
                .hasMessageContaining("Organization access denied");
    }

    @Test
    void deniesMembersWithoutRequiredTenantRole() {
        assertThatThrownBy(() -> tenantAccess.requireRole(organizationId, "owner", "AUDITOR"))
                .isInstanceOf(ResponseStatusException.class)
                .hasMessageContaining("Insufficient organization role");
    }
}
