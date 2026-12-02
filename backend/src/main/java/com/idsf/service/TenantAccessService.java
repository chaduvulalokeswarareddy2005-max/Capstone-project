package com.idsf.service;

import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

@Service
public class TenantAccessService {

    private final JdbcTemplate jdbc;

    public TenantAccessService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public String requireRole(UUID organizationId, String username, String... allowedRoles) {
        String role = jdbc.query(
                """
                SELECT m.role
                FROM organization_memberships m
                JOIN users u ON u.id = m.user_id
                WHERE m.organization_id = ? AND u.username = ? AND u.enabled = TRUE
                """,
                result -> result.next() ? result.getString(1) : null,
                organizationId,
                username);
        if (role == null) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Organization access denied");
        }
        for (String allowed : allowedRoles) {
            if (allowed.equals(role)) {
                return role;
            }
        }
        throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Insufficient organization role");
    }
}
