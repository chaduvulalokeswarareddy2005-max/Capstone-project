package com.idsf.service;

import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class ConnectorAuditService {

    private final JdbcTemplate jdbc;

    public ConnectorAuditService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void ingestionFailure(UUID organizationId, UUID connectorId) {
        jdbc.update(
                """
                INSERT INTO tenant_audit_logs
                    (organization_id, actor_username, action, resource_type, resource_id)
                VALUES (?, ?, 'CONNECTOR_INGESTION_REJECTED', 'connector', ?)
                """,
                organizationId,
                "connector:" + connectorId,
                connectorId.toString());
    }
}
