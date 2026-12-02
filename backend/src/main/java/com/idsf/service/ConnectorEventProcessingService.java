package com.idsf.service;

import java.util.UUID;
import org.springframework.jdbc.core.ConnectionCallback;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.lang.NonNull;
import org.springframework.stereotype.Service;

@Service
public class ConnectorEventProcessingService {

    private final JdbcTemplate jdbc;
    private final CanonicalEventEvaluationService evaluationService;

    public ConnectorEventProcessingService(JdbcTemplate jdbc, CanonicalEventEvaluationService evaluationService) {
        this.jdbc = jdbc;
        this.evaluationService = evaluationService;
    }

    public void process(UUID sourceEventId, UUID organizationId, UUID databaseId, UUID connectorId) {
        boolean postgres = Boolean.TRUE.equals(jdbc.execute((ConnectionCallback<Boolean>) connection ->
                "PostgreSQL".equalsIgnoreCase(connection.getMetaData().getDatabaseProductName())));
        jdbc.update(
                insertSql(postgres),
                UUID.randomUUID(),
                sourceEventId,
                organizationId,
                databaseId,
                connectorId);
        evaluationService.evaluate(sourceEventId, organizationId, databaseId, connectorId);
    }

    private @NonNull String insertSql(boolean postgres) {
        String sql = """
                INSERT INTO monitored_events (
                    id, organization_id, source_database, db_user, db_role, session_id, client_addr,
                    asset_name, asset_sensitivity, event_time, ingested_at, fixture_label,
                    database_id, connector_id, connector_event_id, object_type, operation_type,
                    normalized_query_metadata, query_evidence
                )
                SELECT ?, source.organization_id, source.database_name, source.actor, source.db_role,
                       NULL, NULL, source.object_name, NULL, source.event_time, now(), NULL,
                       source.database_id, source.connector_id, source.id, source.object_type,
                       source.operation_type, source.normalized_query_metadata, source.query_evidence
                FROM connector_events source
                WHERE source.id = ?
                  AND source.organization_id = ?
                  AND source.database_id = ?
                  AND source.connector_id = ?
                """;
        if (postgres) {
            return sql + " ON CONFLICT (connector_event_id) DO NOTHING";
        }
        return sql + """
                  AND NOT EXISTS (
                      SELECT 1 FROM monitored_events canonical
                      WHERE canonical.connector_event_id = source.id
                  )
                """;
    }
}
