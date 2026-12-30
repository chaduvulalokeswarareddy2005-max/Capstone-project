package com.idsf.controller;

import com.fasterxml.jackson.annotation.JsonAlias;
import com.idsf.service.ThreatIndicator;
import static com.idsf.controller.TenantPlatformController.randomToken;
import static com.idsf.controller.TenantPlatformController.sha256;

import com.idsf.service.ConnectorAuditService;
import com.idsf.service.ConnectorEventProcessingService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.Size;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.ConnectionCallback;
import org.springframework.dao.DataAccessException;
import org.springframework.lang.NonNull;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/connectors")
public class ConnectorController {

    private static final Pattern RAW_LITERAL = Pattern.compile(
            "'[^']{1,}'|\"[^\"]{1,}\"|\\$\\$.*?\\$\\$|(?<![A-Za-z0-9_$-])\\d+(?:\\.\\d+)?(?![A-Za-z0-9_])|\\b(?:password|secret|token|api[_-]?key)\\s*[:=]\\s*[^?\\s]+",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern EMAIL = Pattern.compile("[A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,}", Pattern.CASE_INSENSITIVE);
    private static final Pattern LONG_VALUE = Pattern.compile("(?<![A-Za-z0-9_])[A-Za-z0-9_+/=-]{32,}(?![A-Za-z0-9_])");
    private final ConnectorAuditService connectorAudit;
    private final ConnectorEventProcessingService eventProcessing;
    private final JdbcTemplate jdbc;

    public ConnectorController(
            JdbcTemplate jdbc,
            ConnectorAuditService connectorAudit,
            ConnectorEventProcessingService eventProcessing) {
        this.jdbc = jdbc;
        this.connectorAudit = connectorAudit;
        this.eventProcessing = eventProcessing;
    }

    @PostMapping("/enroll")
    @Transactional
    public Map<String, Object> enroll(@Valid @RequestBody EnrollmentRequest request) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                """
                SELECT id, organization_id, database_id
                FROM connector_enrollment_tokens
                WHERE token_hash = ? AND consumed_at IS NULL AND expires_at > now()
                FOR UPDATE
                """,
                sha256(request.enrollmentToken()));
        if (rows.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Enrollment token is invalid, expired, or already used");
        }
        Map<String, Object> enrollment = rows.get(0);
        UUID connectorId = UUID.randomUUID();
        UUID organizationId = (UUID) enrollment.get("organization_id");
        UUID databaseId = (UUID) enrollment.get("database_id");
        String credential = randomToken();
        jdbc.update(
                """
                INSERT INTO connector_registrations (id, organization_id, database_id, credential_hash, version)
                VALUES (?, ?, ?, ?, ?)
                """,
                connectorId,
                organizationId,
                databaseId,
                sha256(credential),
                request.version());
        jdbc.update("UPDATE connector_enrollment_tokens SET consumed_at = now() WHERE id = ?", enrollment.get("id"));
        jdbc.update(
                "UPDATE monitored_databases SET state = 'CONNECTED' WHERE id = ? AND organization_id = ?",
                databaseId,
                organizationId);
        jdbc.update(
                """
                INSERT INTO tenant_audit_logs
                    (organization_id, actor_username, action, resource_type, resource_id)
                VALUES (?, ?, 'CONNECTOR_ENROLLED', 'connector', ?)
                """,
                organizationId,
                "connector:" + connectorId,
                connectorId.toString());
        return Map.of(
                "organizationId", organizationId.toString(),
                "databaseId", databaseId.toString(),
                "connectorId", connectorId.toString(),
                "accessToken", credential,
                "credentialType", "rotatable-bearer",
                "queryExecution", false);
    }

    @PostMapping("/heartbeat")
    @Transactional
    public Map<String, Object> heartbeat(
            @RequestHeader(HttpHeaders.AUTHORIZATION) String authorization,
            @Valid @RequestBody HeartbeatRequest request) {
        Connector connector = authenticate(authorization);
        try {
            requireIdentity(connector, request.organizationId(), request.databaseId(), request.connectorId());
        } catch (ResponseStatusException error) {
            connectorAudit.ingestionFailure(connector.organizationId(), connector.id());
            throw error;
        }
        if (request.lastEventAt() != null
                && request.lastEventAt().isAfter(Instant.now().plus(5, ChronoUnit.MINUTES))) {
            connectorAudit.ingestionFailure(connector.organizationId(), connector.id());
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Heartbeat event timestamp is too far in the future");
        }
        Long previousConfigurationChanges = jdbc.queryForObject(
                "SELECT configuration_change_count FROM connector_registrations WHERE id = ? AND status = 'ACTIVE'",
                Long.class,
                connector.id());
        jdbc.update(
                """
                UPDATE connector_registrations
                SET last_heartbeat_at = now(), version = ?, monitoring_status = ?,
                    last_log_file = ?, last_log_offset = ?, last_event_at = ?,
                    parsing_error_count = ?, log_gap_count = ?, duplicate_event_count = ?,
                    configuration_change_count = ?
                WHERE id = ? AND status = 'ACTIVE'
                """,
                request.version(),
                request.monitoringStatus(),
                request.lastLogFile(),
                request.lastLogOffset(),
                request.lastEventAt() == null ? null : Timestamp.from(request.lastEventAt()),
                request.parseErrors(),
                request.logGaps(),
                request.duplicateEvents(),
                request.configurationChanges(),
                connector.id());
        if (previousConfigurationChanges != null
                && request.configurationChanges() > previousConfigurationChanges) {
            jdbc.update(
                    """
                    INSERT INTO tenant_audit_logs
                        (organization_id, actor_username, action, resource_type, resource_id)
                    VALUES (?, ?, 'CONNECTOR_CONFIGURATION_CHANGED', 'connector', ?)
                    """,
                    connector.organizationId(),
                    "connector:" + connector.id(),
                    connector.id().toString());
        }
        jdbc.update(
                """
                UPDATE monitored_databases
                SET state = CASE
                    WHEN ? = 'ERROR' THEN 'ERROR'
                    WHEN ? = 'DEGRADED' THEN 'DEGRADED'
                    WHEN ? = 'MONITORING' THEN 'MONITORING'
                    WHEN state = 'PENDING_SETUP' THEN 'CONNECTED'
                    ELSE state
                END
                WHERE id = ? AND organization_id = ?
                """,
                request.monitoringStatus(),
                request.monitoringStatus(),
                request.monitoringStatus(),
                connector.databaseId(),
                connector.organizationId());
        return Map.of("status", "accepted", "receivedAt", Instant.now().toString());
    }

    @PostMapping("/events")
    @Transactional
    public Map<String, Object> ingest(
            @RequestHeader(HttpHeaders.AUTHORIZATION) String authorization,
            @Valid @RequestBody EventBatchRequest request) {
        Connector connector = authenticate(authorization);
        try {
            requireIdentity(connector, request.organizationId(), request.databaseId(), request.connectorId());
        } catch (ResponseStatusException error) {
            connectorAudit.ingestionFailure(connector.organizationId(), connector.id());
            throw error;
        }
        if (request.events().size() > 500) {
            connectorAudit.ingestionFailure(connector.organizationId(), connector.id());
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "At most 500 events may be sent per batch");
        }
        boolean postgres = request.events().isEmpty() || isPostgresql();
        boolean hasClientMetadata = !request.events().isEmpty() && hasClientMetadataColumns();
        for (ConnectorEvent event : request.events()) {
            try {
                validateEvent(event);
            } catch (ResponseStatusException error) {
                connectorAudit.ingestionFailure(connector.organizationId(), connector.id());
                throw error;
            }
            try {
                if (hasClientMetadata) {
                    jdbc.update(
                            eventInsertWithClientSql(postgres),
                            event.eventId(),
                            connector.organizationId(),
                            connector.databaseId(),
                            connector.id(),
                            Timestamp.from(event.eventTime()),
                            event.normalizedQueryMetadata(),
                            event.dbRole(),
                            jsonArray(event.maskedSensitiveValues()),
                            event.actor(),
                            event.databaseName(),
                            event.objectType(),
                            event.objectName(),
                            event.operationType(),
                            event.queryEvidence().indicatorCodes(),
                            sanitizeClientAddr(event.clientAddr()),
                            sanitizeSessionId(event.sessionId()),
                            event.eventId());
                } else {
                    jdbc.update(
                            eventInsertSql(postgres),
                            event.eventId(),
                            connector.organizationId(),
                            connector.databaseId(),
                            connector.id(),
                            Timestamp.from(event.eventTime()),
                            event.normalizedQueryMetadata(),
                            event.dbRole(),
                            jsonArray(event.maskedSensitiveValues()),
                            event.actor(),
                            event.databaseName(),
                            event.objectType(),
                            event.objectName(),
                            event.operationType(),
                            event.queryEvidence().indicatorCodes(),
                            event.eventId());
                }
                eventProcessing.process(
                        event.eventId(),
                        connector.organizationId(),
                        connector.databaseId(),
                        connector.id());
            } catch (DataAccessException error) {
                connectorAudit.ingestionFailure(connector.organizationId(), connector.id());
                throw error;
            }
        }
        jdbc.update(
                "UPDATE connector_registrations SET last_heartbeat_at = now(), version = ? WHERE id = ? AND status = 'ACTIVE'",
                request.version(),
                connector.id());
        return Map.of("status", "accepted", "received", request.events().size(), "queryExecution", false);
    }

    @PostMapping("/rotate")
    @Transactional
    public Map<String, Object> rotate(@RequestHeader(HttpHeaders.AUTHORIZATION) String authorization) {
        Connector connector = authenticate(authorization);
        String nextCredential = randomToken();
        jdbc.update(
                """
                UPDATE connector_registrations
                SET previous_credential_hash = credential_hash,
                    previous_credential_expires_at = now() + interval '10 minutes',
                    credential_hash = ?
                WHERE id = ? AND status = 'ACTIVE'
                """,
                sha256(nextCredential),
                connector.id());
        jdbc.update(
                """
                INSERT INTO tenant_audit_logs
                    (organization_id, actor_username, action, resource_type, resource_id)
                VALUES (?, ?, 'CONNECTOR_CREDENTIAL_ROTATED', 'connector', ?)
                """,
                connector.organizationId(),
                "connector:" + connector.id(),
                connector.id().toString());
        return Map.of("connectorId", connector.id().toString(), "accessToken", nextCredential);
    }

    private Connector authenticate(String authorization) {
        if (authorization == null || !authorization.startsWith("Bearer ") || authorization.length() <= 7) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Connector authentication required");
        }
        List<Connector> connectors = jdbc.query(
                """
                SELECT id, organization_id, database_id
                FROM connector_registrations
                WHERE (credential_hash = ?
                       OR (previous_credential_hash = ? AND previous_credential_expires_at > now()))
                  AND status = 'ACTIVE'
                """,
                (rs, rowNum) -> new Connector(
                        rs.getObject("id", UUID.class),
                        rs.getObject("organization_id", UUID.class),
                        rs.getObject("database_id", UUID.class)),
                sha256(authorization.substring(7)),
                sha256(authorization.substring(7)));
        if (connectors.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Connector credential is invalid or revoked");
        }
        return connectors.get(0);
    }

    private void requireIdentity(Connector connector, UUID organizationId, UUID databaseId, UUID connectorId) {
        if (!connector.organizationId().equals(organizationId)
                || !connector.databaseId().equals(databaseId)
                || !connector.id().equals(connectorId)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Connector identity does not match registered scope");
        }
    }

    private void validateEvent(ConnectorEvent event) {
        if (event.eventTime().isAfter(Instant.now().plus(5, ChronoUnit.MINUTES))) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Event timestamp is too far in the future");
        }
        List<String> metadata = List.of(
                event.normalizedQueryMetadata(),
                event.actor(),
                event.databaseName(),
                event.dbRole(),
                event.objectType(),
                event.objectName(),
                event.operationType());
        if (metadata.stream().anyMatch(value ->
                RAW_LITERAL.matcher(value).find() || EMAIL.matcher(value).find() || LONG_VALUE.matcher(value).find())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Event metadata contains an unmasked value");
        }
        if (event.clientAddr() != null && !event.clientAddr().isBlank()
                && !event.clientAddr().strip().matches("^[A-Za-z0-9.:/_-]{1,64}$")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Client address format is invalid");
        }
        if (event.sessionId() != null && !event.sessionId().isBlank()
                && !event.sessionId().strip().matches("^[A-Za-z0-9._:-]{1,128}$")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Session identifier format is invalid");
        }
        if (event.maskedSensitiveValues().stream().anyMatch(value -> !"[REDACTED]".equals(value))) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Sensitive values must use the [REDACTED] marker");
        }
    }

    private static String sanitizeClientAddr(String clientAddr) {
        if (clientAddr == null) {
            return null;
        }
        String stripped = clientAddr.strip();
        return stripped.isEmpty() || "[local]".equals(stripped) ? null : stripped;
    }

    private static String sanitizeSessionId(String sessionId) {
        if (sessionId == null) {
            return null;
        }
        String stripped = sessionId.strip();
        return stripped.isEmpty() ? null : stripped;
    }

    private boolean hasClientMetadataColumns() {
        return Boolean.TRUE.equals(jdbc.execute((ConnectionCallback<Boolean>) connection -> {
            var meta = connection.getMetaData();
            try (var rs = meta.getColumns(connection.getCatalog(), null, "connector_events", "client_addr")) {
                if (rs.next()) {
                    return true;
                }
            }
            try (var rs = meta.getColumns(connection.getCatalog(), null, "CONNECTOR_EVENTS", "CLIENT_ADDR")) {
                return rs.next();
            }
        }));
    }

    private boolean isPostgresql() {
        return Boolean.TRUE.equals(jdbc.execute((ConnectionCallback<Boolean>) connection ->
                "PostgreSQL".equalsIgnoreCase(connection.getMetaData().getDatabaseProductName())));
    }

    private @NonNull String eventInsertSql(boolean postgres) {
        String sql;
        if (postgres) {
            sql = """
                    INSERT INTO connector_events
                        (id, organization_id, database_id, connector_id, event_time,
                         normalized_query_metadata, db_role, masked_values, actor, database_name,
                         object_type, object_name, operation_type, query_evidence)
                    SELECT ?, ?, ?, ?, ?, ?, ?, ?::jsonb, ?, ?, ?, ?, ?, ?
                    WHERE NOT EXISTS (SELECT 1 FROM connector_events WHERE id = ?)
                    ON CONFLICT (id) DO NOTHING
                    """;
        } else {
            sql = """
                INSERT INTO connector_events
                    (id, organization_id, database_id, connector_id, event_time,
                     normalized_query_metadata, db_role, masked_values, actor, database_name,
                     object_type, object_name, operation_type, query_evidence)
                SELECT ?, ?, ?, ?, ?, ?, ?, CAST(? AS JSONB), ?, ?, ?, ?, ?, ?
                WHERE NOT EXISTS (SELECT 1 FROM connector_events WHERE id = ?)
                """;
        }
        return sql;
    }

    private @NonNull String eventInsertWithClientSql(boolean postgres) {
        String sql;
        if (postgres) {
            sql = """
                    INSERT INTO connector_events
                        (id, organization_id, database_id, connector_id, event_time,
                         normalized_query_metadata, db_role, masked_values, actor, database_name,
                         object_type, object_name, operation_type, query_evidence, client_addr, session_id)
                    SELECT ?, ?, ?, ?, ?, ?, ?, ?::jsonb, ?, ?, ?, ?, ?, ?, ?, ?
                    WHERE NOT EXISTS (SELECT 1 FROM connector_events WHERE id = ?)
                    ON CONFLICT (id) DO NOTHING
                    """;
        } else {
            sql = """
                INSERT INTO connector_events
                    (id, organization_id, database_id, connector_id, event_time,
                     normalized_query_metadata, db_role, masked_values, actor, database_name,
                     object_type, object_name, operation_type, query_evidence, client_addr, session_id)
                SELECT ?, ?, ?, ?, ?, ?, ?, CAST(? AS JSONB), ?, ?, ?, ?, ?, ?, ?, ?
                WHERE NOT EXISTS (SELECT 1 FROM connector_events WHERE id = ?)
                """;
        }
        return sql;
    }

    private String jsonArray(List<String> values) {
        return "[" + values.stream().map(value -> "\"" + value + "\"").reduce((left, right) -> left + "," + right).orElse("") + "]";
    }

    private record Connector(UUID id, UUID organizationId, UUID databaseId) {}

    public record EnrollmentRequest(@NotBlank @Size(max = 128) String enrollmentToken, @NotBlank @Size(max = 64) String version) {}

    public record HeartbeatRequest(
            @NotNull UUID organizationId,
            @NotNull UUID databaseId,
            @NotNull UUID connectorId,
            @NotBlank @Size(max = 64) String version,
            @NotBlank @jakarta.validation.constraints.Pattern(regexp = "CONNECTED|MONITORING|DEGRADED|ERROR")
                    String monitoringStatus,
            @jakarta.validation.constraints.Pattern(regexp = "[A-Za-z0-9._-]{1,255}")
                    String lastLogFile,
            @Min(0) long lastLogOffset,
            Instant lastEventAt,
            @Min(0) long parseErrors,
            @Min(0) long logGaps,
            @Min(0) long duplicateEvents,
            @Min(0) long configurationChanges) {}

    public record EventBatchRequest(
            @NotNull UUID organizationId,
            @NotNull UUID databaseId,
            @NotNull UUID connectorId,
            @NotBlank @Size(max = 64) String version,
            @NotNull @Size(max = 500) List<@Valid ConnectorEvent> events) {}
public record QueryEvidence(
            @JsonAlias("tautology_pattern") boolean tautologyPattern,
            @JsonAlias("multiple_statements") boolean multipleStatements,
            @JsonAlias("destructive_operation") boolean destructiveOperation,
            @JsonAlias("privilege_change") boolean privilegeChange,
            @Size(max = 16) List<@NotBlank @Size(max = 40) String> indicators) {

        public QueryEvidence {
            if (indicators == null) {
                indicators = List.of();
            }
        }

        /** Comma-separated, whitelisted indicator codes reported by the connector (empty when none). */
        public String indicatorCodes() {
            java.util.Set<ThreatIndicator> codes = java.util.EnumSet.noneOf(ThreatIndicator.class);
            if (tautologyPattern) codes.add(ThreatIndicator.TAUTOLOGY);
            if (multipleStatements) codes.add(ThreatIndicator.STACKED_QUERY);
            if (destructiveOperation) codes.add(ThreatIndicator.DESTRUCTIVE_OPERATION);
            if (privilegeChange) codes.add(ThreatIndicator.PRIVILEGE_CHANGE);
            for (String code : indicators) {
                ThreatIndicator.fromCode(code).ifPresent(codes::add);
            }
            return codes.stream().map(Enum::name).collect(java.util.stream.Collectors.joining(","));
        }
    }

    public record ConnectorEvent(
        @NotNull UUID eventId,
        @NotNull Instant eventTime,
        @NotBlank @Size(max = 2000) String normalizedQueryMetadata,
        @NotBlank @Size(max = 128) String actor,
        @NotBlank @Size(max = 128) String databaseName,
        @NotBlank @Size(max = 128) String dbRole,
        @NotBlank @Size(max = 64) String objectType,
        @NotBlank @Size(max = 256) String objectName,
        @NotBlank @Size(max = 32) String operationType,
        @NotNull @Size(max = 32) List<@NotBlank @Size(max = 32) String> maskedSensitiveValues,
        QueryEvidence queryEvidence,
        @Size(max = 64) String clientAddr,
        @Size(max = 128) String sessionId) {

    public ConnectorEvent {
        if (queryEvidence == null) {
            queryEvidence = new QueryEvidence(false, false, false, false, List.of());
        }
    }

    public ConnectorEvent(
            UUID eventId,
            Instant eventTime,
            String normalizedQueryMetadata,
            String actor,
            String databaseName,
            String dbRole,
            String objectType,
            String objectName,
            String operationType,
            List<String> maskedSensitiveValues,
            QueryEvidence queryEvidence) {
        this(
                eventId,
                eventTime,
                normalizedQueryMetadata,
                actor,
                databaseName,
                dbRole,
                objectType,
                objectName,
                operationType,
                maskedSensitiveValues,
                queryEvidence,
                null,
                null);
    }
}
}
