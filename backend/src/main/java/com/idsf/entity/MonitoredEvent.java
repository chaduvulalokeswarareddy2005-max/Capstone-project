package com.idsf.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "monitored_events")
public class MonitoredEvent {

    @Id
    private UUID id;

    @Column(name = "organization_id")
    private UUID organizationId;

    @Column(name = "source_database", nullable = false)
    private String sourceDatabase;

    @Column(name = "db_user", nullable = false)
    private String dbUser;

    @Column(name = "db_role", nullable = false)
    private String dbRole;

    @Column(name = "session_id")
    private String sessionId;

    @Column(name = "client_addr")
    private String clientAddr;

    @Column(name = "asset_name", nullable = false, length = 256)
    private String assetName;

    @Column(name = "asset_sensitivity")
    private BigDecimal assetSensitivity;

    @Column(name = "event_time", nullable = false)
    private Instant eventTime;

    @Column(name = "ingested_at", nullable = false)
    private Instant ingestedAt;

    @Column(name = "fixture_label")
    private String fixtureLabel;

    @Column(name = "database_id")
    private UUID databaseId;

    @Column(name = "connector_id")
    private UUID connectorId;

    @Column(name = "connector_event_id")
    private UUID connectorEventId;

    @Column(name = "object_type")
    private String objectType;

    @Column(name = "operation_type")
    private String operationType;

    @Column(name = "normalized_query_metadata", length = 2000)
    private String normalizedQueryMetadata;

    @Column(name = "query_evidence", length = 512)
    private String queryEvidence;

    public UUID getId() {
        return id;
    }

    public UUID getOrganizationId() {
        return organizationId;
    }

    public void setOrganizationId(UUID organizationId) {
        this.organizationId = organizationId;
    }

    public void setId(UUID id) {
        this.id = id;
    }

    public String getSourceDatabase() {
        return sourceDatabase;
    }

    public void setSourceDatabase(String sourceDatabase) {
        this.sourceDatabase = sourceDatabase;
    }

    public String getDbUser() {
        return dbUser;
    }

    public void setDbUser(String dbUser) {
        this.dbUser = dbUser;
    }

    public String getDbRole() {
        return dbRole;
    }

    public void setDbRole(String dbRole) {
        this.dbRole = dbRole;
    }

    public String getSessionId() {
        return sessionId;
    }

    public void setSessionId(String sessionId) {
        this.sessionId = sessionId;
    }

    public String getClientAddr() {
        return clientAddr;
    }

    public void setClientAddr(String clientAddr) {
        this.clientAddr = clientAddr;
    }

    public String getAssetName() {
        return assetName;
    }

    public void setAssetName(String assetName) {
        this.assetName = assetName;
    }

    public BigDecimal getAssetSensitivity() {
        return assetSensitivity;
    }

    public void setAssetSensitivity(BigDecimal assetSensitivity) {
        this.assetSensitivity = assetSensitivity;
    }

    public Instant getEventTime() {
        return eventTime;
    }

    public void setEventTime(Instant eventTime) {
        this.eventTime = eventTime;
    }

    public Instant getIngestedAt() {
        return ingestedAt;
    }

    public void setIngestedAt(Instant ingestedAt) {
        this.ingestedAt = ingestedAt;
    }

    public String getFixtureLabel() {
        return fixtureLabel;
    }

    public void setFixtureLabel(String fixtureLabel) {
        this.fixtureLabel = fixtureLabel;
    }

    public UUID getDatabaseId() {
        return databaseId;
    }

    public void setDatabaseId(UUID databaseId) {
        this.databaseId = databaseId;
    }

    public UUID getConnectorId() {
        return connectorId;
    }

    public void setConnectorId(UUID connectorId) {
        this.connectorId = connectorId;
    }

    public UUID getConnectorEventId() {
        return connectorEventId;
    }

    public void setConnectorEventId(UUID connectorEventId) {
        this.connectorEventId = connectorEventId;
    }

    public String getObjectType() {
        return objectType;
    }

    public void setObjectType(String objectType) {
        this.objectType = objectType;
    }

    public String getOperationType() {
        return operationType;
    }

    public void setOperationType(String operationType) {
        this.operationType = operationType;
    }

    public String getQueryEvidence() {
        return queryEvidence;
    }

    public void setQueryEvidence(String queryEvidence) {
        this.queryEvidence = queryEvidence;
    }

    public String getNormalizedQueryMetadata() {
        return normalizedQueryMetadata;
    }

    public void setNormalizedQueryMetadata(String normalizedQueryMetadata) {
        this.normalizedQueryMetadata = normalizedQueryMetadata;
    }
}
