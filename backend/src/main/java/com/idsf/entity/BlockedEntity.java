package com.idsf.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "blocked_entities")
public class BlockedEntity {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "target_type", nullable = false, length = 16)
    private String targetType;

    @Column(name = "target_value", nullable = false, length = 128)
    private String targetValue;

    @Column(name = "reason", length = 500)
    private String reason;

    @Column(name = "blocked_by", nullable = false, length = 64)
    private String blockedBy;

    @Column(name = "active", nullable = false)
    private boolean active = true;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "unblocked_at")
    private Instant unblockedAt;

    @Column(name = "unblocked_by", length = 64)
    private String unblockedBy;

    @Column(name = "auto_blocked", nullable = false)
    private boolean autoBlocked = false;

    @Column(name = "trigger_count", nullable = false)
    private int triggerCount = 1;

    @Column(name = "source_event_id")
    private UUID sourceEventId;

    @Column(name = "expires_at")
    private Instant expiresAt;

    public UUID getId() {
        return id;
    }

    public void setId(UUID id) {
        this.id = id;
    }

    public UUID getOrganizationId() {
        return organizationId;
    }

    public void setOrganizationId(UUID organizationId) {
        this.organizationId = organizationId;
    }

    public String getTargetType() {
        return targetType;
    }

    public void setTargetType(String targetType) {
        this.targetType = targetType;
    }

    public String getTargetValue() {
        return targetValue;
    }

    public void setTargetValue(String targetValue) {
        this.targetValue = targetValue;
    }

    public String getReason() {
        return reason;
    }

    public void setReason(String reason) {
        this.reason = reason;
    }

    public String getBlockedBy() {
        return blockedBy;
    }

    public void setBlockedBy(String blockedBy) {
        this.blockedBy = blockedBy;
    }

    public boolean isActive() {
        return active;
    }

    public void setActive(boolean active) {
        this.active = active;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(Instant createdAt) {
        this.createdAt = createdAt;
    }

    public Instant getUnblockedAt() {
        return unblockedAt;
    }

    public void setUnblockedAt(Instant unblockedAt) {
        this.unblockedAt = unblockedAt;
    }

    public String getUnblockedBy() {
        return unblockedBy;
    }

    public void setUnblockedBy(String unblockedBy) {
        this.unblockedBy = unblockedBy;
    }

    public boolean isAutoBlocked() {
        return autoBlocked;
    }

    public void setAutoBlocked(boolean autoBlocked) {
        this.autoBlocked = autoBlocked;
    }

    public int getTriggerCount() {
        return triggerCount;
    }

    public void setTriggerCount(int triggerCount) {
        this.triggerCount = triggerCount;
    }

    public UUID getSourceEventId() {
        return sourceEventId;
    }

    public void setSourceEventId(UUID sourceEventId) {
        this.sourceEventId = sourceEventId;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }

    public void setExpiresAt(Instant expiresAt) {
        this.expiresAt = expiresAt;
    }
}
