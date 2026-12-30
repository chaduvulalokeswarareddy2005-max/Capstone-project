package com.idsf.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "alert_notifications")
public class AlertNotification {

    @Id
    private UUID id;

    @Column(name = "organization_id", nullable = false)
    private UUID organizationId;

    @Column(name = "event_id")
    private UUID eventId;

    @Column(name = "threat_class", nullable = false, length = 32)
    private String threatClass;

    @Column(name = "risk_band", nullable = false, length = 16)
    private String riskBand;

    @Column(name = "risk_score", nullable = false, precision = 6, scale = 5)
    private BigDecimal riskScore;

    @Column(name = "channel", nullable = false, length = 16)
    private String channel;

    @Column(name = "recipient", nullable = false, length = 255)
    private String recipient;

    @Column(name = "dispatch_mode", nullable = false, length = 16)
    private String dispatchMode;

    @Column(name = "status", nullable = false, length = 24)
    private String status;

    @Column(name = "scheduled_for", nullable = false)
    private Instant scheduledFor;

    @Column(name = "sent_at")
    private Instant sentAt;

    @Column(name = "subject", length = 255)
    private String subject;

    @Column(name = "summary", length = 1000)
    private String summary;

    @Column(name = "error_message", length = 500)
    private String errorMessage;

    @Column(name = "cooldown_key", length = 255)
    private String cooldownKey;

    @Column(name = "suppressed_count", nullable = false)
    private int suppressedCount = 0;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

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

    public UUID getEventId() {
        return eventId;
    }

    public void setEventId(UUID eventId) {
        this.eventId = eventId;
    }

    public String getThreatClass() {
        return threatClass;
    }

    public void setThreatClass(String threatClass) {
        this.threatClass = threatClass;
    }

    public String getRiskBand() {
        return riskBand;
    }

    public void setRiskBand(String riskBand) {
        this.riskBand = riskBand;
    }

    public BigDecimal getRiskScore() {
        return riskScore;
    }

    public void setRiskScore(BigDecimal riskScore) {
        this.riskScore = riskScore;
    }

    public String getChannel() {
        return channel;
    }

    public void setChannel(String channel) {
        this.channel = channel;
    }

    public String getRecipient() {
        return recipient;
    }

    public void setRecipient(String recipient) {
        this.recipient = recipient;
    }

    public String getDispatchMode() {
        return dispatchMode;
    }

    public void setDispatchMode(String dispatchMode) {
        this.dispatchMode = dispatchMode;
    }

    public String getStatus() {
        return status;
    }

    public void setStatus(String status) {
        this.status = status;
    }

    public Instant getScheduledFor() {
        return scheduledFor;
    }

    public void setScheduledFor(Instant scheduledFor) {
        this.scheduledFor = scheduledFor;
    }

    public Instant getSentAt() {
        return sentAt;
    }

    public void setSentAt(Instant sentAt) {
        this.sentAt = sentAt;
    }

    public String getSubject() {
        return subject;
    }

    public void setSubject(String subject) {
        this.subject = subject;
    }

    public String getSummary() {
        return summary;
    }

    public void setSummary(String summary) {
        this.summary = summary;
    }

    public String getErrorMessage() {
        return errorMessage;
    }

    public void setErrorMessage(String errorMessage) {
        this.errorMessage = errorMessage;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(Instant createdAt) {
        this.createdAt = createdAt;
    }

    public String getCooldownKey() {
        return cooldownKey;
    }

    public void setCooldownKey(String cooldownKey) {
        this.cooldownKey = cooldownKey;
    }

    public int getSuppressedCount() {
        return suppressedCount;
    }

    public void setSuppressedCount(int suppressedCount) {
        this.suppressedCount = suppressedCount;
    }
}
