package com.idsf.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "risk_assessments")
public class RiskAssessment {

    @Id
    private UUID id;

    @Column(name = "event_id", nullable = false)
    private UUID eventId;

    @Column(name = "detection_id", nullable = false)
    private UUID detectionId;

    @Column(name = "role_factor", nullable = false)
    private BigDecimal roleFactor;

    @Column(name = "anomaly_factor", nullable = false)
    private BigDecimal ruleConfidenceFactor;

    @Column(name = "asset_sensitivity", nullable = false)
    private BigDecimal assetSensitivity;

    @Column(name = "impact_factor", nullable = false)
    private BigDecimal impactFactor;

    @Column(name = "risk_score", nullable = false)
    private BigDecimal riskScore;

    @Enumerated(EnumType.STRING)
    @Column(name = "risk_band")
    private RiskBand riskBand;

    @Column(name = "evaluation_version")
    private String evaluationVersion;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    public UUID getId() {
        return id;
    }

    public void setId(UUID id) {
        this.id = id;
    }

    public UUID getEventId() {
        return eventId;
    }

    public void setEventId(UUID eventId) {
        this.eventId = eventId;
    }

    public UUID getDetectionId() {
        return detectionId;
    }

    public void setDetectionId(UUID detectionId) {
        this.detectionId = detectionId;
    }

    public BigDecimal getRoleFactor() {
        return roleFactor;
    }

    public void setRoleFactor(BigDecimal roleFactor) {
        this.roleFactor = roleFactor;
    }

    public BigDecimal getRuleConfidenceFactor() {
        return ruleConfidenceFactor;
    }

    public void setRuleConfidenceFactor(BigDecimal ruleConfidenceFactor) {
        this.ruleConfidenceFactor = ruleConfidenceFactor;
    }

    public BigDecimal getAssetSensitivity() {
        return assetSensitivity;
    }

    public void setAssetSensitivity(BigDecimal assetSensitivity) {
        this.assetSensitivity = assetSensitivity;
    }

    public BigDecimal getImpactFactor() {
        return impactFactor;
    }

    public void setImpactFactor(BigDecimal impactFactor) {
        this.impactFactor = impactFactor;
    }

    public BigDecimal getRiskScore() {
        return riskScore;
    }

    public void setRiskScore(BigDecimal riskScore) {
        this.riskScore = riskScore;
    }

    public RiskBand getRiskBand() {
        return riskBand;
    }

    public void setRiskBand(RiskBand riskBand) {
        this.riskBand = riskBand;
    }

    public String getEvaluationVersion() {
        return evaluationVersion;
    }

    public void setEvaluationVersion(String evaluationVersion) {
        this.evaluationVersion = evaluationVersion;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(Instant createdAt) {
        this.createdAt = createdAt;
    }
}
