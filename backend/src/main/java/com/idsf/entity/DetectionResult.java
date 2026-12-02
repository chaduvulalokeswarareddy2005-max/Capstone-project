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
@Table(name = "detection_results")
public class DetectionResult {

    @Id
    private UUID id;

    @Column(name = "event_id", nullable = false)
    private UUID eventId;

    @Enumerated(EnumType.STRING)
    @Column(name = "threat_class", nullable = false)
    private ThreatClass threatClass;

    @Enumerated(EnumType.STRING)
    @Column(name = "evidence_sufficiency", nullable = false)
    private EvidenceSufficiency evidenceSufficiency;

    @Column(name = "rule_score", nullable = false)
    private BigDecimal ruleScore;

    @Column(name = "anomaly_score", nullable = false)
    private BigDecimal anomalyScore;

    @Column(name = "combined_score", nullable = false)
    private BigDecimal combinedScore;

    @Column(name = "model_version", nullable = false)
    private String modelVersion;

    @Column(name = "rule_id")
    private String ruleId;

    @Column(name = "explanation")
    private String explanation;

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

    public ThreatClass getThreatClass() {
        return threatClass;
    }

    public void setThreatClass(ThreatClass threatClass) {
        this.threatClass = threatClass;
    }

    public EvidenceSufficiency getEvidenceSufficiency() {
        return evidenceSufficiency;
    }

    public void setEvidenceSufficiency(EvidenceSufficiency evidenceSufficiency) {
        this.evidenceSufficiency = evidenceSufficiency;
    }

    public BigDecimal getRuleScore() {
        return ruleScore;
    }

    public void setRuleScore(BigDecimal ruleScore) {
        this.ruleScore = ruleScore;
    }

    public BigDecimal getAnomalyScore() {
        return anomalyScore;
    }

    public void setAnomalyScore(BigDecimal anomalyScore) {
        this.anomalyScore = anomalyScore;
    }

    public BigDecimal getCombinedScore() {
        return combinedScore;
    }

    public void setCombinedScore(BigDecimal combinedScore) {
        this.combinedScore = combinedScore;
    }

    public String getModelVersion() {
        return modelVersion;
    }

    public void setModelVersion(String modelVersion) {
        this.modelVersion = modelVersion;
    }

    public String getRuleId() {
        return ruleId;
    }

    public void setRuleId(String ruleId) {
        this.ruleId = ruleId;
    }

    public String getExplanation() {
        return explanation;
    }

    public void setExplanation(String explanation) {
        this.explanation = explanation;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(Instant createdAt) {
        this.createdAt = createdAt;
    }
}
