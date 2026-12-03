package com.idsf.dto;

import com.idsf.entity.DetectionResult;
import com.idsf.entity.EvidenceSufficiency;
import com.idsf.entity.MonitoredEvent;
import com.idsf.entity.ResponseDecision;
import com.idsf.entity.RiskAssessment;
import com.idsf.entity.RiskBand;
import com.idsf.entity.RiskBandQualification;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;

public record EventDetailDto(
        UUID id,
        UUID sourceEventId,
        UUID databaseId,
        UUID connectorId,
        Instant eventTime,
        String sourceDatabase,
        String dbUser,
        String dbRole,
        String sessionId,
        String clientAddr,
        String assetName,
        BigDecimal assetSensitivity,
        String queryMetadata,
        String objectType,
        String operationType,
        String fixtureLabel,
        String threatClass,
        EvidenceSufficiency evidenceSufficiency,
        BigDecimal ruleScore,
        BigDecimal anomalyScore,
        BigDecimal combinedScore,
        BigDecimal roleFactor,
        BigDecimal ruleConfidenceFactor,
        BigDecimal assetSensitivityFactor,
        BigDecimal impactFactor,
        BigDecimal riskScore,
        RiskBand riskBand,
        RiskBandQualification riskBandQualification,
        String detectionRuleId,
        String detectionExplanation,
        String modelVersion,
        String recommendedAction,
        boolean enforcementEnabled,
        boolean executed,
        String rationale,
        boolean blocked) {

    public static EventDetailDto from(
            MonitoredEvent event, DetectionResult detection, RiskAssessment risk, ResponseDecision decision) {
        return from(event, detection, risk, decision, false);
    }

    public static EventDetailDto from(
            MonitoredEvent event,
            DetectionResult detection,
            RiskAssessment risk,
            ResponseDecision decision,
            boolean blocked) {
        return new EventDetailDto(
                event.getId(),
                event.getConnectorEventId(),
                event.getDatabaseId(),
                event.getConnectorId(),
                event.getEventTime(),
                event.getSourceDatabase(),
                event.getDbUser(),
                event.getDbRole(),
                event.getSessionId(),
                event.getClientAddr(),
                event.getAssetName(),
                event.getAssetSensitivity(),
                event.getNormalizedQueryMetadata() == null
                        ? "[normalized query metadata is not available for this legacy event]"
                        : event.getNormalizedQueryMetadata(),
                event.getObjectType(),
                event.getOperationType(),
                event.getFixtureLabel(),
                detection == null ? null : detection.getThreatClass().name(),
                detection == null ? null : detection.getEvidenceSufficiency(),
                detection == null ? null : detection.getRuleScore(),
                detection == null ? null : detection.getAnomalyScore(),
                detection == null ? null : detection.getCombinedScore(),
                risk == null ? null : risk.getRoleFactor(),
                risk == null ? null : risk.getRuleConfidenceFactor(),
                risk == null ? null : risk.getAssetSensitivity(),
                risk == null ? null : risk.getImpactFactor(),
                risk == null ? null : risk.getRiskScore(),
                risk == null ? null : risk.getRiskBand(),
                risk == null
                        ? null
                        : RiskBandQualification.from(
                                detection == null ? null : detection.getEvidenceSufficiency()),
                detection == null ? null : detection.getRuleId(),
                detection == null ? null : detection.getExplanation(),
                detection == null ? null : detection.getModelVersion(),
                decision == null ? null : decision.getRecommendedAction().name(),
                decision != null && decision.isEnforcementEnabled(),
                decision != null && decision.isExecuted(),
                decision == null ? null : decision.getRationale(),
                blocked);
    }
}
