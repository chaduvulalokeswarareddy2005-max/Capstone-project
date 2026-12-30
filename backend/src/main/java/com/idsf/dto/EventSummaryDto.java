package com.idsf.dto;

import com.idsf.entity.DetectionResult;
import com.idsf.entity.EvidenceSufficiency;
import com.idsf.entity.MonitoredEvent;
import com.idsf.entity.ResponseDecision;
import com.idsf.entity.RiskBand;
import com.idsf.entity.RiskBandQualification;
import com.idsf.entity.RiskAssessment;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;

public record EventSummaryDto(
        UUID id,
        Instant eventTime,
        String dbUser,
        String dbRole,
        String clientAddr,
        String sourceDatabase,
        String assetName,
        String operationType,
        String threatClass,
        EvidenceSufficiency evidenceSufficiency,
        BigDecimal riskScore,
        RiskBand riskBand,
        RiskBandQualification riskBandQualification,
        String detectionRuleId,
        String detectionExplanation,
        String modelVersion,
        String recommendedAction,
        boolean executed,
        boolean blocked,
        String rationale) {

    public static EventSummaryDto from(
            MonitoredEvent event, DetectionResult detection, RiskAssessment risk, ResponseDecision decision) {
        return from(event, detection, risk, decision, false);
    }

    public static EventSummaryDto from(
            MonitoredEvent event,
            DetectionResult detection,
            RiskAssessment risk,
            ResponseDecision decision,
            boolean blocked) {
        return new EventSummaryDto(
                event.getId(),
                event.getEventTime(),
                event.getDbUser(),
                event.getDbRole(),
                event.getClientAddr(),
                event.getSourceDatabase(),
                event.getAssetName(),
                event.getOperationType(),
                detection == null ? null : detection.getThreatClass().name(),
                detection == null ? null : detection.getEvidenceSufficiency(),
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
                decision != null && decision.isExecuted(),
                blocked,
                decision == null ? null : decision.getRationale());
    }
}
