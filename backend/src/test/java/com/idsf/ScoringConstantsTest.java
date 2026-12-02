package com.idsf;

import static org.assertj.core.api.Assertions.assertThat;

import com.idsf.config.ScoringConstants;
import com.idsf.entity.RecommendedAction;
import com.idsf.entity.ThreatClass;
import com.idsf.prioritization.ClassicalPrioritizer;
import com.idsf.service.ResponsePolicyEngine;
import java.math.BigDecimal;
import java.util.List;
import org.junit.jupiter.api.Test;

class ScoringConstantsTest {

    @Test
    void detectionMixIsSixtyForty() {
        assertThat(ScoringConstants.combinedDetection(1.0, 0.0)).isEqualTo(0.6);
        assertThat(ScoringConstants.combinedDetection(0.0, 1.0)).isEqualTo(0.4);
    }

    @Test
    void riskWeightsSumToOne() {
        double sum = ScoringConstants.ROLE_WEIGHT
                + ScoringConstants.RISK_ANOMALY_WEIGHT
                + ScoringConstants.ASSET_WEIGHT
                + ScoringConstants.IMPACT_WEIGHT;
        assertThat(sum).isEqualTo(1.0);
        assertThat(ScoringConstants.riskScore(1, 1, 1, 1)).isEqualTo(1.0);
    }

    @Test
    void sqlInjectionRecommendsBlockButDoesNotExecute() {
        assertThat(ResponsePolicyEngine.recommend(ThreatClass.SQL_INJECTION, BigDecimal.ONE))
                .isEqualTo(RecommendedAction.BLOCK_QUERY);
        assertThat(ResponsePolicyEngine.rationale(RecommendedAction.BLOCK_QUERY, false))
                .contains("Recommendation-only");
    }

    @Test
    void classicalPrioritizerOrdersByRisk() {
        ClassicalPrioritizer prioritizer = new ClassicalPrioritizer();
        List<ClassicalPrioritizer.ThreatJob> ranked = prioritizer.prioritize(List.of(
                new ClassicalPrioritizer.ThreatJob("low", 0.2, 2),
                new ClassicalPrioritizer.ThreatJob("high", 0.9, 1)));
        assertThat(ranked.get(0).eventId()).isEqualTo("high");
    }
}
