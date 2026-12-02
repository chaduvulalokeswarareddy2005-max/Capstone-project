package com.idsf;

import static org.assertj.core.api.Assertions.assertThat;

import com.idsf.entity.RecommendedAction;
import com.idsf.entity.EvidenceSufficiency;
import com.idsf.entity.RiskBand;
import com.idsf.entity.RiskBandQualification;
import com.idsf.entity.ThreatClass;
import com.idsf.service.DeterministicEventEvaluator;
import java.math.BigDecimal;
import org.junit.jupiter.api.Test;

class DeterministicEventEvaluatorTest {

    private final DeterministicEventEvaluator evaluator = new DeterministicEventEvaluator();

    @Test
    void normalizedReadOnlyEventHasUnknownClassificationAndExplainableLowRisk() {
        var result = evaluator.evaluate(
                "reporting_ro",
                "SELECT",
                "TABLE",
                "SELECT * FROM public.accounts WHERE account_id = ?",
                null);

        assertThat(result.threatClass()).isEqualTo(ThreatClass.UNKNOWN);
        assertThat(result.evidenceSufficiency()).isEqualTo(EvidenceSufficiency.INSUFFICIENT);
        assertThat(result.ruleId()).isEqualTo("INSUFFICIENT_HIGH_CONFIDENCE_EVIDENCE");
        assertThat(result.explanation()).contains("threat classification is unknown");
        assertThat(result.roleFactor()).isEqualTo(0.2);
        assertThat(result.evidenceConfidenceFactor()).isZero();
        assertThat(result.assetSensitivityFactor()).isEqualTo(0.5);
        assertThat(result.impactFactor()).isEqualTo(0.1);
        assertThat(result.riskScore()).isEqualTo(0.17);
        assertThat(result.riskBand()).isEqualTo(RiskBand.LOW);
        assertThat(result.recommendedAction()).isEqualTo(RecommendedAction.MONITOR);
    }

    @Test
    void explicitGrantOrRevokeAgainstRoleProducesExplainablePrivilegeSignal() {
        for (String operation : new String[] {"GRANT", "REVOKE"}) {
            var result = evaluator.evaluate(
                    "dba",
                    operation,
                    "ROLE",
                    operation + " SELECT ON TABLE public.accounts TO report_reader",
                    new BigDecimal("0.500"));

            assertThat(result.threatClass()).isEqualTo(ThreatClass.PRIVILEGE_ABUSE);
            assertThat(result.evidenceSufficiency()).isEqualTo(EvidenceSufficiency.SUPPORTED_RULE_MATCH);
            assertThat(RiskBandQualification.from(result.evidenceSufficiency()))
                    .isEqualTo(RiskBandQualification.QUALIFIED_RULE_MATCH);
            assertThat(result.ruleId()).isEqualTo("PRIVILEGE_ROLE_CHANGE");
            assertThat(result.ruleScore()).isEqualTo(0.9);
            assertThat(result.anomalyScore()).isZero();
            assertThat(result.combinedScore()).isEqualTo(0.54);
            assertThat(result.roleFactor()).isEqualTo(1.0);
            assertThat(result.evidenceConfidenceFactor()).isEqualTo(0.9);
            assertThat(result.assetSensitivityFactor()).isEqualTo(0.5);
            assertThat(result.impactFactor()).isEqualTo(1.0);
            assertThat(result.riskScore()).isCloseTo(0.87, org.assertj.core.data.Offset.offset(0.0000001));
            assertThat(result.riskBand()).isEqualTo(RiskBand.CRITICAL);
            assertThat(RiskBandQualification.from(result.evidenceSufficiency()))
                    .isEqualTo(RiskBandQualification.QUALIFIED_RULE_MATCH);
            assertThat(result.recommendedAction()).isEqualTo(RecommendedAction.ROLL_BACK_TRANSACTION);
        }
    }

    @Test
    void highPrivilegeDeleteKeepsWeightedHighScoreButMarksBandUnqualified() {
        var result = evaluator.evaluate("dba", "DELETE", "TABLE", "DELETE FROM public.accounts", BigDecimal.ONE);

        assertThat(result.threatClass()).isEqualTo(ThreatClass.UNKNOWN);
        assertThat(result.evidenceSufficiency()).isEqualTo(EvidenceSufficiency.INSUFFICIENT);
        assertThat(result.ruleId()).isEqualTo("INSUFFICIENT_HIGH_CONFIDENCE_EVIDENCE");
        assertThat(result.roleFactor()).isEqualTo(1.0);
        assertThat(result.evidenceConfidenceFactor()).isZero();
        assertThat(result.assetSensitivityFactor()).isEqualTo(1.0);
        assertThat(result.impactFactor()).isEqualTo(0.6);
        assertThat(result.riskScore()).isCloseTo(0.58, org.assertj.core.data.Offset.offset(0.0000001));
        assertThat(result.riskBand()).isEqualTo(RiskBand.HIGH);
        assertThat(RiskBandQualification.from(result.evidenceSufficiency()))
                .isEqualTo(RiskBandQualification.UNQUALIFIED_INSUFFICIENT_EVIDENCE);
        assertThat(result.recommendedAction()).isEqualTo(RecommendedAction.MONITOR);
    }

    @Test
    void unknownMetadataIsExplicitlyUnclassifiedAndInsufficient() {
        var unknown = evaluator.evaluate("UNKNOWN", "UNKNOWN", "UNKNOWN", "", null);

        assertThat(unknown.threatClass()).isEqualTo(ThreatClass.UNKNOWN);
        assertThat(unknown.evidenceSufficiency()).isEqualTo(EvidenceSufficiency.INSUFFICIENT);
        assertThat(RiskBandQualification.from(unknown.evidenceSufficiency()))
                .isEqualTo(RiskBandQualification.UNQUALIFIED_INSUFFICIENT_EVIDENCE);
        assertThat(unknown.ruleId()).isEqualTo("INSUFFICIENT_HIGH_CONFIDENCE_EVIDENCE");
        assertThat(unknown.riskScore()).isEqualTo(0.35);
        assertThat(unknown.riskBand()).isEqualTo(RiskBand.MEDIUM);
        assertThat(unknown.recommendedAction()).isEqualTo(RecommendedAction.MONITOR);
    }

    @Test
    void conflictingPrivilegeMetadataDoesNotMatchRuleOrCreateThreatClassification() {
        var conflicting = evaluator.evaluate(
                "dba", "GRANT", "TABLE", "SELECT * FROM public.accounts", new BigDecimal("0.500"));

        assertThat(conflicting.threatClass()).isEqualTo(ThreatClass.UNKNOWN);
        assertThat(conflicting.evidenceSufficiency()).isEqualTo(EvidenceSufficiency.INSUFFICIENT);
        assertThat(RiskBandQualification.from(conflicting.evidenceSufficiency()))
                .isEqualTo(RiskBandQualification.UNQUALIFIED_INSUFFICIENT_EVIDENCE);
        assertThat(conflicting.ruleId()).isEqualTo("INSUFFICIENT_HIGH_CONFIDENCE_EVIDENCE");
        assertThat(conflicting.riskBand()).isEqualTo(RiskBand.MEDIUM);
        assertThat(conflicting.recommendedAction()).isEqualTo(RecommendedAction.MONITOR);
    }

    @Test
    void riskBandBoundariesAreExplicitOnTheZeroToOneScale() {
        assertThat(DeterministicEventEvaluator.riskBandForScore(0.24999)).isEqualTo(RiskBand.LOW);
        assertThat(DeterministicEventEvaluator.riskBandForScore(0.25)).isEqualTo(RiskBand.MEDIUM);
        assertThat(DeterministicEventEvaluator.riskBandForScore(0.49999)).isEqualTo(RiskBand.MEDIUM);
        assertThat(DeterministicEventEvaluator.riskBandForScore(0.50)).isEqualTo(RiskBand.HIGH);
        assertThat(DeterministicEventEvaluator.riskBandForScore(0.74999)).isEqualTo(RiskBand.HIGH);
        assertThat(DeterministicEventEvaluator.riskBandForScore(0.75)).isEqualTo(RiskBand.CRITICAL);
    }
}
