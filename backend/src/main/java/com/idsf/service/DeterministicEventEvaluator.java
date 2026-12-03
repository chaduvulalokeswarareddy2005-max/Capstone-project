package com.idsf.service;

import com.idsf.config.ScoringConstants;
import com.idsf.entity.EvidenceSufficiency;
import com.idsf.entity.RecommendedAction;
import com.idsf.entity.RiskBand;
import com.idsf.entity.ThreatClass;
import java.math.BigDecimal;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.regex.Pattern;
import org.springframework.stereotype.Component;

@Component
public class DeterministicEventEvaluator {

    private static final double PRIVILEGE_RULE_CONFIDENCE = 0.90;
    private static final Pattern PRIVILEGE_METADATA = Pattern.compile("^(GRANT|REVOKE)\\b", Pattern.CASE_INSENSITIVE);
    private static final Set<String> PRIVILEGE_OPERATIONS = Set.of("GRANT", "REVOKE");
    private static final Set<String> WRITE_OPERATIONS = Set.of("INSERT", "UPDATE", "DELETE", "MERGE", "TRUNCATE");

    public Evaluation evaluate(
            String dbRole,
            String operationType,
            String objectType,
            String normalizedQueryMetadata,
            BigDecimal assetSensitivity) {
        String normalizedRole = normalized(dbRole);
        String operation = normalized(operationType);
        String object = normalized(objectType);
        boolean privilegeChange = PRIVILEGE_OPERATIONS.contains(operation)
                && normalizedQueryMetadata != null
                && PRIVILEGE_METADATA.matcher(normalizedQueryMetadata.strip()).find();

        ThreatClass threatClass = privilegeChange ? ThreatClass.PRIVILEGE_ABUSE : ThreatClass.UNKNOWN;
        EvidenceSufficiency evidenceSufficiency = privilegeChange
                ? EvidenceSufficiency.SUPPORTED_RULE_MATCH
                : EvidenceSufficiency.INSUFFICIENT;
        String ruleId = privilegeChange ? "PRIVILEGE_ROLE_CHANGE" : "INSUFFICIENT_HIGH_CONFIDENCE_EVIDENCE";
        String explanation = privilegeChange
                ? "A normalized GRANT or REVOKE changes privileges; this is a supported rule match, not proof of malicious intent."
                : "No supported high-confidence deterministic threat rule matched; threat classification is unknown.";
        double ruleScore = privilegeChange ? PRIVILEGE_RULE_CONFIDENCE : 0.0;
        double anomalyScore = 0.0;
        double combinedScore = ScoringConstants.combinedDetection(ruleScore, anomalyScore);
        double roleFactor = roleFactor(normalizedRole);
        double evidenceConfidenceFactor = ruleScore;
        double sensitivityFactor = assetSensitivity == null
                ? 0.5
                : clamp(assetSensitivity.doubleValue());
        double impactFactor = impactFactor(operation, privilegeChange);
        double riskScore = ScoringConstants.riskScore(
                roleFactor, evidenceConfidenceFactor, sensitivityFactor, impactFactor);
        RiskBand riskBand = riskBandForScore(riskScore);
        RecommendedAction action = ResponsePolicyEngine.recommend(threatClass, BigDecimal.valueOf(riskScore));
        return new Evaluation(
                threatClass,
                evidenceSufficiency,
                ruleId,
                explanation,
                ruleScore,
                anomalyScore,
                combinedScore,
                roleFactor,
                evidenceConfidenceFactor,
                sensitivityFactor,
                impactFactor,
                riskScore,
                riskBand,
                action);
    }

    /**
     * Query-aware evaluation across all five classes. {@code reportedIndicators} are indicators the
     * connector derived from the raw query (NoSQL operators, comment truncation); the rest are derived
     * here from the normalized query structure, operation and role.
     */
    public Evaluation evaluate(
            String dbRole,
            String operationType,
            String objectType,
            String normalizedQueryMetadata,
            BigDecimal assetSensitivity,
            Set<ThreatIndicator> reportedIndicators) {
        String role = normalized(dbRole);
        String operation = normalized(operationType);
        Set<ThreatIndicator> indicators = EnumSet.noneOf(ThreatIndicator.class);
        if (reportedIndicators != null) {
            indicators.addAll(reportedIndicators);
        }
        indicators.addAll(QueryIndicatorDetector.detect(operation, role, normalizedQueryMetadata));

        boolean nothingToEvaluate = operation.isEmpty()
                && (normalizedQueryMetadata == null || normalizedQueryMetadata.isBlank());
        ThreatClass threatClass;
        EvidenceSufficiency sufficiency;
        String ruleId;
        String explanation;
        double ruleScore = 0.0;
        double anomalyScore = 0.0;
        if (indicators.isEmpty()) {
            threatClass = nothingToEvaluate ? ThreatClass.UNKNOWN : ThreatClass.BENIGN;
            sufficiency = nothingToEvaluate ? EvidenceSufficiency.INSUFFICIENT : EvidenceSufficiency.NO_INDICATORS_MATCHED;
            ruleId = nothingToEvaluate ? "INSUFFICIENT_HIGH_CONFIDENCE_EVIDENCE" : "NO_THREAT_INDICATORS";
            explanation = nothingToEvaluate
                    ? "No query or operation was available to evaluate; threat classification is unknown."
                    : "No injection, privilege or abnormal-query indicator matched this query; it is treated as normal activity.";
        } else {
            List<ThreatIndicator> ranked = indicators.stream()
                    .sorted(Comparator.comparingInt((ThreatIndicator item) -> classPriority(item.threatClass()))
                            .thenComparing(Comparator.comparingDouble(ThreatIndicator::confidence).reversed()))
                    .toList();
            ThreatIndicator top = ranked.getFirst();
            threatClass = top.threatClass();
            sufficiency = EvidenceSufficiency.SUPPORTED_RULE_MATCH;
            ruleId = top.ruleId();
            for (ThreatIndicator indicator : indicators) {
                if (indicator.threatClass() == ThreatClass.ABNORMAL_QUERY) {
                    anomalyScore = Math.max(anomalyScore, indicator.confidence());
                } else {
                    ruleScore = Math.max(ruleScore, indicator.confidence());
                }
            }
            String matched = ranked.stream().map(ThreatIndicator::name).collect(Collectors.joining(", "));
            explanation = top.description() + ". Matched indicators: " + matched
                    + ". This is rule evidence, not proof of malicious intent.";
        }
        double combinedScore = ScoringConstants.combinedDetection(ruleScore, anomalyScore);
        double evidenceConfidence = Math.max(ruleScore, anomalyScore);
        double roleFactor = roleFactor(role);
        double sensitivityFactor = assetSensitivity == null ? 0.5 : clamp(assetSensitivity.doubleValue());
        double impactFactor = threatClass == ThreatClass.ABNORMAL_QUERY
                ? Math.min(0.60, Math.max(impactFactor(operation, false), classImpact(threatClass, indicators)))
                : Math.max(impactFactor(operation, false), classImpact(threatClass, indicators));
        double riskScore = ScoringConstants.riskScore(roleFactor, evidenceConfidence, sensitivityFactor, impactFactor);
        if (threatClass == ThreatClass.ABNORMAL_QUERY) {
            // Keep ABNORMAL_QUERY in Medium-to-High (strictly below Critical) so SQLi/NoSQLi/Privilege Abuse lead.
            riskScore = Math.min(riskScore, 0.72);
        }
        RiskBand riskBand = riskBandForScore(riskScore);
        RecommendedAction action = ResponsePolicyEngine.recommend(threatClass, BigDecimal.valueOf(riskScore));
        return new Evaluation(
                threatClass, sufficiency, ruleId, explanation.length() > 500 ? explanation.substring(0, 500) : explanation,
                ruleScore, anomalyScore, combinedScore, roleFactor, evidenceConfidence, sensitivityFactor,
                impactFactor, riskScore, riskBand, action);
    }

    public static int classPriority(ThreatClass threatClass) {
        if (threatClass == null) {
            return 4;
        }
        return switch (threatClass) {
            case SQL_INJECTION -> 0;
            case NOSQL_INJECTION -> 1;
            case PRIVILEGE_ABUSE -> 2;
            case ABNORMAL_QUERY -> 3;
            default -> 4;
        };
    }

    private static double classImpact(ThreatClass threatClass, Set<ThreatIndicator> indicators) {
        if (indicators.contains(ThreatIndicator.STACKED_DESTRUCTIVE)
                || indicators.contains(ThreatIndicator.FILE_OR_PROGRAM_ACCESS)) {
            return 1.0;
        }
        return switch (threatClass) {
            case SQL_INJECTION -> 1.0;
            case NOSQL_INJECTION -> 0.95;
            case PRIVILEGE_ABUSE -> 0.95;
            case ABNORMAL_QUERY -> (indicators.contains(ThreatIndicator.SYSTEM_CATALOG_ACCESS)
                    || indicators.contains(ThreatIndicator.COMPLEX_QUERY)
                    || indicators.contains(ThreatIndicator.BULK_READ))
                    && !indicators.contains(ThreatIndicator.DESTRUCTIVE_OPERATION)
                    && !indicators.contains(ThreatIndicator.MASS_MODIFICATION)
                    && !indicators.contains(ThreatIndicator.CREDENTIAL_ACCESS)
                    && !indicators.contains(ThreatIndicator.ROLE_MISMATCH)
                    ? 0.35
                    : 0.55;
            default -> 0.0;
        };
    }

    private static double roleFactor(String role) {
        if (role.isBlank() || "UNKNOWN".equals(role)) {
            return 0.5;
        }
        if (Set.of("POSTGRES", "SUPERUSER", "DBA", "ADMIN", "OWNER").contains(role)
                || role.endsWith("_ADMIN")
                || role.endsWith("_OWNER")) {
            return 1.0;
        }
        if (role.endsWith("_RO") || role.contains("READ_ONLY") || role.contains("READER")) {
            return 0.2;
        }
        return 0.5;
    }

    private static double impactFactor(String operation, boolean privilegeChange) {
        if (privilegeChange) {
            return 1.0;
        }
        if (WRITE_OPERATIONS.contains(operation)) {
            return 0.6;
        }
        if ("SELECT".equals(operation)) {
            return 0.1;
        }
        return 0.5;
    }

    public static RiskBand riskBandForScore(double score) {
        if (score >= 0.75) {
            return RiskBand.CRITICAL;
        }
        if (score >= 0.50) {
            return RiskBand.HIGH;
        }
        if (score >= 0.25) {
            return RiskBand.MEDIUM;
        }
        return RiskBand.LOW;
    }

    private static double clamp(double value) {
        return Math.max(0.0, Math.min(1.0, value));
    }

    private static String normalized(String value) {
        return value == null ? "" : value.strip().toUpperCase(Locale.ROOT);
    }

    public record Evaluation(
            ThreatClass threatClass,
            EvidenceSufficiency evidenceSufficiency,
            String ruleId,
            String explanation,
            double ruleScore,
            double anomalyScore,
            double combinedScore,
            double roleFactor,
            double evidenceConfidenceFactor,
            double assetSensitivityFactor,
            double impactFactor,
            double riskScore,
            RiskBand riskBand,
            RecommendedAction recommendedAction) {}
}
