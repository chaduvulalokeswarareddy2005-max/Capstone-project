package com.idsf.config;

/**
 * Legacy combined-detection weights and the documented 0-1 risk-factor weights.
 * The current rules-v1 evaluator does not run anomaly-model inference.
 */
public final class ScoringConstants {

    public static final double RULE_WEIGHT = 0.60;
    public static final double ANOMALY_WEIGHT = 0.40;

    public static final double ROLE_WEIGHT = 0.20;
    public static final double RISK_ANOMALY_WEIGHT = 0.30;
    public static final double ASSET_WEIGHT = 0.20;
    public static final double IMPACT_WEIGHT = 0.30;

    private ScoringConstants() {
    }

    public static double combinedDetection(double ruleScore, double anomalyScore) {
        return RULE_WEIGHT * ruleScore + ANOMALY_WEIGHT * anomalyScore;
    }

    public static double riskScore(double role, double anomaly, double asset, double impact) {
        return ROLE_WEIGHT * role
                + RISK_ANOMALY_WEIGHT * anomaly
                + ASSET_WEIGHT * asset
                + IMPACT_WEIGHT * impact;
    }
}
