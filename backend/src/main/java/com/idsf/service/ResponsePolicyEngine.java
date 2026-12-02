package com.idsf.service;

import com.idsf.entity.RecommendedAction;
import com.idsf.entity.ThreatClass;
import java.math.BigDecimal;

/**
 * Graduated recommendations. Phase 1 never executes BLOCK/RESTRICT/ROLLBACK.
 */
public final class ResponsePolicyEngine {

    private ResponsePolicyEngine() {
    }

    public static RecommendedAction recommend(ThreatClass threatClass, BigDecimal riskScore) {
        double risk = riskScore.doubleValue();
        return switch (threatClass) {
            case UNKNOWN, BENIGN -> RecommendedAction.MONITOR;
            case ABNORMAL_QUERY -> risk >= 0.75
                    ? RecommendedAction.RESTRICT_SESSION
                    : RecommendedAction.ALERT_ADMINISTRATOR;
            case NOSQL_INJECTION -> risk >= 0.80
                    ? RecommendedAction.BLOCK_QUERY
                    : RecommendedAction.ALERT_ADMINISTRATOR;
            case SQL_INJECTION -> RecommendedAction.BLOCK_QUERY;
            case PRIVILEGE_ABUSE -> risk >= 0.70
                    ? RecommendedAction.ROLL_BACK_TRANSACTION
                    : RecommendedAction.RESTRICT_SESSION;
        };
    }

    public static String rationale(RecommendedAction action, boolean enforcementEnabled) {
        if (!enforcementEnabled) {
            return "Recommendation-only mode. Action " + action
                    + " is advisory; no live session, query, or transaction will be changed.";
        }
        return "Administrator enabled enforcement in settings, but Phase 1 actuators are not wired. "
                + action
                + " remains a recommendation and will not be executed.";
    }
}
