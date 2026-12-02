package com.idsf.entity;

public enum RiskBandQualification {
    UNQUALIFIED_INSUFFICIENT_EVIDENCE,
    QUALIFIED_RULE_MATCH,
    QUALIFIED_NO_INDICATORS;

    public static RiskBandQualification from(EvidenceSufficiency evidenceSufficiency) {
        return switch (evidenceSufficiency) {
            case SUPPORTED_RULE_MATCH -> QUALIFIED_RULE_MATCH;
            case NO_INDICATORS_MATCHED -> QUALIFIED_NO_INDICATORS;
            default -> UNQUALIFIED_INSUFFICIENT_EVIDENCE;
        };
    }
}
