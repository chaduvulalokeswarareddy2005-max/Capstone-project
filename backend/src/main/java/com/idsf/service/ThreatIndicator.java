package com.idsf.service;

import com.idsf.entity.ThreatClass;
import java.util.Arrays;
import java.util.Optional;

/**
 * Deterministic query-level indicators. Each indicator maps to one threat class and carries a rule
 * confidence (0-1). Indicators are evidence, not proof of malicious intent.
 */
public enum ThreatIndicator {
    // PRIVILEGE_ABUSE
    PRIVILEGE_CHANGE("PRIVILEGE_ROLE_CHANGE", ThreatClass.PRIVILEGE_ABUSE, 0.90,
            "A GRANT or REVOKE changes privileges"),
    ROLE_ESCALATION("PRIVILEGE_ROLE_ESCALATION", ThreatClass.PRIVILEGE_ABUSE, 0.90,
            "A role or session was elevated (SUPERUSER/CREATEROLE, SET ROLE, ALTER SYSTEM or default privileges)"),

    // SQL_INJECTION
    TAUTOLOGY("SQLI_TAUTOLOGY", ThreatClass.SQL_INJECTION, 0.90,
            "An always-true condition (for example OR 1=1) alters the query logic"),
    UNION_SELECT("SQLI_UNION_SELECT", ThreatClass.SQL_INJECTION, 0.75,
            "A UNION SELECT is appended to the query"),
    STACKED_QUERY("SQLI_STACKED_QUERY", ThreatClass.SQL_INJECTION, 0.65,
            "Multiple statements were submitted in one query string"),
    STACKED_DESTRUCTIVE("SQLI_STACKED_DESTRUCTIVE", ThreatClass.SQL_INJECTION, 0.90,
            "A destructive or modifying statement is chained after another statement"),
    TIME_BASED("SQLI_TIME_BASED", ThreatClass.SQL_INJECTION, 0.85,
            "A delay function (pg_sleep) is characteristic of blind SQL injection"),
    FILE_OR_PROGRAM_ACCESS("SQLI_FILE_OR_PROGRAM", ThreatClass.SQL_INJECTION, 0.90,
            "The query reads files, runs a program or opens an external connection"),
    COMMENT_INJECTION("SQLI_COMMENT_TRUNCATION", ThreatClass.SQL_INJECTION, 0.80,
            "A quote followed by a comment marker truncates the rest of the query"),

    // NOSQL_INJECTION
    NOSQL_OPERATOR("NOSQL_OPERATOR_INJECTION", ThreatClass.NOSQL_INJECTION, 0.85,
            "A NoSQL query operator such as $ne, $gt, $regex or $where appears in the input"),
    NOSQL_JAVASCRIPT("NOSQL_JAVASCRIPT_INJECTION", ThreatClass.NOSQL_INJECTION, 0.85,
            "Server-side JavaScript or a collection command is embedded in the query"),

    // ABNORMAL_QUERY
    DESTRUCTIVE_OPERATION("ABNORMAL_DESTRUCTIVE_OPERATION", ThreatClass.ABNORMAL_QUERY, 0.75,
            "A destructive DROP or TRUNCATE operation"),
    MASS_MODIFICATION("ABNORMAL_MASS_MODIFICATION", ThreatClass.ABNORMAL_QUERY, 0.70,
            "An UPDATE or DELETE without a WHERE clause affects every row"),
    CREDENTIAL_ACCESS("ABNORMAL_CREDENTIAL_ACCESS", ThreatClass.ABNORMAL_QUERY, 0.85,
            "The query reads password or credential catalogs"),
    SYSTEM_CATALOG_ACCESS("ABNORMAL_SYSTEM_CATALOG", ThreatClass.ABNORMAL_QUERY, 0.65,
            "The query inspects system catalogs, which is typical of reconnaissance"),
    ROLE_MISMATCH("ABNORMAL_ROLE_MISMATCH", ThreatClass.ABNORMAL_QUERY, 0.80,
            "A read-only role attempted a write or schema-changing operation"),
    COMPLEX_QUERY("ABNORMAL_COMPLEX_QUERY", ThreatClass.ABNORMAL_QUERY, 0.60,
            "The query is unusually long or has an unusual number of OR conditions or joins"),
    BULK_READ("ABNORMAL_BULK_READ", ThreatClass.ABNORMAL_QUERY, 0.55,
            "An unfiltered SELECT * could export an entire table");

    private final String ruleId;
    private final ThreatClass threatClass;
    private final double confidence;
    private final String description;

    ThreatIndicator(String ruleId, ThreatClass threatClass, double confidence, String description) {
        this.ruleId = ruleId;
        this.threatClass = threatClass;
        this.confidence = confidence;
        this.description = description;
    }

    public String ruleId() {
        return ruleId;
    }

    public ThreatClass threatClass() {
        return threatClass;
    }

    public double confidence() {
        return confidence;
    }

    public String description() {
        return description;
    }

    /** Parses a connector-reported indicator code; unknown codes are ignored. */
    public static Optional<ThreatIndicator> fromCode(String code) {
        if (code == null) {
            return Optional.empty();
        }
        String normalized = code.strip().toUpperCase();
        return Arrays.stream(values()).filter(item -> item.name().equals(normalized)).findFirst();
    }
}
