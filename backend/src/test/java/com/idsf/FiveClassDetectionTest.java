package com.idsf;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.idsf.entity.EvidenceSufficiency;
import com.idsf.entity.ThreatClass;
import com.idsf.service.DeterministicEventEvaluator;
import com.idsf.service.ThreatIndicator;
import java.math.BigDecimal;
import java.util.Set;
import org.junit.jupiter.api.Test;

class FiveClassDetectionTest {

    private final DeterministicEventEvaluator evaluator = new DeterministicEventEvaluator();

    private ThreatClass classify(String role, String operation, String metadata, ThreatIndicator... reported) {
        return evaluator.evaluate(role, operation, "TABLE", metadata, new BigDecimal("0.5"), Set.of(reported)).threatClass();
    }

    @Test
    void benignQueriesAreNotFlagged() {
        assertEquals(ThreatClass.BENIGN, classify("app_user", "SELECT", "SELECT name FROM users WHERE id = ?"));
        assertEquals(ThreatClass.BENIGN, classify("app_user", "INSERT", "INSERT INTO orders (a, b) VALUES (?, ?)"));
        assertEquals(ThreatClass.BENIGN, classify("app_user", "UPDATE", "UPDATE orders SET status = ? WHERE id = ?"));
        assertEquals(ThreatClass.BENIGN, classify("app_user", "SELECT", "SELECT * FROM orders WHERE id = $1"));
        assertEquals(ThreatClass.BENIGN, classify("app_user", "SELECT", "SELECT a.id FROM a JOIN b ON a.id = b.a_id WHERE a.x = ? OR a.y = ?"));
    }

    @Test
    void sqlInjectionIsDetectedFromQueryStructure() {
        assertEquals(ThreatClass.SQL_INJECTION, classify("app_user", "SELECT", "SELECT * FROM users WHERE id = ? OR ? = ?"));
        assertEquals(ThreatClass.SQL_INJECTION, classify("app_user", "SELECT", "SELECT id FROM users WHERE id = ? UNION SELECT password FROM admin"));
        assertEquals(ThreatClass.SQL_INJECTION, classify("app_user", "SELECT", "SELECT 1; DROP TABLE users"));
        assertEquals(ThreatClass.SQL_INJECTION, classify("app_user", "SELECT", "SELECT * FROM t WHERE id = ? AND pg_sleep(?) IS NULL"));
        assertEquals(ThreatClass.SQL_INJECTION, classify("app_user", "COPY", "COPY t FROM PROGRAM ?"));
        assertEquals(ThreatClass.SQL_INJECTION, classify("app_user", "SELECT", "SELECT * FROM t WHERE a = ?", ThreatIndicator.COMMENT_INJECTION));
    }

    @Test
    void noSqlInjectionIsDetectedFromConnectorIndicators() {
        assertEquals(ThreatClass.NOSQL_INJECTION,
                classify("app_user", "SELECT", "SELECT * FROM docs WHERE data @> ?", ThreatIndicator.NOSQL_OPERATOR));
        assertEquals(ThreatClass.NOSQL_INJECTION,
                classify("app_user", "SELECT", "SELECT * FROM docs WHERE data @> ?", ThreatIndicator.NOSQL_JAVASCRIPT));
    }

    @Test
    void abnormalQueriesAreDetected() {
        assertEquals(ThreatClass.ABNORMAL_QUERY, classify("dba_admin", "DROP", "DROP TABLE users"));
        assertEquals(ThreatClass.ABNORMAL_QUERY, classify("app_user", "DELETE", "DELETE FROM orders"));
        assertEquals(ThreatClass.ABNORMAL_QUERY, classify("app_user", "SELECT", "SELECT usename, passwd FROM pg_shadow"));
        assertEquals(ThreatClass.ABNORMAL_QUERY, classify("app_user", "SELECT", "SELECT table_name FROM information_schema.tables"));
        assertEquals(ThreatClass.ABNORMAL_QUERY, classify("reporting_ro", "INSERT", "INSERT INTO audit (a) VALUES (?)"));
        assertEquals(ThreatClass.ABNORMAL_QUERY, classify("app_user", "SELECT", "SELECT * FROM customers"));
    }

    @Test
    void privilegeAbuseIsDetected() {
        assertEquals(ThreatClass.PRIVILEGE_ABUSE, classify("app_user", "GRANT", "GRANT SELECT ON TABLE accounts TO bob"));
        assertEquals(ThreatClass.PRIVILEGE_ABUSE, classify("app_user", "REVOKE", "REVOKE ALL ON accounts FROM bob"));
        assertEquals(ThreatClass.PRIVILEGE_ABUSE, classify("app_user", "ALTER", "ALTER ROLE bob SUPERUSER"));
        assertEquals(ThreatClass.PRIVILEGE_ABUSE, classify("app_user", "SET", "SET ROLE postgres"));
    }

    @Test
    void nothingToEvaluateIsUnknownNotBenign() {
        var evaluation = evaluator.evaluate("x", null, null, "", null, Set.of());
        assertEquals(ThreatClass.UNKNOWN, evaluation.threatClass());
        assertEquals(EvidenceSufficiency.INSUFFICIENT, evaluation.evidenceSufficiency());
    }
}
