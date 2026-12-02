package com.idsf.service;

import java.util.EnumSet;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Derives indicators from the normalized (literal-masked) query structure. Signals that masking
 * destroys (NoSQL operators, comment truncation) are reported by the connector instead.
 */
public final class QueryIndicatorDetector {

    private static final int F = Pattern.CASE_INSENSITIVE | Pattern.DOTALL;
    private static final Pattern TAUTOLOGY = Pattern.compile("\\bOR\\s+\\(?\\s*(\\?|TRUE)\\s*(=|IS)\\s*\\(?\\s*(\\?|TRUE)(?![A-Za-z0-9_])|\\bOR\\s+TRUE\\b", F);
    private static final Pattern UNION = Pattern.compile("\\bUNION\\s+(ALL\\s+)?SELECT\\b", F);
    private static final Pattern STACKED = Pattern.compile(";\\s*[A-Za-z(]", F);
    private static final Pattern STACKED_DESTRUCTIVE = Pattern.compile(
            ";\\s*(DROP|TRUNCATE|DELETE|UPDATE|INSERT|ALTER|CREATE|GRANT|REVOKE|COPY)\\b", F);
    private static final Pattern TIME_BASED = Pattern.compile("\\b(PG_SLEEP(_FOR|_UNTIL)?|WAITFOR\\s+DELAY|BENCHMARK)\\s*\\(", F);
    private static final Pattern FILE_PROGRAM = Pattern.compile(
            "\\bCOPY\\b.*\\bPROGRAM\\b|\\b(PG_READ_FILE|PG_READ_BINARY_FILE|PG_LS_DIR|PG_STAT_FILE|LO_IMPORT|LO_EXPORT|DBLINK(_EXEC|_CONNECT)?)\\s*\\(", F);
    private static final Pattern ROLE_ESCALATION = Pattern.compile(
            "\\b(ALTER|CREATE)\\s+(ROLE|USER)\\b.*\\b(SUPERUSER|CREATEROLE|CREATEDB|REPLICATION|BYPASSRLS)\\b"
                    + "|^\\s*SET\\s+(SESSION\\s+AUTHORIZATION|(LOCAL\\s+|SESSION\\s+)?ROLE)\\b"
                    + "|\\bALTER\\s+DEFAULT\\s+PRIVILEGES\\b|^\\s*ALTER\\s+SYSTEM\\b", F);
    private static final Pattern CREDENTIALS = Pattern.compile("\\b(PG_SHADOW|PG_AUTHID)\\b", F);
    private static final Pattern CATALOG = Pattern.compile(
            "\\b(INFORMATION_SCHEMA|PG_CATALOG|PG_ROLES|PG_USER|PG_DATABASE|PG_STAT_ACTIVITY|PG_TABLES|PG_PROC)\\b", F);
    private static final Pattern WHERE = Pattern.compile("\\bWHERE\\b", F);
    private static final Pattern LIMITING = Pattern.compile("\\b(WHERE|LIMIT|FETCH|GROUP\\s+BY|JOIN)\\b|\\b(COUNT|SUM|AVG|MIN|MAX)\\s*\\(", F);
    private static final Pattern SELECT_STAR = Pattern.compile("^\\s*SELECT\\s+(DISTINCT\\s+)?\\*\\s+FROM\\b", F);
    private static final Pattern OR_WORD = Pattern.compile("\\bOR\\b", F);
    private static final Pattern JOIN_WORD = Pattern.compile("\\bJOIN\\b", F);

    private static final Set<String> WRITE_OR_DDL = Set.of(
            "INSERT", "UPDATE", "DELETE", "MERGE", "TRUNCATE", "DROP", "ALTER", "CREATE");

    private QueryIndicatorDetector() {
    }

    public static boolean isReadOnlyRole(String normalizedRole) {
        return normalizedRole.endsWith("_RO") || normalizedRole.contains("READ_ONLY") || normalizedRole.contains("READER");
    }

    public static Set<ThreatIndicator> detect(String operationType, String normalizedRole, String metadata) {
        Set<ThreatIndicator> found = EnumSet.noneOf(ThreatIndicator.class);
        String operation = operationType == null ? "" : operationType.strip().toUpperCase(Locale.ROOT);
        String text = metadata == null ? "" : metadata.strip();
        if (operation.isEmpty() && text.isEmpty()) {
            return found;
        }
        String leading = text.isEmpty() ? "" : text.split("\\s+", 2)[0].toUpperCase(Locale.ROOT);
        String effective = operation.isEmpty() ? leading : operation;

        if (effective.equals("GRANT") || effective.equals("REVOKE") || leading.equals("GRANT") || leading.equals("REVOKE")) {
            found.add(ThreatIndicator.PRIVILEGE_CHANGE);
        }
        if (ROLE_ESCALATION.matcher(text).find()) {
            found.add(ThreatIndicator.ROLE_ESCALATION);
        }
        if (TAUTOLOGY.matcher(text).find()) {
            found.add(ThreatIndicator.TAUTOLOGY);
        }
        if (UNION.matcher(text).find()) {
            found.add(ThreatIndicator.UNION_SELECT);
        }
        if (STACKED_DESTRUCTIVE.matcher(text).find()) {
            found.add(ThreatIndicator.STACKED_DESTRUCTIVE);
        } else if (STACKED.matcher(text).find()) {
            found.add(ThreatIndicator.STACKED_QUERY);
        }
        if (TIME_BASED.matcher(text).find()) {
            found.add(ThreatIndicator.TIME_BASED);
        }
        if (FILE_PROGRAM.matcher(text).find()) {
            found.add(ThreatIndicator.FILE_OR_PROGRAM_ACCESS);
        }
        if (effective.equals("DROP") || effective.equals("TRUNCATE")) {
            found.add(ThreatIndicator.DESTRUCTIVE_OPERATION);
        }
        if ((effective.equals("UPDATE") || effective.equals("DELETE")) && !WHERE.matcher(text).find()) {
            found.add(ThreatIndicator.MASS_MODIFICATION);
        }
        if (CREDENTIALS.matcher(text).find()) {
            found.add(ThreatIndicator.CREDENTIAL_ACCESS);
        } else if (CATALOG.matcher(text).find()) {
            found.add(ThreatIndicator.SYSTEM_CATALOG_ACCESS);
        }
        if (isReadOnlyRole(normalizedRole) && WRITE_OR_DDL.contains(effective)) {
            found.add(ThreatIndicator.ROLE_MISMATCH);
        }
        if (text.length() > 900 || count(OR_WORD, text) >= 5 || count(JOIN_WORD, text) >= 6) {
            found.add(ThreatIndicator.COMPLEX_QUERY);
        }
        if (SELECT_STAR.matcher(text).find() && !LIMITING.matcher(text).find()) {
            found.add(ThreatIndicator.BULK_READ);
        }
        return found;
    }

    private static int count(Pattern pattern, String text) {
        var matcher = pattern.matcher(text);
        int total = 0;
        while (matcher.find()) {
            total++;
        }
        return total;
    }
}
