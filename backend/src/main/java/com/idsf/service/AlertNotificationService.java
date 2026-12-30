package com.idsf.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.idsf.entity.EvidenceSufficiency;
import com.idsf.entity.RiskBand;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.ConnectionCallback;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Schedules and dispatches alert notifications based on risk severity:
 * HIGH/CRITICAL -> immediate; MEDIUM -> delayed (default 5 minutes).
 * Supports Outlook/SMTP email (mandatory in org alert config) and optional SMS/WhatsApp via Twilio.
 */
@Service
public class AlertNotificationService {

    private static final Logger logger = LoggerFactory.getLogger(AlertNotificationService.class);

    private final JdbcTemplate jdbc;
    private final ObjectProvider<JavaMailSender> mailSenderProvider;
    private final ObjectProvider<BlockedEntityService> blocklistProvider;
    private final ObjectMapper objectMapper;
    private final boolean mailEnabled;
    private final String mailFrom;
    private final String mailerUrl;
    private final String mailerSharedToken;
    private final String twilioAccountSid;
    private final String twilioAuthToken;
    private final String twilioSmsFrom;
    private final String twilioWhatsappFrom;
    private final int cooldownMinutes;
    private final HttpClient httpClient;

    public AlertNotificationService(
            JdbcTemplate jdbc,
            ObjectProvider<JavaMailSender> mailSenderProvider,
            ObjectProvider<BlockedEntityService> blocklistProvider,
            ObjectProvider<ObjectMapper> objectMapperProvider,
            boolean mailEnabled,
            String mailFrom,
            String mailerUrl,
            String mailerSharedToken,
            String twilioAccountSid,
            String twilioAuthToken,
            String twilioSmsFrom,
            String twilioWhatsappFrom) {
        this(
                jdbc,
                mailSenderProvider,
                blocklistProvider,
                objectMapperProvider,
                mailEnabled,
                mailFrom,
                mailerUrl,
                mailerSharedToken,
                twilioAccountSid,
                twilioAuthToken,
                twilioSmsFrom,
                twilioWhatsappFrom,
                5);
    }

    @Autowired
    public AlertNotificationService(
            JdbcTemplate jdbc,
            ObjectProvider<JavaMailSender> mailSenderProvider,
            ObjectProvider<BlockedEntityService> blocklistProvider,
            ObjectProvider<ObjectMapper> objectMapperProvider,
            @Value("${IDSF_ALERT_MAIL_ENABLED:false}") boolean mailEnabled,
            @Value("${IDSF_ALERT_MAIL_FROM:${SMTP_FROM:${SPRING_MAIL_USERNAME:}}}") String mailFrom,
            @Value("${IDSF_MAILER_URL:}") String mailerUrl,
            @Value("${IDSF_MAILER_SHARED_TOKEN:}") String mailerSharedToken,
            @Value("${IDSF_ALERT_TWILIO_ACCOUNT_SID:}") String twilioAccountSid,
            @Value("${IDSF_ALERT_TWILIO_AUTH_TOKEN:}") String twilioAuthToken,
            @Value("${IDSF_ALERT_TWILIO_SMS_FROM:}") String twilioSmsFrom,
            @Value("${IDSF_ALERT_TWILIO_WHATSAPP_FROM:}") String twilioWhatsappFrom,
            @Value("${IDSF_ALERT_COOLDOWN_MINUTES:5}") int cooldownMinutes) {
        this.jdbc = jdbc;
        this.mailSenderProvider = mailSenderProvider;
        this.blocklistProvider = blocklistProvider;
        this.objectMapper = objectMapperProvider.getIfAvailable(ObjectMapper::new);
        this.mailEnabled = mailEnabled;
        this.mailFrom = mailFrom == null ? "" : mailFrom.strip();
        this.mailerUrl = mailerUrl == null ? "" : mailerUrl.strip().replaceAll("/+$", "");
        this.mailerSharedToken = mailerSharedToken == null ? "" : mailerSharedToken.strip();
        this.twilioAccountSid = twilioAccountSid == null ? "" : twilioAccountSid.strip();
        this.twilioAuthToken = twilioAuthToken == null ? "" : twilioAuthToken.strip();
        this.twilioSmsFrom = twilioSmsFrom == null ? "" : twilioSmsFrom.strip();
        this.twilioWhatsappFrom = twilioWhatsappFrom == null ? "" : twilioWhatsappFrom.strip();
        this.cooldownMinutes = Math.max(0, cooldownMinutes);
        this.httpClient = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    }

    public void onEventEvaluated(
            UUID organizationId,
            UUID eventId,
            String dbUser,
            String sourceDatabase,
            String assetName,
            String operationType,
            DeterministicEventEvaluator.Evaluation evaluation) {
        onEventEvaluated(
                organizationId,
                eventId,
                dbUser,
                dbUser,
                null,
                sourceDatabase,
                assetName,
                operationType,
                null,
                null,
                evaluation);
    }

    public void onEventEvaluated(
            UUID organizationId,
            UUID eventId,
            String dbUser,
            String dbRole,
            String clientAddr,
            String sourceDatabase,
            String assetName,
            String operationType,
            String normalizedQueryMetadata,
            String rationale,
            DeterministicEventEvaluator.Evaluation evaluation) {
        onEventEvaluated(
                organizationId,
                eventId,
                dbUser,
                dbRole,
                clientAddr,
                sourceDatabase,
                assetName,
                operationType,
                normalizedQueryMetadata,
                rationale,
                evaluation,
                null);
    }

    public void onEventEvaluated(
            UUID organizationId,
            UUID eventId,
            String dbUser,
            String dbRole,
            String clientAddr,
            String sourceDatabase,
            String assetName,
            String operationType,
            String normalizedQueryMetadata,
            String rationale,
            DeterministicEventEvaluator.Evaluation evaluation,
            AutoResponseService.ResponseOutcome outcome) {
        if (organizationId == null || eventId == null || evaluation == null) {
            return;
        }
        boolean autoExecuted = outcome != null && outcome.executed();
        if (!autoExecuted && evaluation.evidenceSufficiency() != EvidenceSufficiency.SUPPORTED_RULE_MATCH) {
            return;
        }
        if (!autoExecuted
                && evaluation.riskBand() != RiskBand.CRITICAL
                && evaluation.riskBand() != RiskBand.HIGH
                && evaluation.riskBand() != RiskBand.MEDIUM) {
            return;
        }

        List<Map<String, Object>> settingsRows = jdbc.queryForList(
                """
                SELECT alert_email, mobile_number, email_enabled, sms_enabled, whatsapp_enabled, medium_delay_minutes
                FROM organization_alert_settings
                WHERE organization_id = ?
                """,
                organizationId);
        if (settingsRows.isEmpty()) {
            return;
        }
        Map<String, Object> settings = settingsRows.getFirst();
        boolean immediate = autoExecuted
                || evaluation.riskBand() == RiskBand.CRITICAL
                || evaluation.riskBand() == RiskBand.HIGH;
        int delayMinutes = settings.get("medium_delay_minutes") == null
                ? 5
                : ((Number) settings.get("medium_delay_minutes")).intValue();
        Instant now = Instant.now();
        Instant scheduledFor = immediate ? now : now.plus(delayMinutes, ChronoUnit.MINUTES);
        String dispatchMode = immediate ? "IMMEDIATE" : "DELAYED";

        BlockedEntityService blocklist = blocklistProvider.getIfAvailable();
        boolean blocked = (outcome != null && (outcome.alreadyBlocked() || !outcome.autoBlockedTargets().isEmpty()))
                || (blocklist != null && blocklist.isBlocked(
                        blocklist.activeBlockKeys(organizationId),
                        dbUser,
                        clientAddr,
                        normalizedQueryMetadata));
        String actionName = outcome != null
                ? outcome.actionTaken().name()
                : evaluation.recommendedAction().name();
        String responseTaken;
        if (outcome != null && outcome.executed()) {
            if (!outcome.autoBlockedTargets().isEmpty()) {
                responseTaken = actionName + " (Applied in IDSF; Auto-blocked: "
                        + String.join(", ", outcome.autoBlockedTargets()) + ")";
            } else if (outcome.alreadyBlocked()) {
                responseTaken = actionName + " (Applied in IDSF; Active block rule matched)";
            } else {
                responseTaken = actionName + " (Applied in IDSF)";
            }
        } else if (blocked) {
            responseTaken = "BLOCKED_ON_ORG_BLOCKLIST (" + actionName + ")";
        } else {
            responseTaken = actionName;
        }
        String querySnippet = normalizedQueryMetadata == null || normalizedQueryMetadata.isBlank()
                ? "(query metadata unavailable)"
                : truncate(normalizedQueryMetadata.strip(), 260);
        String ipDisplay = clientAddr == null || clientAddr.isBlank() ? "N/A" : clientAddr.strip();

        String subject = "[IDSF " + evaluation.riskBand().name() + "] "
                + evaluation.threatClass().name()
                + " by " + safe(dbUser)
                + " on " + safe(sourceDatabase) + "/" + safe(assetName);
        String summary = String.format(
                """
                IDSF Security Alert (%s)

                What happened: User "%s" (role: %s, IP: %s) triggered %s on %s / %s (%s).
                Risk: %s (score: %.2f / 1.00) | Rule: %s
                Query (masked): %s
                Response taken: %s
                Details: %s
                """,
                evaluation.riskBand().name(),
                safe(dbUser),
                safe(dbRole),
                ipDisplay,
                evaluation.threatClass().name(),
                safe(sourceDatabase),
                safe(assetName),
                safe(operationType),
                evaluation.riskBand().name(),
                evaluation.riskScore(),
                safe(evaluation.ruleId()),
                querySnippet,
                responseTaken,
                truncate(evaluation.explanation(), 220));

        List<ChannelTarget> targets = enabledTargets(settings);
        if (targets.isEmpty()) {
            return;
        }
        boolean postgres = isPostgresql();
        boolean hasCooldownCols = hasCooldownColumns();
        String key = cooldownKey(organizationId, dbUser, ipDisplay, normalizedQueryMetadata);
        boolean dispatchTriggered = false;
        for (ChannelTarget target : targets) {
            if ("EMAIL".equals(target.channel()) && cooldownMinutes > 0 && hasCooldownCols) {
                if (isEmailInCooldown(organizationId, key, now)) {
                    insertSuppressedNotification(
                            postgres,
                            organizationId,
                            eventId,
                            evaluation.threatClass().name(),
                            evaluation.riskBand().name(),
                            BigDecimal.valueOf(evaluation.riskScore()).setScale(5, RoundingMode.HALF_UP),
                            target.recipient(),
                            dispatchMode,
                            scheduledFor,
                            subject,
                            summary,
                            key);
                    continue;
                }
                int suppressedCount = countSuppressedSinceLastSent(organizationId, key);
                String emailSummary = suppressedCount > 0
                        ? summary + "\n" + suppressedCount + " similar alerts suppressed during the previous "
                                + cooldownMinutes + "-minute cooldown."
                        : summary;
                insertPendingNotification(
                        postgres,
                        organizationId,
                        eventId,
                        evaluation.threatClass().name(),
                        evaluation.riskBand().name(),
                        BigDecimal.valueOf(evaluation.riskScore()).setScale(5, RoundingMode.HALF_UP),
                        target.channel(),
                        target.recipient(),
                        dispatchMode,
                        scheduledFor,
                        subject,
                        emailSummary,
                        key,
                        suppressedCount);
                dispatchTriggered = true;
                continue;
            }
            insertPendingNotification(
                    postgres,
                    organizationId,
                    eventId,
                    evaluation.threatClass().name(),
                    evaluation.riskBand().name(),
                    BigDecimal.valueOf(evaluation.riskScore()).setScale(5, RoundingMode.HALF_UP),
                    target.channel(),
                    target.recipient(),
                    dispatchMode,
                    scheduledFor,
                    subject,
                    summary,
                    null,
                    0);
            dispatchTriggered = true;
        }
        if (immediate && dispatchTriggered) {
            dispatchDueNotifications();
        }
    }

    @Transactional
    public void sendPortalIpBlockAlert(
            UUID organizationId, String clientIp, String attemptedUsername, int attempts, int windowMinutes) {
        sendPortalIpBlockAlert(organizationId, clientIp, attemptedUsername, attempts, windowMinutes, null);
    }

    @Transactional
    public void sendPortalIpBlockAlert(
            UUID organizationId,
            String clientIp,
            String attemptedUsername,
            int attempts,
            int windowMinutes,
            Instant expiresAt) {
        if (organizationId == null || clientIp == null || clientIp.isBlank()) {
            return;
        }
        List<Map<String, Object>> settingsRows = jdbc.queryForList(
                """
                SELECT alert_email, mobile_number, email_enabled, sms_enabled, whatsapp_enabled
                FROM organization_alert_settings
                WHERE organization_id = ?
                """,
                organizationId);
        if (settingsRows.isEmpty()) {
            return;
        }
        List<ChannelTarget> targets = enabledTargets(settingsRows.getFirst());
        if (targets.isEmpty()) {
            return;
        }
        String expiryNote = expiresAt == null ? "until an administrator unblocks it" : "until " + expiresAt + " (or until unblocked)";
        String subject = "[IDSF HIGH] IP Temporarily Blocked after Repeated Login Failures (" + safe(clientIp) + ")";
        String summary = String.format(
                """
                IDSF Security Alert (HIGH)

                What happened: Source IP %s failed authentication %d times in %d minutes (last username: "%s").
                Risk: HIGH (score: 0.72 / 1.00) | Rule: REPEATED_AUTH_FAILURE
                Response taken: IP_BLOCKED (Applied in IDSF; Auto-blocked IP %s %s)
                Details: Subsequent portal authentication attempts from %s are rejected (HTTP 403) %s.
                """,
                safe(clientIp),
                attempts,
                windowMinutes,
                safe(attemptedUsername),
                safe(clientIp),
                expiryNote,
                safe(clientIp),
                expiryNote);
        Instant now = Instant.now();
        for (ChannelTarget target : targets) {
            UUID id = UUID.randomUUID();
            jdbc.update(
                    """
                    INSERT INTO alert_notifications (
                        id, organization_id, event_id, threat_class, risk_band, risk_score,
                        channel, recipient, dispatch_mode, status, scheduled_for, subject, summary, created_at
                    )
                    VALUES (?, ?, NULL, 'AUTH_BRUTE_FORCE', 'HIGH', 0.72000, ?, ?, 'IMMEDIATE', 'PENDING', ?, ?, ?, ?)
                    """,
                    id,
                    organizationId,
                    target.channel(),
                    target.recipient(),
                    Timestamp.from(now),
                    subject,
                    summary,
                    Timestamp.from(now));
        }
        dispatchDueNotifications();
    }

    @Transactional
    public List<Map<String, Object>> sendTestAlert(UUID organizationId, String actorUsername) {
        return sendTestAlert(organizationId, actorUsername, "SQL_INJECTION");
    }

    @Transactional
    public List<Map<String, Object>> sendTestAlert(UUID organizationId, String actorUsername, String templateKey) {
        List<Map<String, Object>> settingsRows = jdbc.queryForList(
                """
                SELECT alert_email, mobile_number, email_enabled, sms_enabled, whatsapp_enabled
                FROM organization_alert_settings
                WHERE organization_id = ?
                """,
                organizationId);
        if (settingsRows.isEmpty()) {
            throw new IllegalStateException("Save alert notification settings with an email address first.");
        }
        List<ChannelTarget> targets = enabledTargets(settingsRows.getFirst());
        if (targets.isEmpty()) {
            throw new IllegalStateException("No active alert channel or recipient configured.");
        }
        TestTemplate template = resolveTestTemplate(templateKey, actorUsername);
        Instant now = Instant.now();
        List<UUID> createdIds = new ArrayList<>();
        for (ChannelTarget target : targets) {
            UUID id = UUID.randomUUID();
            jdbc.update(
                    """
                    INSERT INTO alert_notifications (
                        id, organization_id, event_id, threat_class, risk_band, risk_score,
                        channel, recipient, dispatch_mode, status, scheduled_for, subject, summary, created_at
                    )
                    VALUES (?, ?, NULL, ?, ?, ?, ?, ?, 'IMMEDIATE', 'PENDING', ?, ?, ?, ?)
                    """,
                    id,
                    organizationId,
                    template.threatClass(),
                    template.riskBand(),
                    template.riskScore(),
                    target.channel(),
                    target.recipient(),
                    Timestamp.from(now),
                    template.subject(),
                    template.summary(),
                    Timestamp.from(now));
            createdIds.add(id);
        }
        dispatchDueNotifications();
        return listNotifications(organizationId, 20).stream()
                .filter(row -> createdIds.contains(UUID.fromString(String.valueOf(row.get("id")))))
                .toList();
    }

    private static TestTemplate resolveTestTemplate(String templateKey, String actorUsername) {
        String key = templateKey == null ? "SQL_INJECTION" : templateKey.strip().toUpperCase();
        String triggeredBy = safe(actorUsername);
        return switch (key) {
            case "NOSQL_INJECTION" -> new TestTemplate(
                    "NOSQL_INJECTION",
                    "CRITICAL",
                    new BigDecimal("0.76000"),
                    "[IDSF TEST][CRITICAL] NOSQL_INJECTION by app_user on shopdb/sessions",
                    """
                    IDSF Security Test Alert (CRITICAL)

                    What happened: User "app_user" (role: app_user, IP: 10.0.0.5) triggered NOSQL_INJECTION on shopdb / sessions (SELECT).
                    Risk: CRITICAL (score: 0.76 / 1.00) | Rule: NOSQL_JAVASCRIPT_INJECTION
                    Query (masked): SELECT * FROM sessions WHERE data @> ?
                    Response taken: ALERT_ADMINISTRATOR
                    Details: Test alert triggered by %s. Server-side JavaScript or NoSQL operator detected in input.
                    """.formatted(triggeredBy));
            case "PRIVILEGE_ABUSE" -> new TestTemplate(
                    "PRIVILEGE_ABUSE",
                    "CRITICAL",
                    new BigDecimal("0.76000"),
                    "[IDSF TEST][CRITICAL] PRIVILEGE_ABUSE by app_user on shopdb/accounts",
                    """
                    IDSF Security Test Alert (CRITICAL)

                    What happened: User "app_user" (role: app_user, IP: 10.0.0.5) triggered PRIVILEGE_ABUSE on shopdb / accounts (GRANT).
                    Risk: CRITICAL (score: 0.76 / 1.00) | Rule: PRIVILEGE_ROLE_CHANGE
                    Query (masked): GRANT SELECT ON TABLE accounts TO intern_user
                    Response taken: ROLL_BACK_TRANSACTION
                    Details: Test alert triggered by %s. Unauthorized or unexpected privilege change detected.
                    """.formatted(triggeredBy));
            case "ABNORMAL_QUERY" -> new TestTemplate(
                    "ABNORMAL_QUERY",
                    "HIGH",
                    new BigDecimal("0.71000"),
                    "[IDSF TEST][HIGH] ABNORMAL_QUERY by dba_admin on shopdb/staging_import",
                    """
                    IDSF Security Test Alert (HIGH)

                    What happened: User "dba_admin" (role: dba_admin, IP: 10.0.0.5) triggered ABNORMAL_QUERY on shopdb / staging_import (TRUNCATE).
                    Risk: HIGH (score: 0.71 / 1.00) | Rule: ABNORMAL_DESTRUCTIVE_OPERATION
                    Query (masked): TRUNCATE TABLE staging_import
                    Response taken: ALERT_ADMINISTRATOR
                    Details: Test alert triggered by %s. Destructive DROP or TRUNCATE operation detected.
                    """.formatted(triggeredBy));
            default -> new TestTemplate(
                    "SQL_INJECTION",
                    "CRITICAL",
                    new BigDecimal("0.78000"),
                    "[IDSF TEST][CRITICAL] SQL_INJECTION by app_user on shopdb/users",
                    """
                    IDSF Security Test Alert (CRITICAL)

                    What happened: User "app_user" (role: app_user, IP: 10.0.0.5) triggered SQL_INJECTION on shopdb / users (SELECT).
                    Risk: CRITICAL (score: 0.78 / 1.00) | Rule: SQLI_TAUTOLOGY
                    Query (masked): SELECT * FROM users WHERE username = ? OR ?=?
                    Response taken: BLOCK_QUERY
                    Details: Test alert triggered by %s. Always-true tautology condition alters query logic.
                    """.formatted(triggeredBy));
        };
    }

    @Scheduled(fixedDelay = 15000)
    public void dispatchDueNotifications() {
        List<Map<String, Object>> due = jdbc.queryForList(
                """
                SELECT id, organization_id, event_id, threat_class, risk_band, risk_score,
                       channel, recipient, dispatch_mode, subject, summary
                FROM alert_notifications
                WHERE status = 'PENDING' AND scheduled_for <= ?
                ORDER BY scheduled_for ASC
                LIMIT 50
                """,
                Timestamp.from(Instant.now()));
        for (Map<String, Object> row : due) {
            UUID id = (UUID) row.get("id");
            UUID organizationId = (UUID) row.get("organization_id");
            String channel = String.valueOf(row.get("channel"));
            String recipient = String.valueOf(row.get("recipient"));
            String subject = String.valueOf(row.get("subject"));
            String summary = String.valueOf(row.get("summary"));
            String dispatchMode = String.valueOf(row.get("dispatch_mode"));
            String threatClass = String.valueOf(row.get("threat_class"));
            String riskBand = String.valueOf(row.get("risk_band"));

            DeliveryOutcome outcome = switch (channel) {
                case "EMAIL" -> deliverEmail(recipient, subject, summary);
                case "SMS" -> deliverTwilio(recipient, subject + " — " + summary, false);
                case "WHATSAPP" -> deliverTwilio(recipient, subject + " — " + summary, true);
                default -> new DeliveryOutcome("FAILED", "Unsupported channel: " + channel);
            };
            jdbc.update(
                    """
                    UPDATE alert_notifications
                    SET status = ?, sent_at = ?, error_message = ?
                    WHERE id = ?
                    """,
                    outcome.status(),
                    Timestamp.from(Instant.now()),
                    outcome.note(),
                    id);
            recordDispatchAudit(organizationId, id, channel, recipient, dispatchMode, outcome.status(), threatClass, riskBand);
        }
    }

    public List<Map<String, Object>> listNotifications(UUID organizationId, int limit) {
        int clamped = Math.max(1, Math.min(limit, 200));
        boolean hasCooldown = hasCooldownColumns();
        String extraCols = hasCooldown ? ", suppressed_count AS \"suppressedCount\"" : "";
        List<Map<String, Object>> rows = jdbc.queryForList(
                """
                SELECT id, event_id AS "eventId", threat_class AS "threatClass", risk_band AS "riskBand",
                       risk_score AS "riskScore", channel AS "channel", recipient AS "recipient",
                       dispatch_mode AS "dispatchMode", status AS "status",
                       scheduled_for AS "scheduledFor", sent_at AS "sentAt",
                       subject AS "subject", summary AS "summary",
                       error_message AS "errorMessage", created_at AS "createdAt"%s
                FROM alert_notifications
                WHERE organization_id = ?
                ORDER BY created_at DESC
                LIMIT ?
                """.formatted(extraCols),
                organizationId,
                clamped);
        List<Map<String, Object>> normalized = new ArrayList<>();
        for (Map<String, Object> row : rows) {
            Map<String, Object> copy = new LinkedHashMap<>(row);
            copy.put("id", String.valueOf(row.get("id")));
            copy.put("eventId", row.get("eventId") == null ? null : String.valueOf(row.get("eventId")));
            if (!hasCooldown) {
                copy.put("suppressedCount", 0);
            }
            normalized.add(copy);
        }
        return normalized;
    }

    public Map<String, Object> providerStatus() {
        boolean mailerConfigured = !mailerUrl.isBlank() && isNodeMailerConfigured();
        boolean smtpReady = mailEnabled
                && (mailerConfigured || (mailSenderProvider.getIfAvailable() != null && !mailFrom.isBlank()));
        boolean smsReady = !twilioAccountSid.isBlank() && !twilioAuthToken.isBlank() && !twilioSmsFrom.isBlank();
        boolean whatsappReady = !twilioAccountSid.isBlank() && !twilioAuthToken.isBlank() && !twilioWhatsappFrom.isBlank();
        return Map.of(
                "emailLive", smtpReady,
                "smsLive", smsReady,
                "whatsappLive", whatsappReady);
    }

    private boolean isNodeMailerConfigured() {
        try {
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(mailerUrl + "/health"))
                    .timeout(Duration.ofSeconds(2))
                    .GET()
                    .build();
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            return response.statusCode() == 200
                    && Boolean.TRUE.equals(objectMapper.readTree(response.body()).path("configured").asBoolean(false));
        } catch (Exception ignored) {
            return false;
        }
    }

    private DeliveryOutcome deliverEmail(String recipient, String subject, String body) {
        if (!mailEnabled) {
            logger.info("Simulated EMAIL alert to={} subject={}", recipient, subject);
            return new DeliveryOutcome(
                    "SIMULATED",
                    "Email sending disabled in .env (IDSF_ALERT_MAIL_ENABLED=false); recorded in delivery log.");
        }
        String fullText = body + "\n\n--\nIDSF Security Monitoring";
        if (!mailerUrl.isBlank()) {
            return deliverViaNodeMailer(recipient, subject, fullText);
        }
        JavaMailSender sender = mailSenderProvider.getIfAvailable();
        if (sender == null || mailFrom.isBlank()) {
            logger.info("Simulated EMAIL alert to={} subject={}", recipient, subject);
            return new DeliveryOutcome(
                    "SIMULATED",
                    "SMTP / Nodemailer not configured in .env; recorded in delivery log.");
        }
        try {
            SimpleMailMessage message = new SimpleMailMessage();
            message.setFrom(mailFrom);
            message.setTo(recipient);
            message.setSubject(subject);
            message.setText(fullText);
            sender.send(message);
            return new DeliveryOutcome("SENT", null);
        } catch (Exception error) {
            logger.warn("Email alert delivery failed for {}: {}", recipient, error.getMessage());
            return new DeliveryOutcome("FAILED", truncate(error.getMessage(), 450));
        }
    }

    private DeliveryOutcome deliverViaNodeMailer(String recipient, String subject, String text) {
        try {
            String json = objectMapper.writeValueAsString(Map.of(
                    "to", recipient,
                    "subject", subject,
                    "text", text));
            HttpRequest.Builder builder = HttpRequest.newBuilder()
                    .uri(URI.create(mailerUrl + "/send"))
                    .header("Content-Type", "application/json")
                    .timeout(Duration.ofSeconds(15))
                    .POST(HttpRequest.BodyPublishers.ofString(json));
            if (!mailerSharedToken.isBlank()) {
                builder.header("X-Mailer-Token", mailerSharedToken);
            }
            HttpResponse<String> response = httpClient.send(builder.build(), HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() >= 200 && response.statusCode() < 300) {
                return new DeliveryOutcome("SENT", "Delivered via Nodemailer");
            }
            String err = objectMapper.readTree(response.body()).path("error").asText("Mailer HTTP " + response.statusCode());
            return new DeliveryOutcome("FAILED", truncate(err, 450));
        } catch (Exception error) {
            logger.warn("Nodemailer delivery failed for {}: {}", recipient, error.getMessage());
            return new DeliveryOutcome("FAILED", truncate(error.getMessage(), 450));
        }
    }

    private DeliveryOutcome deliverTwilio(String recipient, String body, boolean whatsapp) {
        String fromNumber = whatsapp ? twilioWhatsappFrom : twilioSmsFrom;
        if (twilioAccountSid.isBlank() || twilioAuthToken.isBlank() || fromNumber.isBlank()) {
            logger.info("Simulated {} alert to={} body={}", whatsapp ? "WHATSAPP" : "SMS", recipient, body);
            return new DeliveryOutcome(
                    "SIMULATED",
                    "Twilio credentials not configured in .env; recorded in delivery log.");
        }
        try {
            String formattedTo = whatsapp && !recipient.startsWith("whatsapp:") ? "whatsapp:" + recipient : recipient;
            String formattedFrom = whatsapp && !fromNumber.startsWith("whatsapp:") ? "whatsapp:" + fromNumber : fromNumber;
            String payload = "To=" + url(formattedTo) + "&From=" + url(formattedFrom) + "&Body=" + url(body);
            String auth = Base64.getEncoder()
                    .encodeToString((twilioAccountSid + ":" + twilioAuthToken).getBytes(StandardCharsets.UTF_8));
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create("https://api.twilio.com/2010-04-01/Accounts/" + twilioAccountSid + "/Messages.json"))
                    .header("Authorization", "Basic " + auth)
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .timeout(Duration.ofSeconds(10))
                    .POST(HttpRequest.BodyPublishers.ofString(payload))
                    .build();
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() >= 200 && response.statusCode() < 300) {
                return new DeliveryOutcome("SENT", null);
            }
            return new DeliveryOutcome("FAILED", "Twilio HTTP " + response.statusCode());
        } catch (Exception error) {
            logger.warn("Twilio delivery failed for {}: {}", recipient, error.getMessage());
            return new DeliveryOutcome("FAILED", truncate(error.getMessage(), 450));
        }
    }

    private boolean isEmailInCooldown(UUID organizationId, String cooldownKey, Instant now) {
        Instant cutoff = now.minus(cooldownMinutes, ChronoUnit.MINUTES);
        Integer count = jdbc.queryForObject(
                """
                SELECT COUNT(*)
                FROM alert_notifications
                WHERE organization_id = ?
                  AND cooldown_key = ?
                  AND channel = 'EMAIL'
                  AND status IN ('PENDING', 'SENT', 'SIMULATED')
                  AND created_at >= ?
                """,
                Integer.class,
                organizationId,
                cooldownKey,
                Timestamp.from(cutoff));
        return count != null && count > 0;
    }

    private int countSuppressedSinceLastSent(UUID organizationId, String cooldownKey) {
        List<Timestamp> lastSentRows = jdbc.query(
                """
                SELECT MAX(created_at) AS latest
                FROM alert_notifications
                WHERE organization_id = ?
                  AND cooldown_key = ?
                  AND channel = 'EMAIL'
                  AND status IN ('SENT', 'SIMULATED')
                """,
                (rs, rowNum) -> rs.getTimestamp("latest"),
                organizationId,
                cooldownKey);
        Timestamp lastSent = lastSentRows.isEmpty() || lastSentRows.getFirst() == null
                ? Timestamp.from(Instant.EPOCH)
                : lastSentRows.getFirst();
        Integer suppressed = jdbc.queryForObject(
                """
                SELECT COUNT(*)
                FROM alert_notifications
                WHERE organization_id = ?
                  AND cooldown_key = ?
                  AND channel = 'EMAIL'
                  AND status = 'SUPPRESSED'
                  AND created_at >= ?
                """,
                Integer.class,
                organizationId,
                cooldownKey,
                lastSent);
        return suppressed == null ? 0 : suppressed;
    }

    private void insertSuppressedNotification(
            boolean postgres,
            UUID organizationId,
            UUID eventId,
            String threatClass,
            String riskBand,
            BigDecimal riskScore,
            String recipient,
            String dispatchMode,
            Instant scheduledFor,
            String subject,
            String summary,
            String cooldownKey) {
        UUID id = UUID.randomUUID();
        String note = "Suppressed by " + cooldownMinutes + "m email cooldown";
        String baseSql = """
                INSERT INTO alert_notifications (
                    id, organization_id, event_id, threat_class, risk_band, risk_score,
                    channel, recipient, dispatch_mode, status, scheduled_for, subject, summary,
                    error_message, cooldown_key, suppressed_count, created_at
                )
                SELECT ?, ?, ?, ?, ?, ?, 'EMAIL', ?, ?, 'SUPPRESSED', ?, ?, ?, ?, ?, 0, ?
                WHERE NOT EXISTS (
                    SELECT 1 FROM alert_notifications WHERE event_id = ? AND channel = 'EMAIL'
                )
                """;
        String sql = postgres ? baseSql + " ON CONFLICT (event_id, channel) DO NOTHING" : baseSql;
        jdbc.update(
                sql,
                id,
                organizationId,
                eventId,
                threatClass,
                riskBand,
                riskScore,
                recipient,
                dispatchMode,
                Timestamp.from(scheduledFor),
                truncate(subject, 250),
                truncate(summary, 950),
                truncate(note, 450),
                cooldownKey,
                Timestamp.from(Instant.now()),
                eventId);
    }

    private void insertPendingNotification(
            boolean postgres,
            UUID organizationId,
            UUID eventId,
            String threatClass,
            String riskBand,
            BigDecimal riskScore,
            String channel,
            String recipient,
            String dispatchMode,
            Instant scheduledFor,
            String subject,
            String summary,
            String cooldownKey,
            int suppressedCount) {
        UUID id = UUID.randomUUID();
        if (hasCooldownColumns()) {
            String baseSql = """
                    INSERT INTO alert_notifications (
                        id, organization_id, event_id, threat_class, risk_band, risk_score,
                        channel, recipient, dispatch_mode, status, scheduled_for, subject, summary,
                        cooldown_key, suppressed_count, created_at
                    )
                    SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?, ?, ?, ?, ?
                    WHERE NOT EXISTS (
                        SELECT 1 FROM alert_notifications WHERE event_id = ? AND channel = ?
                    )
                    """;
            String sql = postgres ? baseSql + " ON CONFLICT (event_id, channel) DO NOTHING" : baseSql;
            jdbc.update(
                    sql,
                    id,
                    organizationId,
                    eventId,
                    threatClass,
                    riskBand,
                    riskScore,
                    channel,
                    recipient,
                    dispatchMode,
                    Timestamp.from(scheduledFor),
                    truncate(subject, 250),
                    truncate(summary, 950),
                    cooldownKey,
                    suppressedCount,
                    Timestamp.from(Instant.now()),
                    eventId,
                    channel);
            return;
        }
        String baseSql = """
                INSERT INTO alert_notifications (
                    id, organization_id, event_id, threat_class, risk_band, risk_score,
                    channel, recipient, dispatch_mode, status, scheduled_for, subject, summary, created_at
                )
                SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?, ?, ?
                WHERE NOT EXISTS (
                    SELECT 1 FROM alert_notifications WHERE event_id = ? AND channel = ?
                )
                """;
        String sql = postgres ? baseSql + " ON CONFLICT (event_id, channel) DO NOTHING" : baseSql;
        jdbc.update(
                sql,
                id,
                organizationId,
                eventId,
                threatClass,
                riskBand,
                riskScore,
                channel,
                recipient,
                dispatchMode,
                Timestamp.from(scheduledFor),
                truncate(subject, 250),
                truncate(summary, 950),
                Timestamp.from(Instant.now()),
                eventId,
                channel);
    }

    private boolean hasCooldownColumns() {
        return Boolean.TRUE.equals(jdbc.execute((ConnectionCallback<Boolean>) connection -> {
            var meta = connection.getMetaData();
            try (var rs = meta.getColumns(connection.getCatalog(), null, "alert_notifications", "cooldown_key")) {
                if (rs.next()) {
                    return true;
                }
            }
            try (var rs = meta.getColumns(connection.getCatalog(), null, "ALERT_NOTIFICATIONS", "COOLDOWN_KEY")) {
                return rs.next();
            }
        }));
    }

    private static String cooldownKey(
            UUID organizationId, String dbUser, String clientAddr, String normalizedQuery) {
        String user = dbUser == null ? "" : dbUser.strip().toLowerCase(Locale.ROOT);
        String ip = clientAddr == null ? "" : clientAddr.strip().toLowerCase(Locale.ROOT);
        String query = BlockedEntityService.normalizeTargetValue("QUERY", normalizedQuery).toLowerCase(Locale.ROOT);
        String raw = organizationId + "|" + user + "|" + ip + "|" + query;
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(raw.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }

    private void recordDispatchAudit(
            UUID organizationId,
            UUID notificationId,
            String channel,
            String recipient,
            String dispatchMode,
            String status,
            String threatClass,
            String riskBand) {
        String details = String.format(
                "{\"channel\":\"%s\",\"recipient\":\"%s\",\"dispatchMode\":\"%s\",\"status\":\"%s\",\"threatClass\":\"%s\",\"riskBand\":\"%s\"}",
                escapeJson(channel),
                escapeJson(recipient),
                escapeJson(dispatchMode),
                escapeJson(status),
                escapeJson(threatClass),
                escapeJson(riskBand));
        String detailsExpr = isPostgresql() ? "?::jsonb" : "?";
        jdbc.update(
                """
                INSERT INTO tenant_audit_logs
                    (organization_id, actor_username, action, resource_type, resource_id, details)
                VALUES (?, 'idsf-alert-dispatcher', 'ALERT_NOTIFICATION_DISPATCHED', 'alert_notification', ?, %s)
                """.formatted(detailsExpr),
                organizationId,
                notificationId.toString(),
                details);
    }

    private List<ChannelTarget> enabledTargets(Map<String, Object> settings) {
        List<ChannelTarget> targets = new ArrayList<>();
        String email = settings.get("alert_email") == null ? "" : String.valueOf(settings.get("alert_email")).strip();
        String mobile = settings.get("mobile_number") == null ? "" : String.valueOf(settings.get("mobile_number")).strip();
        if (Boolean.TRUE.equals(settings.get("email_enabled")) && !email.isBlank()) {
            targets.add(new ChannelTarget("EMAIL", email));
        }
        if (Boolean.TRUE.equals(settings.get("sms_enabled")) && !mobile.isBlank()) {
            targets.add(new ChannelTarget("SMS", mobile));
        }
        if (Boolean.TRUE.equals(settings.get("whatsapp_enabled")) && !mobile.isBlank()) {
            targets.add(new ChannelTarget("WHATSAPP", mobile));
        }
        return targets;
    }

    private boolean isPostgresql() {
        return Boolean.TRUE.equals(jdbc.execute((ConnectionCallback<Boolean>) connection ->
                "PostgreSQL".equalsIgnoreCase(connection.getMetaData().getDatabaseProductName())));
    }

    private static String url(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private static String safe(String value) {
        return value == null || value.isBlank() ? "UNKNOWN" : value.strip();
    }

    private static String truncate(String value, int max) {
        if (value == null) {
            return null;
        }
        return value.length() <= max ? value : value.substring(0, max);
    }

    private static String escapeJson(String value) {
        return value == null ? "" : value.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private record ChannelTarget(String channel, String recipient) {}

    private record DeliveryOutcome(String status, String note) {}

    private record TestTemplate(
            String threatClass, String riskBand, BigDecimal riskScore, String subject, String summary) {}
}
