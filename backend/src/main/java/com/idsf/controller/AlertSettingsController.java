package com.idsf.controller;

import com.idsf.service.AlertNotificationService;
import com.idsf.service.TenantAccessService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.ConnectionCallback;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.Authentication;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/organizations/{organizationId}")
public class AlertSettingsController {

    private final JdbcTemplate jdbc;
    private final TenantAccessService tenantAccess;
    private final AlertNotificationService notifications;

    public AlertSettingsController(
            JdbcTemplate jdbc,
            TenantAccessService tenantAccess,
            AlertNotificationService notifications) {
        this.jdbc = jdbc;
        this.tenantAccess = tenantAccess;
        this.notifications = notifications;
    }

    @GetMapping("/alert-settings")
    public Map<String, Object> getSettings(@PathVariable UUID organizationId, Authentication authentication) {
        tenantAccess.requireRole(organizationId, authentication.getName(), "OWNER", "ADMIN", "ANALYST", "AUDITOR");
        List<Map<String, Object>> rows = jdbc.queryForList(
                """
                SELECT alert_email AS "alertEmail", mobile_number AS "mobileNumber",
                       email_enabled AS "emailEnabled", sms_enabled AS "smsEnabled",
                       whatsapp_enabled AS "whatsappEnabled", medium_delay_minutes AS "mediumDelayMinutes",
                       updated_by AS "updatedBy", updated_at AS "updatedAt"
                FROM organization_alert_settings
                WHERE organization_id = ?
                """,
                organizationId);
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("organizationId", organizationId.toString());
        response.put("providers", notifications.providerStatus());
        if (rows.isEmpty()) {
            response.put("configured", false);
            response.put("alertEmail", "");
            response.put("mobileNumber", "");
            response.put("emailEnabled", true);
            response.put("smsEnabled", false);
            response.put("whatsappEnabled", false);
            response.put("mediumDelayMinutes", 5);
            response.put("updatedBy", null);
            response.put("updatedAt", null);
            return response;
        }
        Map<String, Object> row = rows.getFirst();
        response.put("configured", true);
        response.put("alertEmail", row.get("alertEmail"));
        response.put("mobileNumber", row.get("mobileNumber") == null ? "" : row.get("mobileNumber"));
        response.put("emailEnabled", Boolean.TRUE.equals(row.get("emailEnabled")));
        response.put("smsEnabled", Boolean.TRUE.equals(row.get("smsEnabled")));
        response.put("whatsappEnabled", Boolean.TRUE.equals(row.get("whatsappEnabled")));
        response.put("mediumDelayMinutes", ((Number) row.get("mediumDelayMinutes")).intValue());
        response.put("updatedBy", row.get("updatedBy"));
        response.put("updatedAt", row.get("updatedAt"));
        return response;
    }

    @PutMapping("/alert-settings")
    @Transactional
    public Map<String, Object> updateSettings(
            @PathVariable UUID organizationId,
            Authentication authentication,
            @Valid @RequestBody AlertSettingsRequest request) {
        tenantAccess.requireRole(organizationId, authentication.getName(), "OWNER", "ADMIN");
        String email = request.alertEmail().strip();
        String mobile = request.mobileNumber() == null ? "" : request.mobileNumber().strip();
        if ((request.smsEnabled() || request.whatsappEnabled()) && mobile.isBlank()) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "Mobile number is required when SMS or WhatsApp alerts are enabled");
        }
        int delayMinutes = request.mediumDelayMinutes() == null ? 5 : request.mediumDelayMinutes();
        boolean emailEnabled = request.emailEnabled() == null || request.emailEnabled();
        if (!emailEnabled) {
            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "Email alerting is mandatory and cannot be disabled");
        }
        Instant now = Instant.now();
        int updated = jdbc.update(
                """
                UPDATE organization_alert_settings
                SET alert_email = ?, mobile_number = ?, email_enabled = TRUE,
                    sms_enabled = ?, whatsapp_enabled = ?, medium_delay_minutes = ?,
                    updated_by = ?, updated_at = ?
                WHERE organization_id = ?
                """,
                email,
                mobile.isBlank() ? null : mobile,
                request.smsEnabled(),
                request.whatsappEnabled(),
                delayMinutes,
                authentication.getName(),
                Timestamp.from(now),
                organizationId);
        if (updated == 0) {
            jdbc.update(
                    """
                    INSERT INTO organization_alert_settings (
                        organization_id, alert_email, mobile_number, email_enabled,
                        sms_enabled, whatsapp_enabled, medium_delay_minutes, updated_by, updated_at
                    )
                    VALUES (?, ?, ?, TRUE, ?, ?, ?, ?, ?)
                    """,
                    organizationId,
                    email,
                    mobile.isBlank() ? null : mobile,
                    request.smsEnabled(),
                    request.whatsappEnabled(),
                    delayMinutes,
                    authentication.getName(),
                    Timestamp.from(now));
        }
        insertAudit(
                organizationId,
                authentication.getName(),
                "ALERT_SETTINGS_UPDATED",
                String.format(
                        "{\"emailEnabled\":true,\"smsEnabled\":%s,\"whatsappEnabled\":%s,\"mediumDelayMinutes\":%d}",
                        request.smsEnabled(),
                        request.whatsappEnabled(),
                        delayMinutes));
        return getSettings(organizationId, authentication);
    }

    @GetMapping("/alert-notifications")
    public List<Map<String, Object>> listNotifications(
            @PathVariable UUID organizationId,
            @RequestParam(defaultValue = "50") int limit,
            Authentication authentication) {
        tenantAccess.requireRole(organizationId, authentication.getName(), "OWNER", "ADMIN", "ANALYST", "AUDITOR");
        return notifications.listNotifications(organizationId, limit);
    }

    @PostMapping("/alert-settings/test")
    public List<Map<String, Object>> sendTestAlert(
            @PathVariable UUID organizationId,
            Authentication authentication,
            @RequestBody(required = false) TestAlertRequest request) {
        tenantAccess.requireRole(organizationId, authentication.getName(), "OWNER", "ADMIN");
        String template = request == null ? "SQL_INJECTION" : request.template();
        try {
            return notifications.sendTestAlert(organizationId, authentication.getName(), template);
        } catch (IllegalStateException error) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, error.getMessage());
        }
    }

    private void insertAudit(UUID organizationId, String username, String action, String details) {
        UUID actorId = jdbc.query(
                "SELECT id FROM users WHERE username = ? AND enabled = TRUE",
                result -> result.next() ? result.getObject(1, UUID.class) : null,
                username);
        boolean postgres = Boolean.TRUE.equals(jdbc.execute((ConnectionCallback<Boolean>) connection ->
                "PostgreSQL".equalsIgnoreCase(connection.getMetaData().getDatabaseProductName())));
        String detailsExpr = postgres ? "?::jsonb" : "?";
        jdbc.update(
                """
                INSERT INTO tenant_audit_logs
                    (organization_id, actor_id, actor_username, action, resource_type, resource_id, details)
                VALUES (?, ?, ?, ?, 'alert_settings', ?, %s)
                """.formatted(detailsExpr),
                organizationId,
                actorId,
                username,
                action,
                organizationId.toString(),
                details);
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    @ResponseStatus(HttpStatus.BAD_REQUEST)
    public Map<String, String> handleValidation(MethodArgumentNotValidException error) {
        String message = error.getBindingResult().getFieldErrors().stream()
                .map(fieldError -> fieldError.getDefaultMessage())
                .filter(text -> text != null && !text.isBlank())
                .findFirst()
                .orElse("Invalid alert settings");
        return Map.of("message", message);
    }

    public record TestAlertRequest(String template) {}

    public record AlertSettingsRequest(
            @NotBlank(message = "Email address is mandatory")
            @Email(message = "Enter a valid email address")
            String alertEmail,
            @Pattern(regexp = "^$|^\\+?[0-9\\s-]{7,20}$", message = "Enter a valid mobile number (e.g. +919876543210)")
            String mobileNumber,
            Boolean emailEnabled,
            boolean smsEnabled,
            boolean whatsappEnabled,
            @Min(1) @Max(60) Integer mediumDelayMinutes) {}
}
