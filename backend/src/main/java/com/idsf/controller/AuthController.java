package com.idsf.controller;

import com.idsf.dto.LoginRequest;
import com.idsf.dto.LoginResponse;
import com.idsf.entity.AppUser;
import com.idsf.repository.UserRepository;
import com.idsf.security.ClientIpResolver;
import com.idsf.security.JwtService;
import com.idsf.security.SessionCookieService;
import com.idsf.security.TotpService;
import com.idsf.service.AuditService;
import com.idsf.service.PortalIpSecurityService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import jakarta.servlet.http.HttpServletResponse;
import java.time.Instant;
import java.util.Map;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.core.Authentication;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final AuditService auditService;
    private final SessionCookieService sessionCookies;
    private final TotpService totpService;
    private final JdbcTemplate jdbc;
    private final ObjectProvider<PortalIpSecurityService> portalIpSecurity;
    private final ClientIpResolver clientIpResolver;

    public AuthController(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            JwtService jwtService,
            AuditService auditService,
            SessionCookieService sessionCookies,
            TotpService totpService,
            JdbcTemplate jdbc,
            ObjectProvider<PortalIpSecurityService> portalIpSecurity,
            ClientIpResolver clientIpResolver) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.auditService = auditService;
        this.sessionCookies = sessionCookies;
        this.totpService = totpService;
        this.jdbc = jdbc;
        this.portalIpSecurity = portalIpSecurity;
        this.clientIpResolver = clientIpResolver;
    }

    @PostMapping("/login")
    public LoginResponse login(
            @Valid @RequestBody LoginRequest request,
            HttpServletRequest httpRequest,
            HttpServletResponse response) {
        String clientIp = clientIpResolver.resolveClientIp(httpRequest);
        String ipJson = "{\"clientIp\":\"" + escapeJson(clientIp) + "\"}";
        AppUser user = userRepository.findByUsername(request.username()).orElse(null);
        if (user == null || !user.isEnabled() || !passwordEncoder.matches(request.password(), user.getPasswordHash())) {
            auditService.record(request.username(), "LOGIN_FAILED", "auth", request.username(), ipJson);
            portalIpSecurity.ifAvailable(service -> service.recordFailedAttempt(request.username(), clientIp, "Invalid credentials"));
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid credentials");
        }
        if (user.isMfaEnabled()) {
            Long acceptedStep = totpService.matchingStep(
                    totpService.decryptSecret(user.getMfaSecretEncrypted()),
                    request.mfaCode(),
                    Instant.now(),
                    user.getMfaLastUsedStep());
            if (acceptedStep == null) {
                auditService.record(request.username(), "LOGIN_FAILED", "auth", request.username(), ipJson);
                portalIpSecurity.ifAvailable(service -> service.recordFailedAttempt(request.username(), clientIp, "Invalid MFA code"));
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid credentials");
            }
            user.setMfaLastUsedStep(acceptedStep);
            userRepository.save(user);
        }
        boolean setupRequired = mfaSetupRequired(user.getUsername(), user.isMfaEnabled());
        sessionCookies.issue(response, jwtService.issue(user.getId(), user.getUsername(), user.getRole()));
        auditService.record(user.getUsername(), "LOGIN_SUCCESS", "auth", user.getId().toString(), ipJson);
        portalIpSecurity.ifAvailable(service -> service.recordLoginSuccess(user.getUsername(), clientIp));
        return new LoginResponse(user.getUsername(), user.getRole().name(), setupRequired);
    }

    @GetMapping("/session")
    public LoginResponse session(Authentication authentication) {
        AppUser user = userRepository.findByUsername(authentication.getName())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Session is invalid"));
        return new LoginResponse(
                user.getUsername(), user.getRole().name(), mfaSetupRequired(user.getUsername(), user.isMfaEnabled()));
    }

    @PostMapping("/logout")
    public ResponseEntity<Map<String, String>> logout(HttpServletResponse response) {
        sessionCookies.clear(response);
        return ResponseEntity.ok(Map.of("status", "signed_out"));
    }

    @PostMapping("/mfa/enroll")
    public Map<String, String> enrollMfa(
            Authentication authentication, @Valid @RequestBody MfaEnrollmentRequest request) {
        AppUser user = requireUser(authentication.getName());
        requirePassword(user, request.password());
        if (user.isMfaEnabled()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "MFA is already enabled");
        }
        String secret = totpService.generateSecret();
        user.setMfaSecretEncrypted(totpService.encryptSecret(secret));
        user.setMfaLastUsedStep(null);
        userRepository.save(user);
        return Map.of("secret", secret, "provisioningUri", totpService.provisioningUri(user.getUsername(), secret));
    }

    @PostMapping("/mfa/confirm")
    public Map<String, Boolean> confirmMfa(
            Authentication authentication, @Valid @RequestBody MfaConfirmationRequest request) {
        AppUser user = requireUser(authentication.getName());
        if (user.isMfaEnabled() || user.getMfaSecretEncrypted() == null) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Start MFA enrollment before confirming it");
        }
        Long acceptedStep = totpService.matchingStep(
                totpService.decryptSecret(user.getMfaSecretEncrypted()), request.code(), Instant.now(), null);
        if (acceptedStep == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Authenticator code is invalid or expired");
        }
        user.setMfaEnabled(true);
        user.setMfaLastUsedStep(acceptedStep);
        userRepository.save(user);
        jdbc.update(
                """
                INSERT INTO tenant_audit_logs
                    (organization_id, actor_id, actor_username, action, resource_type, resource_id)
                SELECT m.organization_id, u.id, u.username, 'MFA_ENABLED', 'user', u.id::text
                FROM users u
                JOIN organization_memberships m ON m.user_id = u.id
                WHERE u.id = ?
                """,
                user.getId());
        auditService.record(user.getUsername(), "MFA_ENABLED", "auth", user.getId().toString(), "{}");
        return Map.of("mfaEnabled", true);
    }

    private AppUser requireUser(String username) {
        return userRepository.findByUsername(username)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Session is invalid"));
    }

    private void requirePassword(AppUser user, String password) {
        if (!passwordEncoder.matches(password, user.getPasswordHash())) {
            auditService.record(user.getUsername(), "MFA_ENROLLMENT_FAILED", "auth", user.getId().toString(), "{}");
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Password confirmation failed");
        }
    }

    private boolean mfaSetupRequired(String username, boolean enabled) {
        if (enabled) {
            return false;
        }
        Boolean required = jdbc.queryForObject(
                """
                SELECT EXISTS (
                    SELECT 1 FROM organization_memberships
                    WHERE user_id = (SELECT id FROM users WHERE username = ?)
                      AND role IN ('OWNER', 'ADMIN')
                )
                """,
                Boolean.class,
                username);
        return Boolean.TRUE.equals(required);
    }

    private static String escapeJson(String value) {
        return value == null ? "" : value.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    public record MfaEnrollmentRequest(@NotBlank @Size(max = 256) String password) {}

    public record MfaConfirmationRequest(@NotBlank @Pattern(regexp = "\\d{6}") String code) {}
}
