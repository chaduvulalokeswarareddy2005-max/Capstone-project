package com.idsf.controller;

import com.idsf.service.AutoResponseService;
import com.idsf.service.TenantAccessService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import java.util.Map;
import java.util.UUID;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/organizations/{organizationId}/response-policy")
public class ResponsePolicyController {

    private final AutoResponseService autoResponse;
    private final TenantAccessService tenantAccess;

    public ResponsePolicyController(AutoResponseService autoResponse, TenantAccessService tenantAccess) {
        this.autoResponse = autoResponse;
        this.tenantAccess = tenantAccess;
    }

    @GetMapping
    public Map<String, Object> getPolicy(@PathVariable UUID organizationId, Authentication authentication) {
        tenantAccess.requireRole(organizationId, authentication.getName(), "OWNER", "ADMIN", "ANALYST", "AUDITOR");
        return autoResponse.getPolicyAndActions(organizationId);
    }

    @PutMapping
    public Map<String, Object> updatePolicy(
            @PathVariable UUID organizationId,
            Authentication authentication,
            @Valid @RequestBody ResponsePolicyRequest request) {
        tenantAccess.requireRole(organizationId, authentication.getName(), "OWNER", "ADMIN");
        AutoResponseService.PolicyUpdate update = new AutoResponseService.PolicyUpdate(
                Boolean.TRUE.equals(request.autoResponseEnabled()),
                Boolean.TRUE.equals(request.autoBlockSqlInjection()),
                Boolean.TRUE.equals(request.autoBlockNosqlInjection()),
                Boolean.TRUE.equals(request.autoRollbackPrivilegeAbuse()),
                Boolean.TRUE.equals(request.autoBlockAbnormalHigh()),
                request.queryRepeatThreshold(),
                request.userRepeatThreshold(),
                request.ipRepeatThreshold(),
                request.windowMinutes());
        return autoResponse.updatePolicy(organizationId, update, authentication.getName());
    }

    public record ResponsePolicyRequest(
            @NotNull Boolean autoResponseEnabled,
            @NotNull Boolean autoBlockSqlInjection,
            @NotNull Boolean autoBlockNosqlInjection,
            @NotNull Boolean autoRollbackPrivilegeAbuse,
            @NotNull Boolean autoBlockAbnormalHigh,
            @NotNull @Min(1) @Max(20) Integer queryRepeatThreshold,
            @NotNull @Min(1) @Max(50) Integer userRepeatThreshold,
            @NotNull @Min(1) @Max(50) Integer ipRepeatThreshold,
            @NotNull @Min(1) @Max(1440) Integer windowMinutes) {}
}
