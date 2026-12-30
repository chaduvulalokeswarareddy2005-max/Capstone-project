package com.idsf.controller;

import com.idsf.service.BlockedEntityService;
import com.idsf.service.TenantAccessService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import java.util.Map;
import java.util.UUID;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/organizations/{organizationId}/blocklist")
public class BlocklistController {

    private final BlockedEntityService blocklist;
    private final TenantAccessService tenantAccess;

    public BlocklistController(BlockedEntityService blocklist, TenantAccessService tenantAccess) {
        this.blocklist = blocklist;
        this.tenantAccess = tenantAccess;
    }

    @GetMapping
    public Map<String, Object> list(@PathVariable UUID organizationId, Authentication authentication) {
        tenantAccess.requireRole(organizationId, authentication.getName(), "OWNER", "ADMIN", "ANALYST", "AUDITOR");
        return blocklist.list(organizationId);
    }

    @PostMapping
    public Map<String, Object> block(
            @PathVariable UUID organizationId,
            Authentication authentication,
            @Valid @RequestBody BlockRequest request) {
        tenantAccess.requireRole(organizationId, authentication.getName(), "OWNER", "ADMIN");
        return blocklist.block(
                organizationId,
                request.targetType(),
                request.targetValue(),
                request.reason(),
                authentication.getName());
    }

    @DeleteMapping("/{blockId}")
    public Map<String, Object> unblock(
            @PathVariable UUID organizationId,
            @PathVariable UUID blockId,
            Authentication authentication) {
        tenantAccess.requireRole(organizationId, authentication.getName(), "OWNER", "ADMIN");
        return blocklist.unblock(organizationId, blockId, authentication.getName());
    }

    @PostMapping("/unblock-target")
    public Map<String, Object> unblockTarget(
            @PathVariable UUID organizationId,
            Authentication authentication,
            @Valid @RequestBody UnblockTargetRequest request) {
        tenantAccess.requireRole(organizationId, authentication.getName(), "OWNER", "ADMIN");
        return blocklist.unblockTarget(
                organizationId,
                request.targetType(),
                request.targetValue(),
                authentication.getName());
    }

    public record BlockRequest(
            @NotBlank String targetType,
            @NotBlank String targetValue,
            String reason) {}

    public record UnblockTargetRequest(
            @NotBlank String targetType,
            @NotBlank String targetValue) {}
}
