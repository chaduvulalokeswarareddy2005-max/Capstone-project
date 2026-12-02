package com.idsf.controller;

import com.idsf.dto.EventSummaryDto;
import com.idsf.service.EventQueryService;
import com.idsf.service.TenantAccessService;
import java.util.List;
import java.util.UUID;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/alerts")
public class AlertController {

    private final EventQueryService eventQueryService;
    private final TenantAccessService tenantAccess;

    public AlertController(EventQueryService eventQueryService, TenantAccessService tenantAccess) {
        this.eventQueryService = eventQueryService;
        this.tenantAccess = tenantAccess;
    }

    @GetMapping
    public List<EventSummaryDto> list(
            @RequestHeader("X-Organization-ID") UUID organizationId, Authentication authentication) {
        tenantAccess.requireRole(organizationId, authentication.getName(), "OWNER", "ADMIN", "ANALYST", "AUDITOR");
        return eventQueryService.listAlerts(organizationId);
    }
}
