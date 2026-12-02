package com.idsf.controller;

import com.idsf.dto.EventDetailDto;
import com.idsf.dto.EventSummaryDto;
import com.idsf.service.AuditService;
import com.idsf.service.EventQueryService;
import com.idsf.service.TenantAccessService;
import java.util.List;
import java.util.UUID;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/events")
public class EventController {

    private final EventQueryService eventQueryService;
    private final AuditService auditService;
    private final TenantAccessService tenantAccess;

    public EventController(
            EventQueryService eventQueryService, AuditService auditService, TenantAccessService tenantAccess) {
        this.eventQueryService = eventQueryService;
        this.auditService = auditService;
        this.tenantAccess = tenantAccess;
    }

    @GetMapping
    public List<EventSummaryDto> list(
            @RequestHeader("X-Organization-ID") UUID organizationId, Authentication authentication) {
        tenantAccess.requireRole(organizationId, authentication.getName(), "OWNER", "ADMIN", "ANALYST", "AUDITOR");
        return eventQueryService.listEvents(organizationId);
    }

    @GetMapping("/{id}")
    public EventDetailDto detail(
            @PathVariable UUID id,
            @RequestHeader("X-Organization-ID") UUID organizationId,
            Authentication authentication) {
        tenantAccess.requireRole(organizationId, authentication.getName(), "OWNER", "ADMIN", "ANALYST", "AUDITOR");
        EventDetailDto detail = eventQueryService.getEvent(id, organizationId);
        auditService.recordTenant(
                organizationId,
                authentication.getName(),
                "VIEW_EVENT",
                "monitored_events",
                id.toString(),
                "{\"queryExecution\":\"disabled\"}");
        return detail;
    }
}
