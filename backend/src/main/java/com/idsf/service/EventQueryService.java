package com.idsf.service;

import com.idsf.dto.EventDetailDto;
import com.idsf.dto.EventSummaryDto;
import com.idsf.entity.DetectionResult;
import com.idsf.entity.EvidenceSufficiency;
import com.idsf.entity.MonitoredEvent;
import com.idsf.entity.ResponseDecision;
import com.idsf.entity.RiskAssessment;
import com.idsf.entity.ThreatClass;
import com.idsf.repository.DetectionResultRepository;
import com.idsf.repository.MonitoredEventRepository;
import com.idsf.repository.ResponseDecisionRepository;
import com.idsf.repository.RiskAssessmentRepository;
import java.math.BigDecimal;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

@Service
public class EventQueryService {
    private static final int MAX_EVENTS = 500;


    private final MonitoredEventRepository events;
    private final DetectionResultRepository detections;
    private final RiskAssessmentRepository risks;
    private final ResponseDecisionRepository decisions;
    private final ObjectProvider<BlockedEntityService> blocklist;

    public EventQueryService(
            MonitoredEventRepository events,
            DetectionResultRepository detections,
            RiskAssessmentRepository risks,
            ResponseDecisionRepository decisions,
            ObjectProvider<BlockedEntityService> blocklist) {
        this.events = events;
        this.detections = detections;
        this.risks = risks;
        this.decisions = decisions;
        this.blocklist = blocklist;
    }

    public List<EventSummaryDto> listEvents(UUID organizationId) {
        Set<String> blockedKeys = activeBlocks(organizationId);
        return events.findAllByOrganizationId(organizationId, PageRequest.of(0, MAX_EVENTS, Sort.by(Sort.Direction.DESC, "eventTime"))).stream()
                .map(event -> toSummary(event, blockedKeys))
                .toList();
    }

    public List<EventSummaryDto> listAlerts(UUID organizationId) {
        Set<String> blockedKeys = activeBlocks(organizationId);
        return events.findAllByOrganizationId(organizationId, PageRequest.of(0, MAX_EVENTS, Sort.by(Sort.Direction.DESC, "eventTime"))).stream()
                .map(event -> toSummary(event, blockedKeys))
                .filter(item -> item.evidenceSufficiency() == EvidenceSufficiency.SUPPORTED_RULE_MATCH)
                .sorted(Comparator
                        .comparingInt((EventSummaryDto item) -> threatPriority(item.threatClass()))
                        .thenComparing(
                                (EventSummaryDto item) -> item.riskScore() == null ? BigDecimal.ZERO : item.riskScore(),
                                Comparator.reverseOrder())
                        .thenComparing(EventSummaryDto::eventTime, Comparator.reverseOrder()))
                .toList();
    }

    public EventDetailDto getEvent(UUID id, UUID organizationId) {
        MonitoredEvent event = events.findByIdAndOrganizationId(id, organizationId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Event not found"));
        DetectionResult detection = detections.findFirstByEventIdOrderByCreatedAtDesc(id).orElse(null);
        RiskAssessment risk = risks.findFirstByEventIdOrderByCreatedAtDesc(id).orElse(null);
        ResponseDecision decision = decisions.findFirstByEventIdOrderByCreatedAtDesc(id).orElse(null);
        boolean blocked = isBlocked(activeBlocks(organizationId), event);
        return EventDetailDto.from(event, detection, risk, decision, blocked);
    }

    private EventSummaryDto toSummary(MonitoredEvent event, Set<String> blockedKeys) {
        DetectionResult detection = detections.findFirstByEventIdOrderByCreatedAtDesc(event.getId()).orElse(null);
        RiskAssessment risk = risks.findFirstByEventIdOrderByCreatedAtDesc(event.getId()).orElse(null);
        ResponseDecision decision = decisions.findFirstByEventIdOrderByCreatedAtDesc(event.getId()).orElse(null);
        return EventSummaryDto.from(event, detection, risk, decision, isBlocked(blockedKeys, event));
    }

    private Set<String> activeBlocks(UUID organizationId) {
        BlockedEntityService service = blocklist.getIfAvailable();
        return service == null ? Set.of() : service.activeBlockKeys(organizationId);
    }

    private boolean isBlocked(Set<String> blockedKeys, MonitoredEvent event) {
        BlockedEntityService service = blocklist.getIfAvailable();
        return service != null && service.isBlocked(
                blockedKeys,
                event.getDbUser(),
                event.getClientAddr(),
                event.getNormalizedQueryMetadata());
    }

    private static int threatPriority(String threatClass) {
        if (threatClass == null) {
            return 4;
        }
        try {
            return DeterministicEventEvaluator.classPriority(ThreatClass.valueOf(threatClass));
        } catch (IllegalArgumentException error) {
            return 4;
        }
    }
}
