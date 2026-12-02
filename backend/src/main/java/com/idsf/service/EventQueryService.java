package com.idsf.service;

import com.idsf.dto.EventDetailDto;
import com.idsf.dto.EventSummaryDto;
import com.idsf.entity.DetectionResult;
import com.idsf.entity.EvidenceSufficiency;
import com.idsf.entity.MonitoredEvent;
import com.idsf.entity.ResponseDecision;
import com.idsf.entity.RiskAssessment;
import com.idsf.repository.DetectionResultRepository;
import com.idsf.repository.MonitoredEventRepository;
import com.idsf.repository.ResponseDecisionRepository;
import com.idsf.repository.RiskAssessmentRepository;
import java.util.List;
import java.util.UUID;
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

    public EventQueryService(
            MonitoredEventRepository events,
            DetectionResultRepository detections,
            RiskAssessmentRepository risks,
            ResponseDecisionRepository decisions) {
        this.events = events;
        this.detections = detections;
        this.risks = risks;
        this.decisions = decisions;
    }

    public List<EventSummaryDto> listEvents(UUID organizationId) {
        return events.findAllByOrganizationId(organizationId, PageRequest.of(0, MAX_EVENTS, Sort.by(Sort.Direction.DESC, "eventTime"))).stream()
                .map(this::toSummary)
                .toList();
    }

    public List<EventSummaryDto> listAlerts(UUID organizationId) {
        return events.findAllByOrganizationId(organizationId, PageRequest.of(0, MAX_EVENTS, Sort.by(Sort.Direction.DESC, "eventTime"))).stream()
                .map(this::toSummary)
                .filter(item -> item.evidenceSufficiency() == EvidenceSufficiency.SUPPORTED_RULE_MATCH)
                .toList();
    }

    public EventDetailDto getEvent(UUID id, UUID organizationId) {
        MonitoredEvent event = events.findByIdAndOrganizationId(id, organizationId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Event not found"));
        DetectionResult detection = detections.findFirstByEventIdOrderByCreatedAtDesc(id).orElse(null);
        RiskAssessment risk = risks.findFirstByEventIdOrderByCreatedAtDesc(id).orElse(null);
        ResponseDecision decision = decisions.findFirstByEventIdOrderByCreatedAtDesc(id).orElse(null);
        return EventDetailDto.from(event, detection, risk, decision);
    }

    private EventSummaryDto toSummary(MonitoredEvent event) {
        DetectionResult detection = detections.findFirstByEventIdOrderByCreatedAtDesc(event.getId()).orElse(null);
        RiskAssessment risk = risks.findFirstByEventIdOrderByCreatedAtDesc(event.getId()).orElse(null);
        ResponseDecision decision = decisions.findFirstByEventIdOrderByCreatedAtDesc(event.getId()).orElse(null);
        return EventSummaryDto.from(event, detection, risk, decision);
    }
}
