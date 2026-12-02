package com.idsf.repository;

import com.idsf.entity.RiskAssessment;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface RiskAssessmentRepository extends JpaRepository<RiskAssessment, UUID> {
    Optional<RiskAssessment> findFirstByEventIdOrderByCreatedAtDesc(UUID eventId);
}
