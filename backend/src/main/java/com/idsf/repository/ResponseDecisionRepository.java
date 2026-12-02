package com.idsf.repository;

import com.idsf.entity.RecommendedAction;
import com.idsf.entity.ResponseDecision;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ResponseDecisionRepository extends JpaRepository<ResponseDecision, UUID> {
    Optional<ResponseDecision> findFirstByEventIdOrderByCreatedAtDesc(UUID eventId);

    List<ResponseDecision> findByRecommendedActionNotOrderByCreatedAtDesc(RecommendedAction action);
}
