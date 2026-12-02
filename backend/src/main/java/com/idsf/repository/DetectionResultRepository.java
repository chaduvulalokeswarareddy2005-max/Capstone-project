package com.idsf.repository;

import com.idsf.entity.DetectionResult;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface DetectionResultRepository extends JpaRepository<DetectionResult, UUID> {
    Optional<DetectionResult> findFirstByEventIdOrderByCreatedAtDesc(UUID eventId);
}
