package com.idsf.repository;

import com.idsf.entity.MonitoredEvent;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

public interface MonitoredEventRepository extends JpaRepository<MonitoredEvent, UUID> {
    List<MonitoredEvent> findAllByOrganizationId(UUID organizationId, Pageable pageable);
    Optional<MonitoredEvent> findByIdAndOrganizationId(UUID id, UUID organizationId);
}
