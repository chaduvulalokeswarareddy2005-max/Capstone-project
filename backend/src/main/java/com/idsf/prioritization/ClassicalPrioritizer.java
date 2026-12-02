package com.idsf.prioritization;

import java.util.Comparator;
import java.util.List;

/**
 * QUBO-compatible classical fallback: sort concurrent threats by risk, then recency.
 * Does not claim quantum advantage.
 */
public final class ClassicalPrioritizer {

    public record ThreatJob(String eventId, double riskScore, long eventEpochMs) {
    }

    public List<ThreatJob> prioritize(List<ThreatJob> jobs) {
        return jobs.stream()
                .sorted(Comparator.comparingDouble(ThreatJob::riskScore)
                        .reversed()
                        .thenComparing(Comparator.comparingLong(ThreatJob::eventEpochMs).reversed()))
                .toList();
    }
}
