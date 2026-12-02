package com.idsf.controller;

import com.idsf.config.IdsfProperties;
import com.idsf.config.ScoringConstants;
import com.idsf.entity.SystemSettings;
import com.idsf.prioritization.QaoaClient;
import com.idsf.repository.SystemSettingsRepository;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class HealthController {

    private final IdsfProperties properties;
    private final SystemSettingsRepository settingsRepository;
    private final QaoaClient qaoaClient;

    public HealthController(
            IdsfProperties properties, SystemSettingsRepository settingsRepository, QaoaClient qaoaClient) {
        this.properties = properties;
        this.settingsRepository = settingsRepository;
        this.qaoaClient = qaoaClient;
    }

    @GetMapping("/api/health")
    public Map<String, Object> health() {
        SystemSettings settings = settingsRepository.findById((short) 1).orElse(null);
        boolean enforcement = settings != null && settings.isEnforcementEnabled();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", "UP");
        body.put("service", "idsf-backend");
        body.put("enforcementEnabled", enforcement);
        body.put("responseMode", settings == null ? properties.getResponseMode() : settings.getResponseMode().name());
        body.put("queryExecution", "disabled");
        body.put("detectionMode", "DETERMINISTIC_RULES");
        body.put("modelInferenceEnabled", false);
        body.put("riskScoreScale", "0-1");
        body.put("qaoaAvailable", qaoaClient.isAvailable());
        body.put("quantumAdvantageClaimed", false);
        body.put("detectionWeights", Map.of("rules", ScoringConstants.RULE_WEIGHT, "anomalyModel", ScoringConstants.ANOMALY_WEIGHT));
        body.put(
                "riskWeights",
                Map.of(
                        "role",
                        ScoringConstants.ROLE_WEIGHT,
                        "ruleConfidence",
                        ScoringConstants.RISK_ANOMALY_WEIGHT,
                        "assetSensitivity",
                        ScoringConstants.ASSET_WEIGHT,
                        "impact",
                        ScoringConstants.IMPACT_WEIGHT));
        return body;
    }
}
