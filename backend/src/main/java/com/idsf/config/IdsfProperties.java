package com.idsf.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "idsf")
public class IdsfProperties {

    private boolean enforcementEnabled = false;
    private String responseMode = "RECOMMENDATION_ONLY";
    private String mlServiceUrl = "http://localhost:8000";
    private boolean qaoaEnabled = false;
    private String qaoaServiceUrl = "";
    private String queryExecution = "disabled";
    private final Jwt jwt = new Jwt();

    public boolean isEnforcementEnabled() {
        return enforcementEnabled;
    }

    public void setEnforcementEnabled(boolean enforcementEnabled) {
        this.enforcementEnabled = enforcementEnabled;
    }

    public String getResponseMode() {
        return responseMode;
    }

    public void setResponseMode(String responseMode) {
        this.responseMode = responseMode;
    }

    public String getMlServiceUrl() {
        return mlServiceUrl;
    }

    public void setMlServiceUrl(String mlServiceUrl) {
        this.mlServiceUrl = mlServiceUrl;
    }

    public boolean isQaoaEnabled() {
        return qaoaEnabled;
    }

    public void setQaoaEnabled(boolean qaoaEnabled) {
        this.qaoaEnabled = qaoaEnabled;
    }

    public String getQaoaServiceUrl() {
        return qaoaServiceUrl;
    }

    public void setQaoaServiceUrl(String qaoaServiceUrl) {
        this.qaoaServiceUrl = qaoaServiceUrl;
    }

    public String getQueryExecution() {
        return queryExecution;
    }

    public void setQueryExecution(String queryExecution) {
        this.queryExecution = queryExecution;
    }

    public Jwt getJwt() {
        return jwt;
    }

    public static class Jwt {
        private String secret = "";
        private long expirationMs = 28_800_000L;

        public String getSecret() {
            return secret;
        }

        public void setSecret(String secret) {
            this.secret = secret;
        }

        public long getExpirationMs() {
            return expirationMs;
        }

        public void setExpirationMs(long expirationMs) {
            this.expirationMs = expirationMs;
        }
    }
}
