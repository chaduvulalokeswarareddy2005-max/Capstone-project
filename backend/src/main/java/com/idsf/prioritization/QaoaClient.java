package com.idsf.prioritization;

import com.idsf.config.IdsfProperties;
import org.springframework.stereotype.Component;

@Component
public class QaoaClient {

    private final IdsfProperties properties;

    public QaoaClient(IdsfProperties properties) {
        this.properties = properties;
    }

    public boolean isAvailable() {
        return properties.isQaoaEnabled()
                && properties.getQaoaServiceUrl() != null
                && !properties.getQaoaServiceUrl().isBlank();
    }
}
