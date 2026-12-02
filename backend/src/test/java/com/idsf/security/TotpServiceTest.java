package com.idsf.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import org.junit.jupiter.api.Test;

class TotpServiceTest {

    private final TotpService service = new TotpService("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");

    @Test
    void matchesRfc6238Sha1SixDigitVector() {
        String secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

        assertThat(service.codeAtStep(secret, 1)).isEqualTo("287082");
        assertThat(service.matchingStep(secret, "287082", Instant.ofEpochSecond(30), null)).isEqualTo(1L);
    }

    @Test
    void encryptsAndDecryptsProvisioningSecret() {
        String secret = service.generateSecret();

        assertThat(service.decryptSecret(service.encryptSecret(secret))).isEqualTo(secret);
    }
}
