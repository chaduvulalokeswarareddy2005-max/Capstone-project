package com.idsf;

import static org.assertj.core.api.Assertions.assertThat;

import com.idsf.security.ClientIpResolver;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

class ClientIpResolverTest {

    @Test
    void ignoresForwardedHeadersWhenNoTrustedProxiesConfigured() {
        ClientIpResolver resolver = new ClientIpResolver("");
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("198.51.100.10");
        request.addHeader("X-Forwarded-For", "203.0.113.9");
        request.addHeader("X-Real-IP", "203.0.113.10");

        assertThat(resolver.resolveClientIp(request)).isEqualTo("198.51.100.10");
    }

    @Test
    void usesRightMostUntrustedIpWhenDirectPeerIsTrustedProxy() {
        ClientIpResolver resolver = new ClientIpResolver("172.18.0.0/16,10.0.0.1");
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("172.18.0.5");
        request.addHeader("X-Forwarded-For", "203.0.113.9, 198.51.100.77, 10.0.0.1");

        assertThat(resolver.resolveClientIp(request)).isEqualTo("198.51.100.77");
    }

    @Test
    void ignoresForwardedHeadersWhenDirectPeerIsNotInTrustedProxies() {
        ClientIpResolver resolver = new ClientIpResolver("172.18.0.0/16");
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("198.51.100.44");
        request.addHeader("X-Forwarded-For", "203.0.113.9");

        assertThat(resolver.resolveClientIp(request)).isEqualTo("198.51.100.44");
    }
}
