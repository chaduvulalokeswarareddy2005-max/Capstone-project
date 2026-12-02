package com.idsf.security;

import static org.assertj.core.api.Assertions.assertThat;

import com.idsf.config.IdsfProperties;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletResponse;

class SessionCookieServiceTest {

    @Test
    void productionSessionCookieIsHttpOnlySecureStrictAndScoped() {
        IdsfProperties properties = new IdsfProperties();
        properties.getJwt().setExpirationMs(3_600_000L);
        JwtService jwtService = new JwtService(properties);
        SessionCookieService cookies = new SessionCookieService(jwtService, true);
        MockHttpServletResponse response = new MockHttpServletResponse();

        cookies.issue(response, "test-session-token");

        assertThat(response.getHeader("Set-Cookie"))
                .contains("HttpOnly")
                .contains("Secure")
                .contains("SameSite=Strict")
                .contains("Path=/")
                .contains("Max-Age=3600");
    }

    @Test
    void clearingSessionUsesMatchingFlagsAndImmediateExpiry() {
        SessionCookieService cookies = new SessionCookieService(new JwtService(new IdsfProperties()), true);
        MockHttpServletResponse response = new MockHttpServletResponse();

        cookies.clear(response);

        assertThat(response.getHeader("Set-Cookie"))
                .contains("HttpOnly")
                .contains("Secure")
                .contains("SameSite=Strict")
                .contains("Path=/")
                .contains("Max-Age=0");
    }
}
