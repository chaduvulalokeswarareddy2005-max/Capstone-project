package com.idsf.security;

import com.idsf.security.JwtService;
import jakarta.servlet.http.HttpServletResponse;
import java.time.Duration;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;

@Component
public class SessionCookieService {

    public static final String COOKIE_NAME = "IDSF_SESSION";

    private final JwtService jwtService;
    private final boolean secure;

    public SessionCookieService(
            JwtService jwtService, @Value("${idsf.session-cookie.secure:true}") boolean secure) {
        this.jwtService = jwtService;
        this.secure = secure;
    }

    public void issue(HttpServletResponse response, String token) {
        response.addHeader(HttpHeaders.SET_COOKIE, ResponseCookie.from(COOKIE_NAME, token)
                .httpOnly(true)
                .secure(secure)
                .sameSite("Strict")
                .path("/")
                .maxAge(Duration.ofMillis(jwtService.getExpirationMs()))
                .build()
                .toString());
    }

    public void clear(HttpServletResponse response) {
        response.addHeader(HttpHeaders.SET_COOKIE, ResponseCookie.from(COOKIE_NAME, "")
                .httpOnly(true)
                .secure(secure)
                .sameSite("Strict")
                .path("/")
                .maxAge(Duration.ZERO)
                .build()
                .toString());
    }
}
