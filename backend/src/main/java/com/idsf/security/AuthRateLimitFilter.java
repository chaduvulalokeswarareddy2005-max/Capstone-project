package com.idsf.security;

import com.idsf.service.AuthRateLimitService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Duration;
import org.springframework.http.HttpMethod;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
public class AuthRateLimitFilter extends OncePerRequestFilter {

    private final AuthRateLimitService rateLimits;

    public AuthRateLimitFilter(AuthRateLimitService rateLimits) {
        this.rateLimits = rateLimits;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        String path = request.getRequestURI();
        String scope;
        int limit;
        Duration window;
        if (HttpMethod.POST.matches(request.getMethod()) && "/api/auth/login".equals(path)) {
            scope = "login";
            limit = 10;
            window = Duration.ofMinutes(15);
        } else if (HttpMethod.POST.matches(request.getMethod()) && "/api/organizations/register".equals(path)) {
            scope = "registration";
            limit = 5;
            window = Duration.ofHours(1);
        } else if (HttpMethod.POST.matches(request.getMethod()) && path.startsWith("/api/auth/mfa/")) {
            scope = "mfa";
            limit = 6;
            window = Duration.ofMinutes(5);
        } else {
            filterChain.doFilter(request, response);
            return;
        }
        if (!rateLimits.allow(scope, request.getRemoteAddr(), limit, window)) {
            response.setStatus(org.springframework.http.HttpStatus.TOO_MANY_REQUESTS.value());
            response.setHeader("Retry-After", Long.toString(window.toSeconds()));
            response.setContentType("application/json");
            response.getWriter().write("{\"error\":\"Too many authentication attempts\"}");
            return;
        }
        filterChain.doFilter(request, response);
    }
}
