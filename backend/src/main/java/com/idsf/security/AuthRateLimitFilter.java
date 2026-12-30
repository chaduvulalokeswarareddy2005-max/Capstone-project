package com.idsf.security;

import com.idsf.service.AuthRateLimitService;
import com.idsf.service.PortalIpSecurityService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Duration;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.HttpMethod;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
public class AuthRateLimitFilter extends OncePerRequestFilter {

    private final AuthRateLimitService rateLimits;
    private final ObjectProvider<PortalIpSecurityService> portalIpSecurity;
    private final ClientIpResolver clientIpResolver;

    public AuthRateLimitFilter(
            AuthRateLimitService rateLimits,
            ObjectProvider<PortalIpSecurityService> portalIpSecurity,
            ClientIpResolver clientIpResolver) {
        this.rateLimits = rateLimits;
        this.portalIpSecurity = portalIpSecurity;
        this.clientIpResolver = clientIpResolver;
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
        String clientIp = clientIpResolver.resolveClientIp(request);
        PortalIpSecurityService security = portalIpSecurity.getIfAvailable();
        if (security != null) {
            var blockOpt = security.findActiveIpBlock(clientIp);
            if (blockOpt.isPresent()) {
                var block = blockOpt.get();
                security.recordBlockedAccessAttempt(clientIp, block);
                response.setStatus(org.springframework.http.HttpStatus.FORBIDDEN.value());
                response.setContentType("application/json");
                if (block.expiresAt() != null) {
                    response.getWriter().write(String.format(
                            "{\"error\":\"IP address is temporarily blocked until %s due to repeated failed attempts. Contact an administrator to unblock.\",\"expiresAt\":\"%s\"}",
                            block.expiresAt(),
                            block.expiresAt()));
                } else {
                    response.getWriter().write(
                            "{\"error\":\"IP address is blocked by security policy. Contact an administrator to unblock.\"}");
                }
                return;
            }
        }
        if (!rateLimits.allow(scope, clientIp, limit, window)) {
            response.setStatus(org.springframework.http.HttpStatus.TOO_MANY_REQUESTS.value());
            response.setHeader("Retry-After", Long.toString(window.toSeconds()));
            response.setContentType("application/json");
            response.getWriter().write("{\"error\":\"Too many authentication attempts\"}");
            return;
        }
        filterChain.doFilter(request, response);
    }
}
