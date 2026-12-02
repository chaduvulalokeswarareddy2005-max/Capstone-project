package com.idsf.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
public class MfaRequiredFilter extends OncePerRequestFilter {

    private final JdbcTemplate jdbc;

    public MfaRequiredFilter(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        String path = request.getRequestURI();
        if (authentication == null
                || !authentication.isAuthenticated()
                || !path.startsWith("/api/")
                || allowedBeforeMfa(path)) {
            filterChain.doFilter(request, response);
            return;
        }
        Boolean setupRequired = jdbc.queryForObject(
                """
                SELECT EXISTS (
                    SELECT 1
                    FROM organization_memberships m
                    JOIN users u ON u.id = m.user_id
                    WHERE u.username = ? AND u.enabled = TRUE
                      AND m.role IN ('OWNER', 'ADMIN') AND u.mfa_enabled = FALSE
                )
                """,
                Boolean.class,
                authentication.getName());
        if (Boolean.TRUE.equals(setupRequired)) {
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            response.setContentType("application/json");
            response.getWriter().write("{\"error\":\"MFA setup is required for organization owners and admins\"}");
            return;
        }
        filterChain.doFilter(request, response);
    }

    private static boolean allowedBeforeMfa(String path) {
        return path.equals("/api/auth/session")
                || path.equals("/api/auth/logout")
                || path.startsWith("/api/auth/mfa/");
    }
}
