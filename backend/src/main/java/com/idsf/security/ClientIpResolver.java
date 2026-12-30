package com.idsf.security;

import jakarta.servlet.http.HttpServletRequest;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Resolves and normalizes client IP addresses.
 * Ignores X-Forwarded-For / X-Real-IP unless the direct peer matches IDSF_TRUSTED_PROXIES;
 * when trusted, selects the right-most untrusted IP in X-Forwarded-For.
 */
@Component
public class ClientIpResolver {

    private final IpMatcher trustedProxies;

    @Autowired
    public ClientIpResolver(@Value("${IDSF_TRUSTED_PROXIES:}") String trustedProxiesRaw) {
        this.trustedProxies = new IpMatcher(trustedProxiesRaw);
    }

    public String resolveClientIp(HttpServletRequest request) {
        if (request == null) {
            return "unknown";
        }
        String directPeer = normalizeIp(request.getRemoteAddr());
        if (directPeer == null) {
            return "unknown";
        }
        if (trustedProxies.isEmpty() || !trustedProxies.matches(directPeer)) {
            return directPeer;
        }
        String forwardedHeader = request.getHeader("X-Forwarded-For");
        if (forwardedHeader != null && !forwardedHeader.isBlank()) {
            List<String> chain = new ArrayList<>();
            for (String part : forwardedHeader.split(",")) {
                String normalized = normalizeIp(part);
                if (normalized != null) {
                    chain.add(normalized);
                }
            }
            for (int i = chain.size() - 1; i >= 0; i--) {
                String candidate = chain.get(i);
                if (!trustedProxies.matches(candidate)) {
                    return candidate;
                }
            }
        }
        String realIp = normalizeIp(request.getHeader("X-Real-IP"));
        if (realIp != null && !trustedProxies.matches(realIp)) {
            return realIp;
        }
        return directPeer;
    }

    /** Fallback helper with no trusted proxies configured. */
    public static String resolve(HttpServletRequest request) {
        if (request == null) {
            return "unknown";
        }
        String direct = normalizeIp(request.getRemoteAddr());
        return direct != null ? direct : "unknown";
    }

    public static String normalizeIp(String raw) {
        if (raw == null) {
            return null;
        }
        String value = raw.strip();
        if (value.isEmpty() || value.length() > 64) {
            return null;
        }
        if (value.startsWith("[") && value.contains("]")) {
            value = value.substring(1, value.indexOf(']'));
        } else if (value.chars().filter(ch -> ch == ':').count() == 1 && value.contains(".")) {
            value = value.substring(0, value.indexOf(':'));
        }
        if ("0:0:0:0:0:0:0:1".equals(value) || "::1".equals(value)) {
            return "127.0.0.1";
        }
        if (value.startsWith("::ffff:") || value.startsWith("::FFFF:")) {
            value = value.substring(7);
        }
        try {
            InetAddress.getByName(value);
            return value;
        } catch (UnknownHostException ignored) {
            return null;
        }
    }
}
