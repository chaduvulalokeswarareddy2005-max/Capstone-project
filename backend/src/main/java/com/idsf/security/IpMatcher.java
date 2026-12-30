package com.idsf.security;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;

/**
 * Matches IPv4/IPv6 addresses against a comma-separated list of IPs and CIDRs.
 */
public final class IpMatcher {

    private final List<CidrRule> rules;

    public IpMatcher(String commaSeparatedCidrs) {
        List<CidrRule> parsed = new ArrayList<>();
        if (commaSeparatedCidrs != null && !commaSeparatedCidrs.isBlank()) {
            for (String token : commaSeparatedCidrs.split(",")) {
                CidrRule rule = CidrRule.parse(token);
                if (rule != null) {
                    parsed.add(rule);
                }
            }
        }
        this.rules = List.copyOf(parsed);
    }

    public boolean isEmpty() {
        return rules.isEmpty();
    }

    public boolean matches(String ipAddress) {
        if (rules.isEmpty() || ipAddress == null || ipAddress.isBlank()) {
            return false;
        }
        InetAddress addr;
        try {
            addr = InetAddress.getByName(ipAddress.strip());
        } catch (UnknownHostException ignored) {
            return false;
        }
        byte[] target = addr.getAddress();
        for (CidrRule rule : rules) {
            if (rule.matches(target)) {
                return true;
            }
        }
        return false;
    }

    public static boolean isLoopback(String ipAddress) {
        if (ipAddress == null || ipAddress.isBlank()) {
            return false;
        }
        try {
            return InetAddress.getByName(ipAddress.strip()).isLoopbackAddress();
        } catch (UnknownHostException ignored) {
            return false;
        }
    }

    private record CidrRule(byte[] network, int prefixLength) {

        static CidrRule parse(String raw) {
            if (raw == null) {
                return null;
            }
            String text = raw.strip();
            if (text.isEmpty()) {
                return null;
            }
            String ipPart = text;
            Integer prefix = null;
            int slash = text.indexOf('/');
            if (slash >= 0) {
                ipPart = text.substring(0, slash).strip();
                try {
                    prefix = Integer.parseInt(text.substring(slash + 1).strip());
                } catch (NumberFormatException ignored) {
                    return null;
                }
            }
            InetAddress addr;
            try {
                addr = InetAddress.getByName(ipPart);
            } catch (UnknownHostException ignored) {
                return null;
            }
            byte[] bytes = addr.getAddress();
            int maxBits = bytes.length * 8;
            int bits = prefix == null ? maxBits : prefix;
            if (bits < 0 || bits > maxBits) {
                return null;
            }
            return new CidrRule(bytes, bits);
        }

        boolean matches(byte[] target) {
            if (target.length != network.length) {
                return false;
            }
            int fullBytes = prefixLength / 8;
            for (int i = 0; i < fullBytes; i++) {
                if (target[i] != network[i]) {
                    return false;
                }
            }
            int remBits = prefixLength % 8;
            if (remBits == 0) {
                return true;
            }
            int mask = (0xFF << (8 - remBits)) & 0xFF;
            return (target[fullBytes] & mask) == (network[fullBytes] & mask);
        }
    }
}
