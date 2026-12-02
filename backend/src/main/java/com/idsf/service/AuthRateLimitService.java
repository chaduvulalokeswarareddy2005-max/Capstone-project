package com.idsf.service;

import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.ConnectionCallback;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuthRateLimitService {

    private final JdbcTemplate jdbc;
    private final byte[] key;
    private final boolean postgres;

    public AuthRateLimitService(JdbcTemplate jdbc, @Value("${idsf.jwt.secret}") String jwtSecret) {
        this.jdbc = jdbc;
        this.key = jwtSecret.getBytes(StandardCharsets.UTF_8);
        this.postgres = Boolean.TRUE.equals(jdbc.execute((ConnectionCallback<Boolean>) connection ->
                "PostgreSQL".equals(connection.getMetaData().getDatabaseProductName())));
    }

    @Transactional
    public boolean allow(String scope, String clientAddress, int maxAttempts, Duration window) {
        Instant now = Instant.now();
        String key = hash(scope + ":" + clientAddress);
        if (postgres) {
            jdbc.update(
                    """
                    INSERT INTO auth_rate_limit_buckets (limit_key, window_started_at, attempts, updated_at)
                    VALUES (?, ?, 0, ?)
                    ON CONFLICT (limit_key) DO NOTHING
                    """,
                    key,
                    Timestamp.from(now),
                    Timestamp.from(now));
        } else {
            Integer count = jdbc.queryForObject(
                    "SELECT COUNT(*) FROM auth_rate_limit_buckets WHERE limit_key = ?", Integer.class, key);
            if (count == null || count == 0) {
                jdbc.update(
                        """
                        INSERT INTO auth_rate_limit_buckets (limit_key, window_started_at, attempts, updated_at)
                        VALUES (?, ?, 0, ?)
                        """,
                        key,
                        Timestamp.from(now),
                        Timestamp.from(now));
            }
        }
        Bucket bucket = jdbc.queryForObject(
                "SELECT window_started_at, attempts FROM auth_rate_limit_buckets WHERE limit_key = ? FOR UPDATE",
                (result, rowNumber) ->
                        new Bucket(result.getTimestamp("window_started_at").toInstant(), result.getInt("attempts")),
                key);
        Instant startedAt = bucket.windowStartedAt();
        int attempts = bucket.attempts();
        if (!startedAt.plus(window).isAfter(now)) {
            startedAt = now;
            attempts = 0;
        }
        attempts++;
        jdbc.update(
                """
                UPDATE auth_rate_limit_buckets
                SET window_started_at = ?, attempts = ?, updated_at = ?
                WHERE limit_key = ?
                """,
                Timestamp.from(startedAt),
                attempts,
                Timestamp.from(now),
                key);
        return attempts <= maxAttempts;
    }

    @Scheduled(cron = "0 17 3 * * *")
    @Transactional
    public void removeExpiredBuckets() {
        jdbc.update("DELETE FROM auth_rate_limit_buckets WHERE updated_at < ?", Timestamp.from(Instant.now().minus(Duration.ofDays(2))));
    }

    private String hash(String value) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return HexFormat.of().formatHex(mac.doFinal(value.getBytes(StandardCharsets.UTF_8)));
        } catch (java.security.GeneralSecurityException exception) {
            throw new IllegalStateException("HMAC-SHA-256 is unavailable", exception);
        }
    }

    private record Bucket(Instant windowStartedAt, int attempts) {}
}
