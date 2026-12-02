package com.idsf;

import static org.assertj.core.api.Assertions.assertThat;

import com.idsf.service.AuthRateLimitService;
import java.time.Duration;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;

@SpringBootTest
class AuthRateLimitServiceTest {

    @Autowired
    AuthRateLimitService rateLimits;

    @Autowired
    JdbcTemplate jdbc;

    @BeforeEach
    void clearBuckets() {
        jdbc.update("DELETE FROM auth_rate_limit_buckets");
    }

    @Test
    void appliesPerAddressLimitAndSeparatesScopes() {
        assertThat(rateLimits.allow("login", "127.0.0.1", 2, Duration.ofMinutes(15))).isTrue();
        assertThat(rateLimits.allow("login", "127.0.0.1", 2, Duration.ofMinutes(15))).isTrue();
        assertThat(rateLimits.allow("login", "127.0.0.1", 2, Duration.ofMinutes(15))).isFalse();
        assertThat(rateLimits.allow("registration", "127.0.0.1", 2, Duration.ofMinutes(15))).isTrue();
        assertThat(rateLimits.allow("login", "127.0.0.2", 2, Duration.ofMinutes(15))).isTrue();
    }
}
