package com.idsf.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;

@Entity
@Table(name = "auth_rate_limit_buckets")
public class AuthRateLimitBucket {

    @Id
    @Column(name = "limit_key", length = 64)
    private String limitKey;

    @Column(name = "window_started_at", nullable = false)
    private Instant windowStartedAt;

    @Column(nullable = false)
    private int attempts;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected AuthRateLimitBucket() {}
}
