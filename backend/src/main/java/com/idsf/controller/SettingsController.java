package com.idsf.controller;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/settings")
public class SettingsController {

    @GetMapping
    public void get() {
        throw new ResponseStatusException(HttpStatus.GONE, "Tenant-specific settings are not available in this release");
    }

    @PatchMapping
    public void update() {
        throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Enforcement is disabled in this release");
    }
}
