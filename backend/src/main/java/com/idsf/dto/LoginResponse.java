package com.idsf.dto;

public record LoginResponse(String username, String role, boolean mfaSetupRequired) {}
