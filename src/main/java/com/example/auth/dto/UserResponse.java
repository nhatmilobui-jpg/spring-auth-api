package com.example.auth.dto;

import com.example.auth.entity.Role;
import java.time.Instant;
import java.util.UUID;

public record UserResponse(
    UUID id,
    String email,
    String fullName,
    Role role,
    Instant createdAt
) {}
