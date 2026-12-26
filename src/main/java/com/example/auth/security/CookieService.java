package com.example.auth.security;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.util.Arrays;
import java.util.Optional;

@Service
@RequiredArgsConstructor
public class CookieService {
    private final JwtProperties jwtProperties;

    public ResponseCookie createAccessCookie(String token) {
        return ResponseCookie.from(jwtProperties.getAccessCookieName(), token)
            .httpOnly(true)
            .secure(jwtProperties.isCookieSecure())
            .path("/")
            .sameSite("Lax")
            .maxAge(Duration.ofMillis(jwtProperties.getAccessExpirationMs()))
            .build();
    }

    public ResponseCookie createRefreshCookie(String token) {
        return ResponseCookie.from(jwtProperties.getRefreshCookieName(), token)
            .httpOnly(true)
            .secure(jwtProperties.isCookieSecure())
            .path("/api/v1/auth")
            .sameSite("Lax")
            .maxAge(Duration.ofMillis(jwtProperties.getRefreshExpirationMs()))
            .build();
    }

    public ResponseCookie clearAccessCookie() {
        return ResponseCookie.from(jwtProperties.getAccessCookieName(), "")
            .httpOnly(true)
            .secure(jwtProperties.isCookieSecure())
            .path("/")
            .sameSite("Lax")
            .maxAge(0)
            .build();
    }

    public ResponseCookie clearRefreshCookie() {
        return ResponseCookie.from(jwtProperties.getRefreshCookieName(), "")
            .httpOnly(true)
            .secure(jwtProperties.isCookieSecure())
            .path("/api/v1/auth")
            .sameSite("Lax")
            .maxAge(0)
            .build();
    }

    public Optional<String> getCookieValue(HttpServletRequest request, String name) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null) return Optional.empty();
        return Arrays.stream(cookies)
            .filter(c -> name.equals(c.getName()))
            .map(Cookie::getValue)
            .findFirst();
    }
}
