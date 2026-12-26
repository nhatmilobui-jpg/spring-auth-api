package com.example.auth.controller;

import com.example.auth.dto.LoginRequest;
import com.example.auth.dto.MessageResponse;
import com.example.auth.dto.RegisterRequest;
import com.example.auth.dto.UserResponse;
import com.example.auth.security.CookieService;
import com.example.auth.security.JwtProperties;
import com.example.auth.service.AuthService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
public class AuthController {
    private final AuthService authService;
    private final CookieService cookieService;
    private final JwtProperties jwtProperties;

    @PostMapping("/register")
    public ResponseEntity<UserResponse> register(@Valid @RequestBody RegisterRequest request, HttpServletResponse response) {
        AuthService.TokenPair pair = authService.register(request);
        attachAuthCookies(response, pair.accessToken(), pair.refreshToken());
        return ResponseEntity.status(HttpStatus.CREATED).body(pair.user());
    }

    @PostMapping("/login")
    public ResponseEntity<UserResponse> login(@Valid @RequestBody LoginRequest request, HttpServletResponse response) {
        AuthService.TokenPair pair = authService.login(request);
        attachAuthCookies(response, pair.accessToken(), pair.refreshToken());
        return ResponseEntity.ok(pair.user());
    }

    @PostMapping("/refresh")
    public ResponseEntity<UserResponse> refresh(HttpServletRequest request, HttpServletResponse response) {
        String rawRefreshToken = cookieService.getCookieValue(request, jwtProperties.getRefreshCookieName())
            .orElse(null);
        AuthService.TokenPair pair = authService.refresh(rawRefreshToken);
        attachAuthCookies(response, pair.accessToken(), pair.refreshToken());
        return ResponseEntity.ok(pair.user());
    }

    @PostMapping("/logout")
    public ResponseEntity<MessageResponse> logout(HttpServletRequest request, HttpServletResponse response) {
        cookieService.getCookieValue(request, jwtProperties.getRefreshCookieName())
            .ifPresent(authService::logout);
        response.addHeader(HttpHeaders.SET_COOKIE, cookieService.clearAccessCookie().toString());
        response.addHeader(HttpHeaders.SET_COOKIE, cookieService.clearRefreshCookie().toString());
        return ResponseEntity.ok(new MessageResponse("Logged out successfully"));
    }

    @GetMapping("/me")
    public ResponseEntity<UserResponse> me(Authentication authentication) {
        return ResponseEntity.ok(authService.getCurrentUser(authentication.getName()));
    }

    private void attachAuthCookies(HttpServletResponse response, String accessToken, String refreshToken) {
        response.addHeader(HttpHeaders.SET_COOKIE, cookieService.createAccessCookie(accessToken).toString());
        response.addHeader(HttpHeaders.SET_COOKIE, cookieService.createRefreshCookie(refreshToken).toString());
    }
}
