package com.example.auth;


import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

import java.time.Duration;
import java.util.Map;

@RestController
@RequestMapping("/api")
public class AuthController {

    public record LoginRequest(@NotBlank String username, @NotBlank String password) {}
    public record RegisterRequest(@NotBlank @Size(min = 3, max = 50) String username,
                                  @NotBlank @Size(min = 8, max = 100) String password) {}

    private final AuthenticationManager authManager;
    private final UserRepository users;
    private final PasswordEncoder encoder;
    private final JwtService jwt;
    private final long expirationMs;
    private final boolean secureCookie;

    public AuthController(AuthenticationManager authManager, UserRepository users,
                          PasswordEncoder encoder, JwtService jwt,
                          @Value("${app.jwt.expiration-ms}") long expirationMs,
                          @Value("${app.cookie.secure}") boolean secureCookie) {
        this.authManager = authManager;
        this.users = users;
        this.encoder = encoder;
        this.jwt = jwt;
        this.expirationMs = expirationMs;
        this.secureCookie = secureCookie;
    }

    /** Lets the frontend obtain the XSRF-TOKEN cookie before its first POST. */
    @GetMapping("/csrf")
    public ResponseEntity<Void> csrf() {
        return ResponseEntity.noContent().build();
    }

    @PostMapping("/auth/register")
    public ResponseEntity<?> register(@Valid @RequestBody RegisterRequest req) {
        if (users.existsByUsername(req.username())) {
            return ResponseEntity.status(HttpStatus.CONFLICT)
                    .body(Map.of("message", "Username is already taken"));
        }
        users.save(new User(req.username(), encoder.encode(req.password())));
        return sessionResponse(HttpStatus.CREATED, req.username());
    }

    @PostMapping("/auth/login")
    public ResponseEntity<?> login(@Valid @RequestBody LoginRequest req) {
        try {
            authManager.authenticate(new UsernamePasswordAuthenticationToken(req.username(), req.password()));
        } catch (AuthenticationException e) {
            // Same message for unknown user and wrong password.
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("message", "Incorrect username or password"));
        }
        return sessionResponse(HttpStatus.OK, req.username());
    }

    @PostMapping("/auth/logout")
    public ResponseEntity<Void> logout() {
        return ResponseEntity.noContent()
                .header(HttpHeaders.SET_COOKIE, buildCookie("", Duration.ZERO).toString())
                .build();
    }

    @GetMapping("/me")
    public Map<String, String> me(Authentication authentication) {
        return Map.of("username", authentication.getName());
    }

    private ResponseEntity<Map<String, String>> sessionResponse(HttpStatus status, String username) {
        ResponseCookie cookie = buildCookie(jwt.generateToken(username), Duration.ofMillis(expirationMs));
        return ResponseEntity.status(status)
                .header(HttpHeaders.SET_COOKIE, cookie.toString())
                .body(Map.of("username", username)); // the token is never put in the response body
    }

    private ResponseCookie buildCookie(String value, Duration maxAge) {
        return ResponseCookie.from(JwtAuthFilter.COOKIE_NAME, value)
                .httpOnly(true)          // JavaScript cannot read it, so XSS can't steal it
                .secure(secureCookie)    // HTTPS only in production
                .sameSite("Strict")      // not sent on cross-site requests
                .path("/")
                .maxAge(maxAge)
                .build();
    }
}
