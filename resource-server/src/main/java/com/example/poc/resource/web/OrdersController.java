package com.example.poc.resource.web;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.AbstractOAuth2TokenAuthenticationToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/orders")
class OrdersController {

    private static final Logger log = LoggerFactory.getLogger(OrdersController.class);

    /** Requires SCOPE_orders:read (see SecurityConfig). */
    @GetMapping
    Map<String, Object> orders(Authentication authentication) {
        Jwt jwt = accessToken(authentication);
        log.info("Orders requested by sub={} via azp={} (key thumbprint {})",
                jwt.getSubject(), jwt.getClaimAsString("azp"), jkt(jwt));

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("orders", List.of(
                Map.of("id", "ORD-1001", "item", "Keyboard", "total", 89.90),
                Map.of("id", "ORD-1002", "item", "Monitor", "total", 249.00)));
        body.put("validatedToken", summary(authentication, jwt));
        return body;
    }

    /** Requires SCOPE_orders:write, which the exchanged token does not carry - expect 403. */
    @GetMapping("/export")
    Map<String, Object> export(Authentication authentication) {
        return Map.of("export", "not reachable with orders:read only");
    }

    private static Map<String, Object> summary(Authentication authentication, Jwt jwt) {
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("authenticationType", authentication.getClass().getSimpleName());
        summary.put("sub", jwt.getSubject());
        summary.put("preferred_username", jwt.getClaimAsString("preferred_username"));
        summary.put("azp", jwt.getClaimAsString("azp"));
        summary.put("aud", jwt.getAudience());
        summary.put("scope", jwt.getClaimAsString("scope"));
        summary.put("cnf.jkt", jkt(jwt));
        summary.put("exp", jwt.getExpiresAt());
        summary.put("authorities", authentication.getAuthorities().stream().map(GrantedAuthority::getAuthority).toList());
        return summary;
    }

    private static Object jkt(Jwt jwt) {
        return jwt.getClaims().get("cnf") instanceof Map<?, ?> cnf ? cnf.get("jkt") : null;
    }

    private static Jwt accessToken(Authentication authentication) {
        if (authentication.getPrincipal() instanceof Jwt jwt) {
            return jwt;
        }
        if (authentication instanceof AbstractOAuth2TokenAuthenticationToken<?> token && token.getToken() instanceof Jwt jwt) {
            return jwt;
        }
        if (authentication.getCredentials() instanceof Jwt jwt) {
            return jwt;
        }
        throw new IllegalStateException("Unexpected authentication type " + authentication.getClass());
    }
}
