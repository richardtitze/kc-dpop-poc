package com.example.poc.resource;

import java.time.Duration;
import java.util.List;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Everything the resource server needs to fully validate an access token.
 */
@ConfigurationProperties("poc.resource-server")
public record ResourceServerProperties(
        String issuerUri,
        String jwkSetUri,
        String audience,
        List<String> allowedClients,
        Duration clockSkew,
        Introspection introspection) {

    public record Introspection(boolean enabled, String uri, String clientId, String clientSecret) {
    }
}
