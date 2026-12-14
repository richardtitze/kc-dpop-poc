package com.example.poc.client;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("poc")
public record PocClientProperties(ResourceServer resourceServer) {

    public record ResourceServer(String baseUrl, String audience) {
    }
}
