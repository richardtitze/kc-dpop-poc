package com.example.poc.resource.security;

import java.util.Map;
import java.util.Objects;

import com.example.poc.resource.ResourceServerProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

/**
 * Online validation step (RFC 7662). A JWT can be cryptographically valid while the user has
 * logged out or an admin revoked the session; only the authorization server knows. This
 * validator asks Keycloak and also cross-checks that the introspected token is the same
 * token we validated locally (jti and cnf.jkt).
 *
 * <p>In production you would cache the result for a short time; for the POC every request
 * is introspected so revocation is visible immediately.
 */
final class IntrospectionValidator implements OAuth2TokenValidator<Jwt> {

    private static final Logger log = LoggerFactory.getLogger(IntrospectionValidator.class);

    private final RestClient restClient;
    private final String introspectionUri;

    IntrospectionValidator(ResourceServerProperties.Introspection config) {
        this.introspectionUri = config.uri();
        this.restClient = RestClient.builder()
                .defaultHeaders(headers -> headers.setBasicAuth(config.clientId(), config.clientSecret()))
                .build();
    }

    @Override
    public OAuth2TokenValidatorResult validate(Jwt jwt) {
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("token", jwt.getTokenValue());
        form.add("token_type_hint", "access_token");

        Map<String, Object> response;
        try {
            response = this.restClient.post()
                    .uri(this.introspectionUri)
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .accept(MediaType.APPLICATION_JSON)
                    .body(form)
                    .retrieve()
                    .body(new ParameterizedTypeReference<Map<String, Object>>() { });
        }
        catch (RestClientException ex) {
            log.warn("Token introspection failed", ex);
            return failure("token introspection at the authorization server failed");
        }

        if (response == null || !Boolean.TRUE.equals(response.get("active"))) {
            return failure("authorization server reports the token as inactive (revoked, logged out or expired)");
        }
        if (response.get("jti") != null && !Objects.equals(response.get("jti"), jwt.getId())) {
            return failure("introspection 'jti' does not match the presented token");
        }
        Object localCnf = jwt.getClaims().get("cnf");
        Object remoteCnf = response.get("cnf");
        if (remoteCnf instanceof Map<?, ?> remote && localCnf instanceof Map<?, ?> local
                && !Objects.equals(remote.get("jkt"), local.get("jkt"))) {
            return failure("introspection 'cnf.jkt' does not match the presented token");
        }
        log.debug("Introspection: token jti={} is active", jwt.getId());
        return OAuth2TokenValidatorResult.success();
    }

    private static OAuth2TokenValidatorResult failure(String description) {
        return OAuth2TokenValidatorResult.failure(new OAuth2Error(OAuth2ErrorCodes.INVALID_TOKEN, description, null));
    }
}
