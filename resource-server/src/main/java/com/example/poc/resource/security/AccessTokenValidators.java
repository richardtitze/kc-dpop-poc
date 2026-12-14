package com.example.poc.resource.security;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

import com.example.poc.resource.ResourceServerProperties;

import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.util.StringUtils;

/**
 * The full validation chain applied to every access token (after the JWS signature has been
 * verified against Keycloak's JWKS by {@code NimbusJwtDecoder}).
 *
 * <ol>
 *   <li>JOSE header {@code typ} is a JWT access token type (rejects e.g. a DPoP proof
 *       ({@code dpop+jwt}) being replayed as an access token)</li>
 *   <li>{@code exp} / {@code nbf} with bounded clock skew</li>
 *   <li>{@code iss} equals the configured Keycloak realm</li>
 *   <li>{@code iat} present and not in the future</li>
 *   <li>{@code aud} contains this API</li>
 *   <li>{@code azp} is an allowed client</li>
 *   <li>Keycloak {@code typ} claim says it is an access token (not an ID / refresh / logout token)</li>
 *   <li>{@code sub} present</li>
 *   <li>{@code cnf.jkt} present - only sender-constrained tokens are accepted</li>
 *   <li>optional: online introspection ({@code active=true}) to catch revocation / logout</li>
 * </ol>
 *
 * The DPoP proof checks (signature with the embedded JWK, htm, htu, iat, jti replay, ath and
 * proof-key thumbprint == {@code cnf.jkt}) are done by Spring Security's DPoP support.
 */
final class AccessTokenValidators {

    private static final Set<String> ACCESS_TOKEN_JOSE_TYPES = Set.of("jwt", "at+jwt", "application/at+jwt");

    /** Keycloak puts its own token type into the {@code typ} claim. */
    private static final Set<String> KEYCLOAK_ACCESS_TOKEN_TYPES = Set.of("bearer", "dpop");

    private AccessTokenValidators() {
    }

    static OAuth2TokenValidator<Jwt> create(ResourceServerProperties properties) {
        Duration clockSkew = properties.clockSkew() != null ? properties.clockSkew() : Duration.ofSeconds(30);
        List<OAuth2TokenValidator<Jwt>> validators = new ArrayList<>();

        validators.add(require("JOSE header 'typ' must identify a JWT access token",
                jwt -> {
                    Object typ = jwt.getHeaders().get("typ");
                    return typ instanceof String t && ACCESS_TOKEN_JOSE_TYPES.contains(t.toLowerCase());
                }));

        validators.add(new JwtTimestampValidator(clockSkew));
        validators.add(new JwtIssuerValidator(properties.issuerUri()));

        validators.add(require("'iat' must be present and not in the future",
                jwt -> jwt.getIssuedAt() != null && !jwt.getIssuedAt().isAfter(Instant.now().plus(clockSkew))));

        validators.add(require("'aud' must contain " + properties.audience(),
                jwt -> jwt.getAudience() != null && jwt.getAudience().contains(properties.audience())));

        validators.add(require("'azp' must be one of " + properties.allowedClients(),
                jwt -> properties.allowedClients() != null
                        && properties.allowedClients().contains(jwt.getClaimAsString("azp"))));

        validators.add(require("token must be an access token ('typ' claim Bearer or DPoP)",
                jwt -> {
                    String typ = jwt.getClaimAsString("typ");
                    return typ != null && KEYCLOAK_ACCESS_TOKEN_TYPES.contains(typ.toLowerCase());
                }));

        validators.add(require("'sub' must be present", jwt -> StringUtils.hasText(jwt.getSubject())));

        validators.add(require("token must be sender-constrained with DPoP ('cnf.jkt' missing)",
                jwt -> {
                    Object cnf = jwt.getClaims().get("cnf");
                    return cnf instanceof Map<?, ?> map
                            && map.get("jkt") instanceof String jkt
                            && StringUtils.hasText(jkt);
                }));

        if (properties.introspection() != null && properties.introspection().enabled()) {
            validators.add(new IntrospectionValidator(properties.introspection()));
        }

        return new DelegatingOAuth2TokenValidator<>(validators);
    }

    private static OAuth2TokenValidator<Jwt> require(String description, Predicate<Jwt> check) {
        OAuth2Error error = new OAuth2Error(OAuth2ErrorCodes.INVALID_TOKEN, description, null);
        return jwt -> check.test(jwt)
                ? OAuth2TokenValidatorResult.success()
                : OAuth2TokenValidatorResult.failure(error);
    }
}
