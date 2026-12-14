package com.example.poc.resource.security;

import com.example.poc.resource.ResourceServerProperties;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Resource server security.
 *
 * <ul>
 *   <li>Only {@code Authorization: DPoP <token>} + {@code DPoP: <proof>} is accepted (RFC 9449 §7).
 *       The DPoP proof itself (typ, alg, signature, htm, htu, iat, jti replay, ath) and the
 *       binding of the proof key to the token's {@code cnf.jkt} are verified by Spring Security's
 *       {@code DPoPAuthenticationProvider} / {@code DPoPProofJwtDecoderFactory}.</li>
 *   <li>{@code Authorization: Bearer ...} is rejected outright, so a DPoP-bound token cannot be
 *       downgraded to a plain bearer token (RFC 9449 §7.2).</li>
 *   <li>The access token itself is fully validated by {@link #jwtDecoder} - see
 *       {@link AccessTokenValidators}.</li>
 *   <li>Coarse-grained authorization on OAuth scopes.</li>
 * </ul>
 */
@Configuration
public class SecurityConfig {

    @Bean
    SecurityFilterChain apiSecurity(HttpSecurity http) throws Exception {
        http
            .authorizeHttpRequests(authorize -> authorize
                .requestMatchers(HttpMethod.GET, "/api/orders").hasAuthority("SCOPE_orders:read")
                .requestMatchers("/api/orders/export").hasAuthority("SCOPE_orders:write")
                .anyRequest().authenticated())
            .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .csrf(AbstractHttpConfigurer::disable)
            .oauth2ResourceServer(resourceServer -> resourceServer
                // Refuse the Bearer scheme entirely - this API only accepts sender-constrained tokens.
                .bearerTokenResolver(new RejectBearerSchemeTokenResolver())
                // Token decoding/validation used for the access token (also inside the DPoP flow).
                .jwt(Customizer.withDefaults())
                // Spring Security 7.1+: DPoP is opt-in via the DSL.
                .dPoP(Customizer.withDefaults()));
        return http.build();
    }

    /**
     * Signature verification against Keycloak's JWKS, restricted to RS256 (Keycloak's default
     * realm key), plus the full claim validation chain.
     */
    @Bean
    JwtDecoder jwtDecoder(ResourceServerProperties properties) {
        NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(properties.jwkSetUri())
                .jwsAlgorithm(SignatureAlgorithm.RS256)
                .build();
        decoder.setJwtValidator(AccessTokenValidators.create(properties));
        return decoder;
    }
}
