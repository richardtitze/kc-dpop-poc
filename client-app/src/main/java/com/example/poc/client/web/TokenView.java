package com.example.poc.client.web;

import java.text.ParseException;
import java.time.Instant;
import java.util.Map;
import java.util.Set;

import com.nimbusds.jwt.JWT;
import com.nimbusds.jwt.JWTParser;
import tools.jackson.databind.SerializationFeature;
import tools.jackson.databind.json.JsonMapper;

import org.springframework.security.oauth2.core.OAuth2AccessToken;

/**
 * Display-only view of an access token. The client never validates or trusts these claims -
 * that is the resource server's job; decoding here is purely for the demo page.
 */
public record TokenView(String tokenType, Instant expiresAt, Set<String> scopes, String header, String claims,
        Object audience, Object authorizedParty, String jkt, String raw) {

    private static final JsonMapper JSON = JsonMapper.builder().enable(SerializationFeature.INDENT_OUTPUT).build();

    public static TokenView of(OAuth2AccessToken token) {
        try {
            JWT jwt = JWTParser.parse(token.getTokenValue());
            Map<String, Object> claims = jwt.getJWTClaimsSet().toJSONObject();
            String jkt = claims.get("cnf") instanceof Map<?, ?> cnf && cnf.get("jkt") != null
                    ? cnf.get("jkt").toString() : null;
            return new TokenView(token.getTokenType().getValue(), token.getExpiresAt(), token.getScopes(),
                    JSON.writeValueAsString(jwt.getHeader().toJSONObject()), JSON.writeValueAsString(claims),
                    claims.get("aud"), claims.get("azp"), jkt, token.getTokenValue());
        }
        catch (ParseException ex) {
            throw new IllegalArgumentException("Not a JWT access token", ex);
        }
    }
}
