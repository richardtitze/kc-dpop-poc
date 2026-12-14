package com.example.poc.resource.security;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.server.resource.BearerTokenError;
import org.springframework.security.oauth2.server.resource.BearerTokenErrorCodes;
import org.springframework.security.oauth2.server.resource.web.BearerTokenResolver;

/**
 * Replaces the default bearer token resolver.
 *
 * <p>Requests using {@code Authorization: Bearer ...} are rejected with {@code 401 invalid_token}.
 * Requests using {@code Authorization: DPoP ...} are left to Spring Security's DPoP
 * authentication filter (this resolver returns {@code null} for them). Access tokens in query
 * parameters or form bodies are never resolved.
 */
final class RejectBearerSchemeTokenResolver implements BearerTokenResolver {

    private static final String BEARER_PREFIX = "bearer ";

    @Override
    public String resolve(HttpServletRequest request) {
        String authorization = request.getHeader(HttpHeaders.AUTHORIZATION);
        if (authorization != null
                && authorization.regionMatches(true, 0, BEARER_PREFIX, 0, BEARER_PREFIX.length())) {
            BearerTokenError error = new BearerTokenError(
                    BearerTokenErrorCodes.INVALID_TOKEN,
                    HttpStatus.UNAUTHORIZED,
                    "This resource only accepts DPoP-bound access tokens (Authorization: DPoP + DPoP proof)",
                    "https://www.rfc-editor.org/rfc/rfc9449#section-7.2");
            throw new OAuth2AuthenticationException(error);
        }
        return null;
    }
}
