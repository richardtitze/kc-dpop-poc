package com.example.poc.client.exchange;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

import org.springframework.core.convert.converter.Converter;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.endpoint.DefaultMapOAuth2AccessTokenResponseConverter;
import org.springframework.security.oauth2.core.endpoint.OAuth2AccessTokenResponse;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.util.StringUtils;

/**
 * Maps a token endpoint response to {@link OAuth2AccessTokenResponse}, explicitly handling
 * {@code "token_type": "DPoP"} (RFC 9449 §5) so the exchanged token keeps its
 * {@link OAuth2AccessToken.TokenType#DPOP} type regardless of what the default converter does.
 * Bearer responses are delegated to Spring Security's default converter.
 */
final class DPoPAwareAccessTokenResponseConverter implements Converter<Map<String, Object>, OAuth2AccessTokenResponse> {

    private final Converter<Map<String, Object>, OAuth2AccessTokenResponse> delegate =
            new DefaultMapOAuth2AccessTokenResponseConverter();

    @Override
    public OAuth2AccessTokenResponse convert(Map<String, Object> source) {
        Object tokenType = source.get(OAuth2ParameterNames.TOKEN_TYPE);
        if (!(tokenType instanceof String type) || !OAuth2AccessToken.TokenType.DPOP.getValue().equalsIgnoreCase(type)) {
            return this.delegate.convert(source);
        }

        Map<String, Object> additional = new LinkedHashMap<>(source);
        additional.keySet().removeAll(Set.of(OAuth2ParameterNames.ACCESS_TOKEN, OAuth2ParameterNames.TOKEN_TYPE,
                OAuth2ParameterNames.EXPIRES_IN, OAuth2ParameterNames.REFRESH_TOKEN, OAuth2ParameterNames.SCOPE));

        OAuth2AccessTokenResponse.Builder builder = OAuth2AccessTokenResponse
                .withToken((String) source.get(OAuth2ParameterNames.ACCESS_TOKEN))
                .tokenType(OAuth2AccessToken.TokenType.DPOP)
                .expiresIn(expiresIn(source.get(OAuth2ParameterNames.EXPIRES_IN)))
                .scopes(scopes(source.get(OAuth2ParameterNames.SCOPE)))
                .additionalParameters(additional);
        if (source.get(OAuth2ParameterNames.REFRESH_TOKEN) instanceof String refreshToken) {
            builder.refreshToken(refreshToken);
        }
        return builder.build();
    }

    private static long expiresIn(Object value) {
        if (value instanceof Number number) {
            return number.longValue();
        }
        if (value instanceof String text && StringUtils.hasText(text)) {
            return Long.parseLong(text);
        }
        return 0L;
    }

    private static Set<String> scopes(Object value) {
        if (value instanceof String text && StringUtils.hasText(text)) {
            return new LinkedHashSet<>(Arrays.asList(text.trim().split("\\s+")));
        }
        return Set.of();
    }
}
