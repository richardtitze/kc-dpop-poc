package com.example.poc.client.exchange;

import java.net.URI;

import com.example.poc.client.PocClientProperties;
import com.example.poc.client.dpop.DPoPProofFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.converter.FormHttpMessageConverter;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProviderBuilder;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.TokenExchangeOAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.endpoint.RestClientTokenExchangeTokenResponseClient;
import org.springframework.security.oauth2.client.http.OAuth2ErrorResponseErrorHandler;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.core.http.converter.OAuth2AccessTokenResponseHttpMessageConverter;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;

/**
 * Wires RFC 8693 token exchange into Spring Security's OAuth2 client support.
 *
 * <pre>
 * POST /realms/poc/protocol/openid-connect/token
 * Authorization: Basic poc-exchange-client:secret
 * DPoP: &lt;proof: htm=POST, htu=token endpoint, signed with the client's DPoP key&gt;
 *
 * grant_type=urn:ietf:params:oauth:grant-type:token-exchange
 * &amp;subject_token=&lt;access token from the OIDC login of poc-client (aud includes poc-exchange-client)&gt;
 * &amp;subject_token_type=urn:ietf:params:oauth:token-type:access_token
 * &amp;requested_token_type=urn:ietf:params:oauth:token-type:access_token
 * &amp;scope=orders:read
 * &amp;audience=poc-resource-server
 * </pre>
 *
 * The exchange is done by a separate Keycloak client, {@code poc-exchange-client}, which has
 * "Require DPoP bound tokens" on: Keycloak refuses the request without a valid proof, and binds
 * the issued token to the proof key ({@code cnf.jkt}), answering with {@code "token_type": "DPoP"}.
 */
@Configuration
public class TokenExchangeConfig {

    public static final String LOGIN_REGISTRATION_ID = "keycloak";
    public static final String EXCHANGE_REGISTRATION_ID = "orders-api";

    private static final Logger log = LoggerFactory.getLogger(TokenExchangeConfig.class);

    /** One DPoP key per client-app instance. */
    @Bean
    DPoPProofFactory dPoPProofFactory() {
        DPoPProofFactory factory = DPoPProofFactory.withNewKey();
        log.info("Generated DPoP key, JWK thumbprint (expected cnf.jkt) = {}", factory.thumbprint());
        return factory;
    }

    @Bean
    OAuth2AuthorizedClientManager authorizedClientManager(ClientRegistrationRepository clientRegistrations,
            OAuth2AuthorizedClientRepository authorizedClients,
            OAuth2AuthorizedClientService authorizedClientService,
            DPoPProofFactory dPoP,
            PocClientProperties properties) {

        TokenExchangeOAuth2AuthorizedClientProvider tokenExchange = new TokenExchangeOAuth2AuthorizedClientProvider();
        tokenExchange.setAccessTokenResponseClient(tokenExchangeResponseClient(dPoP, properties));
        // The subject token is the access token obtained through the OIDC login of the same user.
        tokenExchange.setSubjectTokenResolver(context -> {
            OAuth2AuthorizedClient login = authorizedClientService
                    .loadAuthorizedClient(LOGIN_REGISTRATION_ID, context.getPrincipal().getName());
            return login != null ? login.getAccessToken() : null;
        });

        OAuth2AuthorizedClientProvider provider = OAuth2AuthorizedClientProviderBuilder.builder()
                .authorizationCode()
                .refreshToken()
                .provider(tokenExchange)
                .build();

        DefaultOAuth2AuthorizedClientManager manager =
                new DefaultOAuth2AuthorizedClientManager(clientRegistrations, authorizedClients);
        manager.setAuthorizedClientProvider(provider);
        return manager;
    }

    private static RestClientTokenExchangeTokenResponseClient tokenExchangeResponseClient(DPoPProofFactory dPoP,
            PocClientProperties properties) {

        RestClientTokenExchangeTokenResponseClient client = new RestClientTokenExchangeTokenResponseClient();

        // DPoP proof for the token endpoint request -> Keycloak issues a DPoP-bound token.
        client.addHeadersConverter(grantRequest -> {
            URI tokenUri = URI.create(grantRequest.getClientRegistration().getProviderDetails().getTokenUri());
            HttpHeaders headers = new HttpHeaders();
            headers.set(DPoPProofFactory.DPOP_HEADER, dPoP.createProof(HttpMethod.POST, tokenUri, null));
            return headers;
        });

        // RFC 8693 "audience": only the Orders API should accept the exchanged token.
        client.addParametersConverter(grantRequest -> {
            MultiValueMap<String, String> parameters = new LinkedMultiValueMap<>();
            parameters.add("audience", properties.resourceServer().audience());
            return parameters;
        });

        OAuth2AccessTokenResponseHttpMessageConverter tokenResponseConverter = new OAuth2AccessTokenResponseHttpMessageConverter();
        tokenResponseConverter.setAccessTokenResponseConverter(new DPoPAwareAccessTokenResponseConverter());
        OAuth2ErrorResponseErrorHandler errorHandler = new OAuth2ErrorResponseErrorHandler();

        client.setRestClient(RestClient.builder()
                // Only what the token endpoint needs: form-encoded request, token response.
                .configureMessageConverters(converters -> converters
                        .addCustomConverter(new FormHttpMessageConverter())
                        .addCustomConverter(tokenResponseConverter))
                .defaultStatusHandler(HttpStatusCode::isError,
                        (request, response) -> errorHandler.handleError(request.getURI(), request.getMethod(), response))
                .build());
        return client;
    }
}
