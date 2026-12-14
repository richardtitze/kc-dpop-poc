package com.example.poc.client.exchange;

import java.net.URI;
import java.util.function.Consumer;

import com.example.poc.client.PocClientProperties;
import com.example.poc.client.api.OrdersApiClient.ScenarioResult;
import com.example.poc.client.dpop.DPoPProofFactory;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

/**
 * Sends hand-built token exchange requests to Keycloak to show what the authorization server
 * enforces - independent of Spring's token exchange machinery. Results are never used to
 * call anything.
 */
@Component
public class TokenExchangeProbe {

    private static final String TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
    private static final String ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";

    private final RestClient restClient = RestClient.create();
    private final ClientRegistration exchangeRegistration;
    private final ClientRegistration loginRegistration;
    private final DPoPProofFactory dPoP;
    private final String audience;

    public TokenExchangeProbe(ClientRegistrationRepository registrations, DPoPProofFactory dPoP,
            PocClientProperties properties) {
        this.exchangeRegistration = registrations.findByRegistrationId(TokenExchangeConfig.EXCHANGE_REGISTRATION_ID);
        this.loginRegistration = registrations.findByRegistrationId(TokenExchangeConfig.LOGIN_REGISTRATION_ID);
        this.dPoP = dPoP;
        this.audience = properties.resourceServer().audience();
    }

    /** poc-exchange-client has "Require DPoP bound tokens" on: no proof, no token. */
    public ScenarioResult exchangeWithoutDPoP(String subjectToken) {
        return exchange("K1. Exchange without DPoP proof",
                "poc-exchange-client exchanges the login token but sends no DPoP header "
                        + "(client has 'Require DPoP bound tokens' on)",
                "4xx", this.exchangeRegistration, subjectToken, headers -> { });
    }

    /** Same request with a valid proof - must succeed, proves the previous failure is about DPoP only. */
    public ScenarioResult exchangeWithDPoP(String subjectToken) {
        URI tokenUri = URI.create(this.exchangeRegistration.getProviderDetails().getTokenUri());
        return exchange("K2. Same exchange with DPoP proof",
                "Identical request plus a valid DPoP proof for the token endpoint",
                "200", this.exchangeRegistration, subjectToken,
                headers -> headers.set(DPoPProofFactory.DPOP_HEADER,
                        this.dPoP.createProof(HttpMethod.POST, tokenUri, null)));
    }

    /** The login client itself has standard token exchange disabled. */
    public ScenarioResult exchangeByLoginClient(String subjectToken) {
        URI tokenUri = URI.create(this.loginRegistration.getProviderDetails().getTokenUri());
        return exchange("K3. Exchange by the login client",
                "poc-client (standard token exchange disabled) tries the same exchange, with a DPoP proof",
                "4xx", this.loginRegistration, subjectToken,
                headers -> headers.set(DPoPProofFactory.DPOP_HEADER,
                        this.dPoP.createProof(HttpMethod.POST, tokenUri, null)));
    }

    private ScenarioResult exchange(String name, String description, String expectedStatus,
            ClientRegistration client, String subjectToken, Consumer<HttpHeaders> extraHeaders) {
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", TOKEN_EXCHANGE);
        form.add("subject_token", subjectToken);
        form.add("subject_token_type", ACCESS_TOKEN_TYPE);
        form.add("requested_token_type", ACCESS_TOKEN_TYPE);
        form.add("scope", "orders:read");
        form.add("audience", this.audience);
        try {
            ResponseEntity<String> response = this.restClient.post()
                    .uri(client.getProviderDetails().getTokenUri())
                    .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    .accept(MediaType.APPLICATION_JSON)
                    .headers(headers -> {
                        headers.setBasicAuth(client.getClientId(), client.getClientSecret());
                        extraHeaders.accept(headers);
                    })
                    .body(form)
                    .retrieve()
                    .onStatus(status -> true, (request, resp) -> { })
                    .toEntity(String.class);
            return new ScenarioResult(name, description, expectedStatus, response.getStatusCode().value(),
                    null, abbreviateTokens(response.getBody()));
        }
        catch (RestClientException ex) {
            return new ScenarioResult(name, description, expectedStatus, 0, null, "Request failed: " + ex.getMessage());
        }
    }

    /** Don't print a full freshly minted token on the page. */
    private static String abbreviateTokens(String body) {
        if (body == null) {
            return null;
        }
        return body.replaceAll("(\"access_token\"\\s*:\\s*\"[^\"]{24})[^\"]*\"", "$1…\"");
    }
}
