package com.example.poc.client.api;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;

import com.example.poc.client.PocClientProperties;
import com.example.poc.client.dpop.DPoPProofFactory;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

/**
 * Calls the Orders API the right way - and in a number of wrong ways, to show that the
 * resource server rejects each of them.
 */
@Component
public class OrdersApiClient {

    private final RestClient restClient = RestClient.create();
    private final DPoPProofFactory dPoP;
    /** Simulates an attacker who stole the access token but not the private key. */
    private final DPoPProofFactory attacker = DPoPProofFactory.withNewKey();
    private final URI ordersUri;
    private final URI exportUri;

    public OrdersApiClient(DPoPProofFactory dPoP, PocClientProperties properties) {
        this.dPoP = dPoP;
        this.ordersUri = URI.create(properties.resourceServer().baseUrl() + "/api/orders");
        this.exportUri = URI.create(properties.resourceServer().baseUrl() + "/api/orders/export");
    }

    public List<ScenarioResult> runScenarios(String loginToken, String exchangedToken) {
        List<ScenarioResult> results = new ArrayList<>();
        String auth = "DPoP " + exchangedToken;
        String proof = this.dPoP.createProof(HttpMethod.GET, this.ordersUri, exchangedToken);

        results.add(call("1. Happy path",
                "Exchanged DPoP-bound token + fresh DPoP proof (htm, htu, ath, signed with the bound key)",
                200, this.ordersUri, auth, proof));
        results.add(call("2. Replayed proof",
                "Identical request re-sent with the same DPoP proof (same jti)",
                401, this.ordersUri, auth, proof));
        results.add(call("3. Downgrade to Bearer",
                "Exchanged token sent as 'Authorization: Bearer' without a proof",
                401, this.ordersUri, "Bearer " + exchangedToken, null));
        results.add(call("4. Missing proof",
                "'Authorization: DPoP' but no DPoP header",
                401, this.ordersUri, auth, null));
        results.add(call("5. Stolen token",
                "Exchanged token + well-formed proof signed with an attacker's key (jkt != cnf.jkt)",
                401, this.ordersUri, auth, this.attacker.createProof(HttpMethod.GET, this.ordersUri, exchangedToken)));
        results.add(call("6. Proof for another URL",
                "Proof htu = /api/orders/export, request goes to /api/orders",
                401, this.ordersUri, auth, this.dPoP.createProof(HttpMethod.GET, this.exportUri, exchangedToken)));
        results.add(call("7. Proof for another method",
                "Proof htm = POST, request is GET",
                401, this.ordersUri, auth, this.dPoP.createProof(HttpMethod.POST, this.ordersUri, exchangedToken)));
        results.add(call("8. Proof for another token",
                "Proof ath = hash of the login token, request carries the exchanged token",
                401, this.ordersUri, auth, this.dPoP.createProof(HttpMethod.GET, this.ordersUri, loginToken)));
        results.add(call("9. Login token as Bearer",
                "Original OIDC login access token (never exchanged)",
                401, this.ordersUri, "Bearer " + loginToken, null));
        results.add(call("10. Login token with DPoP proof",
                "Original login token + valid proof: not bound (no cnf.jkt), wrong aud, no orders:read",
                401, this.ordersUri, "DPoP " + loginToken, this.dPoP.createProof(HttpMethod.GET, this.ordersUri, loginToken)));
        results.add(call("11. Insufficient scope",
                "Valid DPoP request to /api/orders/export, which requires orders:write",
                403, this.exportUri, auth, this.dPoP.createProof(HttpMethod.GET, this.exportUri, exchangedToken)));
        return results;
    }

    private ScenarioResult call(String name, String description, int expectedStatus, URI uri,
            String authorization, String dPoPProof) {
        try {
            ResponseEntity<String> response = this.restClient.get()
                    .uri(uri)
                    .headers(headers -> {
                        if (authorization != null) {
                            headers.set(HttpHeaders.AUTHORIZATION, authorization);
                        }
                        if (dPoPProof != null) {
                            headers.set(DPoPProofFactory.DPOP_HEADER, dPoPProof);
                        }
                    })
                    .retrieve()
                    // Don't throw on 4xx - we want to show the status and WWW-Authenticate.
                    .onStatus(status -> true, (request, resp) -> { })
                    .toEntity(String.class);
            return new ScenarioResult(name, description, expectedStatus, response.getStatusCode().value(),
                    response.getHeaders().getFirst(HttpHeaders.WWW_AUTHENTICATE), response.getBody());
        }
        catch (RestClientException ex) {
            return new ScenarioResult(name, description, expectedStatus, 0, null,
                    "Request failed: " + ex.getMessage());
        }
    }

    /**
     * @param expected exact status ("200", "401") or a status class ("4xx")
     */
    public record ScenarioResult(String name, String description, String expected, int actualStatus,
            String wwwAuthenticate, String body) {

        public ScenarioResult(String name, String description, int expectedStatus, int actualStatus,
                String wwwAuthenticate, String body) {
            this(name, description, String.valueOf(expectedStatus), actualStatus, wwwAuthenticate, body);
        }

        public boolean passed() {
            String actual = String.valueOf(this.actualStatus);
            if (this.expected.endsWith("xx")) {
                return actual.length() == 3 && actual.charAt(0) == this.expected.charAt(0);
            }
            return this.expected.equals(actual);
        }
    }
}
