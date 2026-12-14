package com.example.poc.client.web;

import com.example.poc.client.api.OrdersApiClient;
import java.util.List;

import com.example.poc.client.dpop.DPoPProofFactory;
import com.example.poc.client.exchange.TokenExchangeProbe;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.client.OAuth2AuthorizeRequest;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthorizationException;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.client.RestClientException;

import static com.example.poc.client.exchange.TokenExchangeConfig.EXCHANGE_REGISTRATION_ID;
import static com.example.poc.client.exchange.TokenExchangeConfig.LOGIN_REGISTRATION_ID;

@Controller
class DemoController {

    private static final Logger log = LoggerFactory.getLogger(DemoController.class);

    private final OAuth2AuthorizedClientManager authorizedClientManager;
    private final OAuth2AuthorizedClientRepository authorizedClientRepository;
    private final DPoPProofFactory dPoP;
    private final OrdersApiClient ordersApi;
    private final TokenExchangeProbe exchangeProbe;

    DemoController(OAuth2AuthorizedClientManager authorizedClientManager,
            OAuth2AuthorizedClientRepository authorizedClientRepository,
            DPoPProofFactory dPoP, OrdersApiClient ordersApi, TokenExchangeProbe exchangeProbe) {
        this.authorizedClientManager = authorizedClientManager;
        this.authorizedClientRepository = authorizedClientRepository;
        this.dPoP = dPoP;
        this.ordersApi = ordersApi;
        this.exchangeProbe = exchangeProbe;
    }

    @GetMapping("/")
    String index(@AuthenticationPrincipal OidcUser user, Authentication authentication,
            HttpServletRequest request, HttpServletResponse response, Model model) {
        if (user == null) {
            return "index";
        }
        model.addAttribute("username", user.getPreferredUsername());
        model.addAttribute("dpopThumbprint", this.dPoP.thumbprint());

        try {
            // Step 1: access token from the OIDC login (refreshed by Spring Security if expired).
            OAuth2AuthorizedClient login = authorize(LOGIN_REGISTRATION_ID, authentication, request, response);
            OAuth2AccessToken loginToken = login.getAccessToken();
            model.addAttribute("loginToken", TokenView.of(loginToken));

            // Step 2: RFC 8693 token exchange with a DPoP proof (cached until it expires).
            OAuth2AuthorizedClient exchanged = authorize(EXCHANGE_REGISTRATION_ID, authentication, request, response);
            TokenView exchangedView = TokenView.of(exchanged.getAccessToken());
            model.addAttribute("exchangedToken", exchangedView);
            model.addAttribute("bound", OAuth2AccessToken.TokenType.DPOP.equals(exchanged.getAccessToken().getTokenType())
                    && this.dPoP.thumbprint().equals(exchangedView.jkt()));

            // What Keycloak enforces on the exchange itself.
            model.addAttribute("exchangeResults", List.of(
                    this.exchangeProbe.exchangeWithoutDPoP(loginToken.getTokenValue()),
                    this.exchangeProbe.exchangeWithDPoP(loginToken.getTokenValue()),
                    this.exchangeProbe.exchangeByLoginClient(loginToken.getTokenValue())));

            // Step 3: call the resource server - correctly, then with a set of attacks.
            model.addAttribute("results", this.ordersApi.runScenarios(
                    loginToken.getTokenValue(), exchanged.getAccessToken().getTokenValue()));
        }
        catch (OAuth2AuthorizationException | RestClientException ex) {
            log.warn("Demo failed", ex);
            model.addAttribute("error", ex.getMessage());
        }
        return "index";
    }

    /** Drops the cached exchanged token so the next page load performs a new token exchange. */
    @PostMapping("/exchange/reset")
    String resetExchange(Authentication authentication, HttpServletRequest request, HttpServletResponse response) {
        this.authorizedClientRepository.removeAuthorizedClient(EXCHANGE_REGISTRATION_ID, authentication, request, response);
        return "redirect:/";
    }

    private OAuth2AuthorizedClient authorize(String registrationId, Authentication authentication,
            HttpServletRequest request, HttpServletResponse response) {
        OAuth2AuthorizeRequest authorizeRequest = OAuth2AuthorizeRequest.withClientRegistrationId(registrationId)
                .principal(authentication)
                .attribute(HttpServletRequest.class.getName(), request)
                .attribute(HttpServletResponse.class.getName(), response)
                .build();
        OAuth2AuthorizedClient client = this.authorizedClientManager.authorize(authorizeRequest);
        if (client == null) {
            throw new IllegalStateException("No authorized client for " + registrationId);
        }
        return client;
    }
}
