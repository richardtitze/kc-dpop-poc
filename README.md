# Keycloak token exchange + DPoP POC (Spring Boot 4.2 / Spring Security 7.2)

A user logs in with OIDC through the Keycloak client `poc-client`. A **separate** Keycloak
client, `poc-exchange-client` (Standard token exchange on, **Require DPoP bound tokens** on),
then exchanges the user's access token for a **narrower, DPoP-bound** token (RFC 8693 +
RFC 9449). Both clients are used by the same `client-app`. It uses that token to call a resource
server, which **fully validates** both the token and the DPoP proof.

| Component | Port | Tech |
|---|---|---|
| Keycloak (realm `poc`) | 8180 | Keycloak 26.8.2, `start-dev`, realm imported from `keycloak/realm-poc.json` |
| `client-app` | 8080 | Spring Boot 4.2, Spring Security OAuth2 Client (oauth2Login, `TokenExchangeOAuth2AuthorizedClientProvider`), Thymeleaf |
| `resource-server` | 8081 | Spring Boot 4.2, Spring Security OAuth2 Resource Server (`.jwt()` + `.dPoP()`) |

## Flow

```mermaid
sequenceDiagram
    autonumber
    actor U as Browser (alice)
    participant C as client-app :8080
    participant K as Keycloak :8180
    participant R as resource-server :8081

    U->>C: GET /
    C->>K: Authorization code + PKCE as poc-client (scope=openid profile email)
    K-->>C: ID token + access token T1 (Bearer, azp=poc-client,<br/>aud=[poc-client, poc-exchange-client], no orders:read)
    Note over C: T1 = subject token
    C->>K: POST /token as poc-exchange-client<br/>grant_type=token-exchange<br/>subject_token=T1, scope=orders:read,<br/>audience=poc-resource-server<br/>DPoP: proof(htm=POST, htu=token endpoint)
    Note over K: poc-exchange-client requires DPoP:<br/>no valid proof = no token
    K-->>C: T2, token_type=DPoP, azp=poc-exchange-client<br/>aud=poc-resource-server, scope=orders:read, cnf.jkt=thumbprint(client key)
    C->>R: GET /api/orders<br/>Authorization: DPoP T2<br/>DPoP: proof(htm=GET, htu=/api/orders, ath=hash(T2))
    R->>K: JWKS (cached) + token introspection
    R-->>C: 200 orders
```

What the exchange changes:

| | Login token (T1) | Exchanged token (T2) |
|---|---|---|
| `token_type` | `Bearer` | `DPoP` |
| `azp` | `poc-client` | `poc-exchange-client` |
| `aud` | `poc-client`, `poc-exchange-client` | `poc-resource-server` only |
| `scope` | `openid profile email` | `orders:read profile email` |
| `cnf.jkt` | — | SHA-256 thumbprint of the client's DPoP public key |
| Accepted by the resource server | no | yes, but only together with a valid proof from the key holder |

## Run it

Prerequisites: Java 21+ (Boot 4.2 also supports 17), Maven 3.9+, Docker.

```bash
# 1. Keycloak with the realm pre-imported
#    (--import-realm skips realms that already exist: after changing realm-poc.json,
#     run `docker compose down` first so the container and its dev database are recreated)
docker compose up -d
#    wait for "Listening on: http://0.0.0.0:8080" in `docker compose logs -f keycloak`

# 2. Build both apps (also runs the offline DPoP proof tests)
mvn clean package

# 3. Resource server and client (two terminals)
mvn -pl resource-server spring-boot:run
mvn -pl client-app spring-boot:run      # needs Keycloak up: OIDC discovery at startup
```

Open <http://localhost:8080>, click **Log in with Keycloak** and sign in as `alice` / `alice`.

The page shows:

1. The **login access token** (subject token), decoded.
2. The **exchanged token**, decoded, with a badge confirming that `token_type == DPoP` and
   `cnf.jkt` equals this client's key thumbprint. **Force a new token exchange** drops the
   cached token so the next load exchanges again.
3. A **Keycloak-side table** with raw token endpoint calls:

| # | Scenario | Expected |
|---|---|---|
| K1 | `poc-exchange-client` exchanges without a DPoP proof | 4xx (Require DPoP bound tokens) |
| K2 | Same request with a valid proof | 200 |
| K3 | `poc-client` (token exchange disabled) tries the exchange | 4xx |

4. A live **scenario table** that calls the resource server correctly and in ten wrong ways:

| # | Scenario | Expected |
|---|---|---|
| 1 | Exchanged token + fresh DPoP proof | **200** |
| 2 | Same proof replayed (same `jti`) | 401 |
| 3 | Exchanged token downgraded to `Authorization: Bearer` | 401 |
| 4 | `Authorization: DPoP` without a `DPoP` header | 401 |
| 5 | Stolen token: proof signed with an attacker's key | 401 |
| 6 | Proof `htu` for another URL | 401 |
| 7 | Proof `htm` for another method | 401 |
| 8 | Proof `ath` for another token | 401 |
| 9 | Original login token as Bearer | 401 |
| 10 | Original login token + valid proof (not bound, wrong `aud`) | 401 |
| 11 | Valid DPoP call to an endpoint needing `orders:write` | 403 |

The `WWW-Authenticate` column shows why each one was rejected.

Keycloak admin console: <http://localhost:8180/admin> (`admin` / `admin`). To see the online
check work, log out alice's session there (Sessions → Sign out) and reload the client page.
Scenario 1 then fails with `401 … inactive` even though the JWT has not expired yet. Click
**Force a new token exchange** after logging back in.

## Resource server: what "full validation" means here

**DPoP proof** (Spring Security `DPoPAuthenticationProvider` / `DPoPProofJwtDecoderFactory`):
`typ=dpop+jwt`, asymmetric `alg`, signature verified with the embedded `jwk`, `htm`, `htu`,
`iat` freshness, `jti` replay cache, `ath` = hash of the presented token, and the proof key
thumbprint must equal the token's `cnf.jkt`.

**Access token** (`AccessTokenValidators` + `NimbusJwtDecoder`):

| Check | How |
|---|---|
| Signature | Keycloak JWKS, RS256 only |
| JOSE `typ` | `JWT` / `at+jwt` (a DPoP proof can't be passed off as an access token) |
| `exp`, `nbf` | `JwtTimestampValidator`, 30 s skew |
| `iss` | exact match `http://localhost:8180/realms/poc` |
| `iat` | present, not in the future |
| `aud` | contains `poc-resource-server` |
| `azp` | in the allow-list (`poc-exchange-client`) |
| Keycloak `typ` claim | `Bearer`/`DPoP`, which rejects ID, refresh and logout tokens |
| `sub` | present |
| `cnf.jkt` | present: only sender-constrained tokens are accepted |
| Revocation / session | RFC 7662 introspection: `active=true`, and `jti` and `cnf.jkt` match the local token (`poc.resource-server.introspection.enabled`) |
| Scheme | `Authorization: Bearer` is refused outright (RFC 9449 §7.2 downgrade protection) |
| Authorization | `SCOPE_orders:read` for `GET /api/orders`, `SCOPE_orders:write` for `/export` |

## Keycloak configuration (realm-poc.json)

- **`poc-client`** (login only): confidential, authorization code + PKCE S256,
  `fullScopeAllowed=false`, token exchange **disabled**, *Require DPoP bound tokens* **off**
  (Spring's browser login sends no DPoP proof). Default scopes `basic profile email`, no
  optional scopes, so it can never obtain `orders:read` itself. Two audience mappers put
  `poc-client` **and `poc-exchange-client`** into `aud` of the login token. Keycloak only lets
  a client exchange a subject token whose `aud` contains that client, so this mapper is what
  permits the exchange.
- **`poc-exchange-client`** (token exchange only): confidential, no browser flows,
  `standard.token.exchange.enabled=true`, **`dpop.bound.access.tokens=true`** (*Require DPoP
  bound tokens*). Every token request from it must carry a valid DPoP proof, so Keycloak can
  only issue it sender-constrained tokens. Default scopes `basic profile email`, optional
  `orders:read`. With token exchange, the issued token's scopes come from the *requester*, so
  `orders:read` lives here.
- **`orders:read` client scope**: an audience mapper adds `poc-resource-server`. Keycloak's
  `audience` parameter can only *filter* audiences that come from scopes or roles, so the
  exchange asks for `scope=orders:read` **and** `audience=poc-resource-server`.
- **`poc-resource-server`**: confidential client with no flows. It exists as an audience target
  and as the identity used for token introspection. Its `allowed-clients` (checked against
  `azp`) is `poc-exchange-client`, so tokens issued to the login client are rejected even if
  they somehow carried the right audience.
- The subject token is a plain Bearer token. Keycloak's standard token exchange only accepts a
  DPoP-bound subject token from the same client it was issued to. If you ever make the login
  token DPoP-bound, `poc-exchange-client` could no longer exchange it.
  See [docs/keycloak-token-exchange-dpop.md](docs/keycloak-token-exchange-dpop.md) for the full
  mechanics of this rule.
- The realm defines its own client scopes (`basic`, `profile`, `email`, `orders:read`). When a
  realm import contains `clientScopes`, Keycloak creates no built-in scopes, so `basic`
  (which carries the `sub` mapper) is defined explicitly.

## Code map

```
client-app/
  SecurityConfig                 oauth2Login + PKCE, OIDC RP-initiated logout
  exchange/TokenExchangeConfig   TokenExchangeOAuth2AuthorizedClientProvider (as poc-exchange-client):
                                   subject token = poc-client's login access token,
                                   DPoP header + audience param on the token request
  exchange/DPoPAwareAccessTokenResponseConverter   maps token_type=DPoP explicitly
  exchange/TokenExchangeProbe    raw exchange calls showing what Keycloak enforces (K1-K3)
  dpop/DPoPProofFactory          EC P-256 key, proofs via NimbusJwtEncoder (htm/htu/iat/jti/ath)
  api/OrdersApiClient            happy path + attack scenarios
  web/DemoController, TokenView  demo page
resource-server/
  security/SecurityConfig        .jwt() + .dPoP(), Bearer scheme rejected, scope rules
  security/AccessTokenValidators full claim validation chain
  security/IntrospectionValidator online active check
  security/RejectBearerSchemeTokenResolver
  web/OrdersController
```

## POC shortcuts (what to change for production)

- **DPoP key**: one in-memory key per client-app instance, regenerated on restart (cached
  exchanged tokens then stop working; click *Force a new token exchange*). In production, use
  a per-session or per-instance key from a KMS/HSM. Clustered instances must share the key or
  keep the token with its key.
- **Replay cache**: Spring's default `jti` cache is in memory, so it only works on a single
  node. Behind several resource-server replicas, plug in a shared `DPoPProofReplayValidator`.
- **DPoP nonces** (RFC 9449 §8/9) are not used. Neither Keycloak's defaults nor Spring's
  resource server require them.
- **`htu` behind proxies**: the resource server compares `htu` with the URL it sees. Behind a
  reverse proxy, configure forwarded headers (`server.forward-headers-strategy`) so the
  scheme, host and port match what the client signed.
- **Introspection on every request** makes revocation take effect immediately but costs a round
  trip. Cache it briefly, or turn it off and rely on short token lifetimes.
- HTTP everywhere, secrets in YAML, Keycloak dev mode with in-memory storage.

## Versions and references

Spring Boot 4.2.0 (Spring Security 7.2, Spring Framework 7.1) · Keycloak 26.8.2 · Java 21.

- Keycloak: [Token exchange](https://www.keycloak.org/securing-apps/token-exchange),
  [DPoP](https://www.keycloak.org/securing-apps/dpop)
- Spring Security: [DPoP-bound access tokens](https://docs.spring.io/spring-security/reference/servlet/oauth2/resource-server/dpop-tokens.html)
- RFC 8693 (token exchange), RFC 9449 (DPoP), RFC 7638 (JWK thumbprint), RFC 7662 (introspection)
