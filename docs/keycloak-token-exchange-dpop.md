# Keycloak token exchange + DPoP: subject-token rules

A deep dive into a subtle but important rule in Keycloak's standard token-exchange (RFC 8693)
implementation: **a DPoP-bound subject token can only be used by the client it was issued to.**

## The two rules for a `subject_token`

When you send a token-exchange request, Keycloak applies different checks depending on whether the
subject token is **sender-constrained** (DPoP-bound / mTLS-bound) or a plain **Bearer** token.

### Rule 1 — plain Bearer subject token (the general audience check)

> The `subject_token` sent to the token exchange endpoint must have the requester client set as an
> audience in the `aud` claim. Otherwise, the request would be rejected.

So any client that can *present* a Bearer token whose `aud` includes it may use it. There is no
proof-of-possession requirement, because a Bearer token has no key binding.

### Rule 2 — sender-constrained (DPoP-bound) subject token (the stricter check)

From the Keycloak DPoP guide, verbatim:

> Standard Token Exchange supports DPoP-bound tokens as `subject_token` under specific conditions:
>
> - The client performing the token exchange request **must be the same client** that the
>   `subject_token` was issued for (the `azp` claim must match the requester client ID).
> - The client must include a valid DPoP proof in the exchange request, signed with the same key
>   that was used to bind the original token. Keycloak verifies that the DPoP key thumbprint matches
>   the `cnf.jkt` claim in the subject token.

And from the token-exchange guide:

> Sender-constrained tokens can be used as `subject_token` **only when the requesting client is the
> same client that the token was originally issued for**. The client must also provide valid proof of
> possession: a DPoP proof for DPoP-bound tokens, or the matching client certificate for mTLS-bound
> tokens. If the client does not match or the proof is missing/invalid, the request is rejected.

## Why "issued to the same client" is effectively a cryptographic lock

A DPoP-bound token carries a `cnf.jkt` claim — the thumbprint of the public key it was bound to. To
*use* that token (including presenting it as a `subject_token`), you must also send a DPoP proof
**signed with the matching private key**, and Keycloak checks that the proof's key thumbprint equals
the token's `cnf.jkt`.

So the rule is not really a policy that could be waived — it is enforced by the math. **Only the
holder of the private key can produce a valid proof for that token.** Since the private key never
leaves the client that was issued the token, "the same client it was issued to" and "the only client
that can use it" are the same thing. No other client can masquerade as the issuer, because it does
not have the key.

## What this means for this POC

This is exactly why the realm is configured the way it is (see `keycloak/realm-poc.json`):

- **`poc-client`** has `dpop.bound.access.tokens: false`, and Spring's browser login (`oauth2Login`)
  sends **no** DPoP proof. So the login token **T1 is a plain Bearer token** — no `cnf.jkt`, no
  binding.
- Because T1 is *not* sender-constrained, **Rule 1** applies, not Rule 2. The only requirement is
  that `poc-exchange-client` appears in T1's `aud` — which is precisely what the two audience mappers
  in `realm-poc.json` arrange.
- So `poc-exchange-client` can pick up T1 and exchange it, because it knows the token and there is no
  proof-of-possession gate on it.

And that is the consequence the README warns about:

> If you ever make the login token DPoP-bound, `poc-exchange-client` could no longer exchange it.

If you flipped `dpop.bound.access.tokens` to `true` on `poc-client`, then T1 would be bound to
**poc-client's** key. For `poc-exchange-client` to use T1 as a `subject_token`, it would have to sign
a DPoP proof with **poc-client's private key** — which it does not have (each client generates its
own key). Keycloak's `cnf.jkt` check would fail and the exchange would be rejected.

## The takeaway in one line

A DPoP-bound token is only usable by the client that holds its private key. Keycloak enforces this in
token exchange by requiring the requester to be the issuing client (`azp` match) *and* to present a
valid proof signed with the bound key — so a DPoP-bound subject token can never be handed to a
*different* client to exchange. The POC sidesteps this by keeping the login token as plain Bearer,
where the only gate is the audience check.

## Related references

- Keycloak: [Token exchange](https://www.keycloak.org/securing-apps/token-exchange)
- Keycloak: [DPoP](https://www.keycloak.org/securing-apps/dpop)
- RFC 8693 (token exchange), RFC 9449 (DPoP), RFC 8705 (mTLS-bound tokens)