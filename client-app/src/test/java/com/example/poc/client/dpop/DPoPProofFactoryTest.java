package com.example.poc.client.dpop;

import java.net.URI;
import java.util.Map;

import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;

import org.springframework.http.HttpMethod;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Offline checks that proofs follow RFC 9449 §4.2 - no Keycloak needed.
 */
class DPoPProofFactoryTest {

    private final DPoPProofFactory factory = DPoPProofFactory.withNewKey();

    @Test
    void proofIsWellFormedAndSignedWithEmbeddedPublicKey() throws Exception {
        URI uri = URI.create("http://localhost:8081/api/orders?page=2#frag");
        SignedJWT proof = SignedJWT.parse(this.factory.createProof(HttpMethod.GET, uri, "access-token-value"));

        JWSHeader header = proof.getHeader();
        assertEquals("dpop+jwt", header.getType().getType());
        assertEquals("ES256", header.getAlgorithm().getName());
        JWK jwk = header.getJWK();
        assertNotNull(jwk);
        assertFalse(jwk.isPrivate(), "proof must only carry the public key");
        assertTrue(proof.verify(new ECDSAVerifier((ECKey) jwk)));

        Map<String, Object> claims = proof.getJWTClaimsSet().toJSONObject();
        assertEquals("GET", claims.get("htm"));
        assertEquals("http://localhost:8081/api/orders", claims.get("htu"), "query and fragment stripped");
        assertNotNull(claims.get("jti"));
        assertNotNull(claims.get("iat"));
        assertEquals(DPoPProofFactory.sha256Base64Url("access-token-value"), claims.get("ath"));

        assertEquals(this.factory.thumbprint(), jwk.computeThumbprint().toString());
    }

    @Test
    void tokenEndpointProofHasNoAthAndUniqueJti() throws Exception {
        URI tokenUri = URI.create("http://localhost:8180/realms/poc/protocol/openid-connect/token");
        SignedJWT first = SignedJWT.parse(this.factory.createProof(HttpMethod.POST, tokenUri, null));
        SignedJWT second = SignedJWT.parse(this.factory.createProof(HttpMethod.POST, tokenUri, null));

        assertNull(first.getJWTClaimsSet().getClaim("ath"));
        assertNotEquals(first.getJWTClaimsSet().getJWTID(), second.getJWTClaimsSet().getJWTID());
    }

    @Test
    void athMatchesRfc9449Example() {
        // RFC 9449 §7.1 example access token and its ath value
        assertEquals("fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo",
                DPoPProofFactory.sha256Base64Url("Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU"));
    }
}
