package com.example.poc.client.dpop;

import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;

import org.springframework.http.HttpMethod;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

/**
 * Creates DPoP proof JWTs (RFC 9449 §4) with Spring Security's {@link NimbusJwtEncoder}.
 *
 * <p>Holds one EC P-256 key pair. The private key never leaves this object; the public key is
 * embedded in every proof's {@code jwk} header, and its RFC 7638 thumbprint ends up as
 * {@code cnf.jkt} in the access token Keycloak issues.
 */
public final class DPoPProofFactory {

    public static final String DPOP_HEADER = "DPoP";

    private final ECKey key;
    private final JwtEncoder encoder;

    private DPoPProofFactory(ECKey key) {
        this.key = key;
        this.encoder = new NimbusJwtEncoder(new ImmutableJWKSet<>(new JWKSet(key)));
    }

    /** A factory with a freshly generated, in-memory EC P-256 key. */
    public static DPoPProofFactory withNewKey() {
        try {
            return new DPoPProofFactory(new ECKeyGenerator(Curve.P_256)
                    .keyUse(KeyUse.SIGNATURE)
                    .generate());
        }
        catch (JOSEException ex) {
            throw new IllegalStateException("Unable to generate DPoP key", ex);
        }
    }

    /**
     * @param method      HTTP method of the request the proof is for ({@code htm})
     * @param targetUri   target URI; query and fragment are stripped ({@code htu})
     * @param accessToken if non-null, its hash is added as {@code ath} (required at resource servers)
     */
    public String createProof(HttpMethod method, URI targetUri, String accessToken) {
        JwsHeader header = JwsHeader.with(SignatureAlgorithm.ES256)
                .type("dpop+jwt")
                .jwk(this.key.toPublicJWK().toJSONObject())
                .build();

        JwtClaimsSet.Builder claims = JwtClaimsSet.builder()
                .id(UUID.randomUUID().toString())
                .issuedAt(Instant.now())
                .claim("htm", method.name())
                .claim("htu", htu(targetUri));
        if (accessToken != null) {
            claims.claim("ath", sha256Base64Url(accessToken));
        }
        return this.encoder.encode(JwtEncoderParameters.from(header, claims.build())).getTokenValue();
    }

    /** RFC 7638 JWK SHA-256 thumbprint - what Keycloak puts in {@code cnf.jkt}. */
    public String thumbprint() {
        try {
            return this.key.computeThumbprint().toString();
        }
        catch (JOSEException ex) {
            throw new IllegalStateException(ex);
        }
    }

    static String htu(URI uri) {
        try {
            return new URI(uri.getScheme(), uri.getAuthority(), uri.getPath(), null, null).toString();
        }
        catch (URISyntaxException ex) {
            throw new IllegalArgumentException("Invalid DPoP target URI " + uri, ex);
        }
    }

    static String sha256Base64Url(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        }
        catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException(ex);
        }
    }
}
