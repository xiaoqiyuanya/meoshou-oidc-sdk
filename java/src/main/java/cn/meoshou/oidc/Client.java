package cn.meoshou.oidc;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.source.RemoteJWKSet;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SimpleSecurityContext;
import com.nimbusds.jose.util.DefaultResourceRetriever;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import com.nimbusds.oauth2.sdk.AuthorizationCode;
import com.nimbusds.oauth2.sdk.AuthorizationCodeGrant;
import com.nimbusds.oauth2.sdk.RefreshTokenGrant;
import com.nimbusds.oauth2.sdk.ResponseType;
import com.nimbusds.oauth2.sdk.Scope;
import com.nimbusds.oauth2.sdk.TokenRequest;
import com.nimbusds.oauth2.sdk.TokenResponse;
import com.nimbusds.oauth2.sdk.auth.ClientSecretBasic;
import com.nimbusds.oauth2.sdk.auth.Secret;
import com.nimbusds.oauth2.sdk.http.HTTPRequest;
import com.nimbusds.oauth2.sdk.http.HTTPResponse;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.State;
import com.nimbusds.oauth2.sdk.pkce.CodeChallengeMethod;
import com.nimbusds.oauth2.sdk.pkce.CodeVerifier;
import com.nimbusds.oauth2.sdk.token.AccessToken;
import com.nimbusds.oauth2.sdk.token.BearerAccessToken;
import com.nimbusds.oauth2.sdk.token.RefreshToken;
import com.nimbusds.openid.connect.sdk.AuthenticationRequest;
import com.nimbusds.openid.connect.sdk.Nonce;
import com.nimbusds.openid.connect.sdk.OIDCTokenResponse;
import com.nimbusds.openid.connect.sdk.OIDCTokenResponseParser;
import com.nimbusds.openid.connect.sdk.UserInfoRequest;
import com.nimbusds.openid.connect.sdk.UserInfoResponse;
import com.nimbusds.openid.connect.sdk.UserInfoSuccessResponse;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import com.nimbusds.openid.connect.sdk.token.OIDCTokens;

import java.net.URI;
import java.net.HttpURLConnection;
import java.net.URL;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/** Server-side OIDC relying-party client for a Meoshou confidential client. */
public final class Client {
    private static final int HTTP_TIMEOUT_MILLIS = Math.toIntExact(Config.DEFAULT_HTTP_TIMEOUT.toMillis());
    private static final int MAX_JWKS_RESPONSE_BYTES = 1_048_576;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final Config config;
    private final URI authorizationEndpoint;
    private final URI tokenEndpoint;
    private final URI userInfoEndpoint;
    private final DefaultJWTProcessor<SimpleSecurityContext> idTokenProcessor;

    private Client(
            Config config,
            URI authorizationEndpoint,
            URI tokenEndpoint,
            URI userInfoEndpoint,
            DefaultJWTProcessor<SimpleSecurityContext> idTokenProcessor
    ) {
        this.config = config;
        this.authorizationEndpoint = authorizationEndpoint;
        this.tokenEndpoint = tokenEndpoint;
        this.userInfoEndpoint = userInfoEndpoint;
        this.idTokenProcessor = idTokenProcessor;
    }

    public static Client discover(Config config) throws OidcException {
        if (config == null) {
            throw new InvalidConfigurationException("config is required");
        }
        try {
            OIDCProviderMetadata metadata = OIDCProviderMetadata.resolve(
                    new Issuer(config.issuerUri()),
                    Client::configure
            );
            if (metadata.getIssuer() == null || !config.issuerUri().toString().equals(metadata.getIssuer().getValue())) {
                throw new InvalidConfigurationException("discovery issuer does not match configured issuer");
            }
            URI authorizationEndpoint = discoveredEndpoint(metadata.getAuthorizationEndpointURI(), "authorization endpoint");
            URI tokenEndpoint = discoveredEndpoint(metadata.getTokenEndpointURI(), "token endpoint");
            URI userInfoEndpoint = discoveredEndpoint(metadata.getUserInfoEndpointURI(), "userinfo endpoint");
            URI jwksEndpoint = discoveredEndpoint(metadata.getJWKSetURI(), "JWKS endpoint");
            if (metadata.getIDTokenJWSAlgs() == null || !metadata.getIDTokenJWSAlgs().contains(JWSAlgorithm.RS256)) {
                throw new InvalidConfigurationException("provider must support RS256 ID tokens");
            }

            DefaultResourceRetriever retriever = new NoRedirectResourceRetriever(
                    HTTP_TIMEOUT_MILLIS,
                    HTTP_TIMEOUT_MILLIS,
                    MAX_JWKS_RESPONSE_BYTES
            );
            RemoteJWKSet<SimpleSecurityContext> jwks = new RemoteJWKSet<>(jwksEndpoint.toURL(), retriever);
            DefaultJWTProcessor<SimpleSecurityContext> processor = new DefaultJWTProcessor<>();
            processor.setJWSKeySelector(new JWSVerificationKeySelector<>(JWSAlgorithm.RS256, jwks));

            return new Client(config, authorizationEndpoint, tokenEndpoint, userInfoEndpoint, processor);
        } catch (InvalidConfigurationException exception) {
            throw exception;
        } catch (Exception exception) {
            throw new OidcException("OIDC discovery failed");
        }
    }

    public AuthorizationRequest beginAuthorization() throws OidcException {
        return beginAuthorization("");
    }

    public AuthorizationRequest beginAuthorization(String provider) throws OidcException {
        String normalizedProvider = normalizeProvider(provider);
        String state = randomValue(32);
        String nonce = randomValue(32);
        String verifierValue = randomValue(64);
        try {
            CodeVerifier verifier = new CodeVerifier(verifierValue);
            AuthenticationRequest.Builder builder = new AuthenticationRequest.Builder(
                    ResponseType.CODE,
                    new Scope(config.scopes().toArray(String[]::new)),
                    new ClientID(config.clientId()),
                    config.redirectUri()
            )
                    .endpointURI(authorizationEndpoint)
                    .state(new State(state))
                    .nonce(new Nonce(nonce))
                    .codeChallenge(verifier, CodeChallengeMethod.S256);
            if (!normalizedProvider.isEmpty()) {
                builder.customParameter("provider", normalizedProvider);
            }
            AuthenticationRequest request = builder.build();
            return new AuthorizationRequest(request.toURI(), state, nonce, verifierValue);
        } catch (Exception exception) {
            throw new OidcException("could not create OIDC authorization request");
        }
    }

    private static String normalizeProvider(String provider) throws InvalidConfigurationException {
        if (provider == null) {
            return "";
        }
        String value = provider.trim();
        if (value.isEmpty()) {
            return "";
        }
        if (!value.matches("^[a-z][a-z0-9_]{0,31}$")) {
            throw new InvalidConfigurationException("provider must be a lowercase platform code such as github or yuu");
        }
        return value;
    }

    public TokenSet exchange(AuthorizationRequest transaction, URI callbackUri) throws OidcException {
        String code = authorizationCode(transaction, callbackUri);
        try {
            OIDCTokenResponse response = requestTokens(new AuthorizationCodeGrant(
                    new AuthorizationCode(code),
                    config.redirectUri(),
                    new CodeVerifier(transaction.codeVerifier())
            ));
            return toTokenSet(response, transaction.nonce(), true, null);
        } catch (OidcException exception) {
            throw exception;
        } catch (Exception exception) {
            throw new OidcException("OIDC authorization-code exchange failed");
        }
    }

    public TokenSet refresh(String refreshToken) throws OidcException {
        if (refreshToken == null || refreshToken.trim().isEmpty()) {
            throw new InvalidConfigurationException("refresh token is required");
        }
        try {
            OIDCTokenResponse response = requestTokens(new RefreshTokenGrant(new RefreshToken(refreshToken)));
            return toTokenSet(response, null, false, refreshToken);
        } catch (OidcException exception) {
            throw exception;
        } catch (Exception exception) {
            throw new OidcException("OIDC token refresh failed");
        }
    }

    public UserInfo userInfo(String accessToken) throws OidcException {
        if (accessToken == null || accessToken.trim().isEmpty()) {
            throw new InvalidConfigurationException("access token is required");
        }
        try {
            HTTPRequest request = new UserInfoRequest(userInfoEndpoint, new BearerAccessToken(accessToken)).toHTTPRequest();
            configure(request);
            HTTPResponse response = request.send();
            UserInfoResponse parsed = UserInfoResponse.parse(response);
            if (!(parsed instanceof UserInfoSuccessResponse success) || success.getUserInfo() == null) {
                throw new OidcException("OIDC userinfo request failed");
            }
            com.nimbusds.openid.connect.sdk.claims.UserInfo claims = success.getUserInfo();
            if (claims.getSubject() == null || claims.getSubject().getValue().trim().isEmpty()) {
                throw new OidcException("OIDC userinfo response is invalid");
            }
            return new UserInfo(
                    claims.getSubject().getValue(),
                    claims.getName(),
                    claims.getPicture() == null ? null : claims.getPicture().toString()
            );
        } catch (OidcException exception) {
            throw exception;
        } catch (Exception exception) {
            throw new OidcException("OIDC userinfo request failed");
        }
    }

    private static URI discoveredEndpoint(URI value, String label) throws InvalidConfigurationException {
        if (value == null) {
            throw new InvalidConfigurationException(label + " is missing from discovery metadata");
        }
        return Urls.parseSecureUri(value.toString(), false, label);
    }

    private String authorizationCode(AuthorizationRequest transaction, URI rawCallbackUri) throws OidcException {
        if (transaction == null || blank(transaction.state()) || blank(transaction.nonce()) || blank(transaction.codeVerifier())) {
            throw new InvalidCallbackException("authorization transaction is missing");
        }
        if (rawCallbackUri == null) {
            throw new InvalidCallbackException("callback URI is required");
        }
        URI callback;
        try {
            callback = Urls.parseSecureUri(rawCallbackUri.toString(), true, "callback URI");
        } catch (InvalidConfigurationException exception) {
            throw new InvalidCallbackException("callback URI is invalid");
        }
        if (!Urls.sameRedirectEndpoint(config.redirectUri(), callback)) {
            throw new InvalidCallbackException("callback URI does not match redirect URI");
        }
        try {
            Map<String, List<String>> expectedQuery = Urls.parseQuery(config.redirectUri().getRawQuery());
            Map<String, List<String>> callbackQuery = Urls.parseQuery(callback.getRawQuery());
            if (Urls.hasDuplicateCallbackParameter(callbackQuery)) {
                throw new InvalidCallbackException("callback contains duplicate parameters");
            }
            String state = Urls.singleValue(callbackQuery, "state");
            if (state == null || !constantTimeEquals(state, transaction.state())) {
                throw new StateMismatchException();
            }
            if (!Urls.sameQuery(expectedQuery, Urls.withoutCallbackParameters(callbackQuery))) {
                throw new InvalidCallbackException("callback query does not match redirect URI");
            }
            String error = Urls.singleValue(callbackQuery, "error");
            if (error != null) {
                throw new AuthorizationException(sanitizedErrorCode(error));
            }
            String code = Urls.singleValue(callbackQuery, "code");
            if (blank(code)) {
                throw new InvalidCallbackException("authorization code is missing");
            }
            return code;
        } catch (OidcException exception) {
            throw exception;
        } catch (Exception exception) {
            throw new InvalidCallbackException("callback query is invalid");
        }
    }

    private OIDCTokenResponse requestTokens(com.nimbusds.oauth2.sdk.AuthorizationGrant grant) throws OidcException {
        try {
            TokenRequest tokenRequest = new TokenRequest(
                    tokenEndpoint,
                    new ClientSecretBasic(new ClientID(config.clientId()), new Secret(config.clientSecret())),
                    grant
            );
            HTTPRequest request = tokenRequest.toHTTPRequest();
            configure(request);
            TokenResponse response = OIDCTokenResponseParser.parse(request.send());
            if (!(response instanceof OIDCTokenResponse oidcResponse)) {
                throw new OidcException("OIDC token endpoint rejected the request");
            }
            return oidcResponse;
        } catch (OidcException exception) {
            throw exception;
        } catch (Exception exception) {
            throw new OidcException("OIDC token request failed");
        }
    }

    private TokenSet toTokenSet(OIDCTokenResponse response, String expectedNonce, boolean requireNonce, String fallbackRefreshToken) throws OidcException {
        try {
            OIDCTokens tokens = response.getOIDCTokens();
            if (tokens == null || tokens.getAccessToken() == null || blank(tokens.getIDTokenString())) {
                throw new InvalidIdTokenException("token response is missing required values");
            }
            JWTClaimsSet claims = validateIdToken(tokens.getIDTokenString(), expectedNonce, requireNonce);
            AccessToken accessToken = tokens.getAccessToken();
            if (!"Bearer".equalsIgnoreCase(accessToken.getType().getValue())) {
                throw new InvalidIdTokenException("access token type is not supported");
            }
            RefreshToken refreshToken = tokens.getRefreshToken();
            String effectiveRefreshToken = refreshToken == null ? fallbackRefreshToken : refreshToken.getValue();
            long lifetime = Math.max(0L, accessToken.getLifetime());
            String scope = accessToken.getScope() == null ? String.join(" ", config.scopes()) : accessToken.getScope().toString();
            return new TokenSet(
                    accessToken.getValue(),
                    effectiveRefreshToken,
                    tokens.getIDTokenString(),
                    accessToken.getType().getValue(),
                    Instant.now().plusSeconds(lifetime),
                    claims.getSubject(),
                    scope
            );
        } catch (InvalidIdTokenException exception) {
            throw exception;
        } catch (Exception exception) {
            throw new InvalidIdTokenException("token response is invalid");
        }
    }

    private JWTClaimsSet validateIdToken(String rawIdToken, String expectedNonce, boolean requireNonce) throws InvalidIdTokenException {
        try {
            SignedJWT signedJwt = SignedJWT.parse(rawIdToken);
            if (!JWSAlgorithm.RS256.equals(signedJwt.getHeader().getAlgorithm())) {
                throw new InvalidIdTokenException("signing algorithm is not allowed");
            }
            JWTClaimsSet claims = idTokenProcessor.process(signedJwt, new SimpleSecurityContext());
            Instant now = Instant.now();
            if (!Objects.equals(config.issuerUri().toString(), claims.getIssuer())) {
                throw new InvalidIdTokenException("issuer does not match");
            }
            if (claims.getAudience() == null || !claims.getAudience().contains(config.clientId())) {
                throw new InvalidIdTokenException("audience does not match");
            }
            if (claims.getSubject() == null || claims.getSubject().trim().isEmpty()) {
                throw new InvalidIdTokenException("subject is missing");
            }
            if (claims.getExpirationTime() == null || !claims.getExpirationTime().toInstant().isAfter(now)) {
                throw new InvalidIdTokenException("token is expired");
            }
            if (claims.getNotBeforeTime() != null && claims.getNotBeforeTime().toInstant().isAfter(now)) {
                throw new InvalidIdTokenException("token is not active");
            }
            if (requireNonce && !constantTimeEquals(claims.getStringClaim("nonce"), expectedNonce)) {
                throw new InvalidIdTokenException("nonce does not match");
            }
            return claims;
        } catch (InvalidIdTokenException exception) {
            throw exception;
        } catch (Exception exception) {
            throw new InvalidIdTokenException("signature or claims validation failed");
        }
    }

    private static void configure(HTTPRequest request) {
        request.setConnectTimeout(HTTP_TIMEOUT_MILLIS);
        request.setReadTimeout(HTTP_TIMEOUT_MILLIS);
        request.setFollowRedirects(false);
    }

    private static final class NoRedirectResourceRetriever extends DefaultResourceRetriever {
        private NoRedirectResourceRetriever(int connectTimeout, int readTimeout, int sizeLimit) {
            super(connectTimeout, readTimeout, sizeLimit);
        }

        @Override
        protected HttpURLConnection openHTTPConnection(URL url) throws IOException {
            HttpURLConnection connection = super.openHTTPConnection(url);
            connection.setInstanceFollowRedirects(false);
            return connection;
        }
    }

    private static String randomValue(int bytes) {
        byte[] value = new byte[bytes];
        SECURE_RANDOM.nextBytes(value);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
    }

    private static boolean constantTimeEquals(String left, String right) {
        return left != null && right != null && MessageDigest.isEqual(left.getBytes(java.nio.charset.StandardCharsets.UTF_8), right.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    private static boolean blank(String value) {
        return value == null || value.trim().isEmpty();
    }

    private static String sanitizedErrorCode(String code) {
        if (code.length() > 64) {
            return "authorization_error";
        }
        for (int index = 0; index < code.length(); index++) {
            char value = code.charAt(index);
            if (!(Character.isLetterOrDigit(value) || value == '_' || value == '-' || value == '.')) {
                return "authorization_error";
            }
        }
        return code.isEmpty() ? "authorization_error" : code;
    }
}
