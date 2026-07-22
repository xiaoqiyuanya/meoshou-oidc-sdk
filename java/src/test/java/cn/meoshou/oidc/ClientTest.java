package cn.meoshou.oidc;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class ClientTest {
    @Test
    void confidentialClientCompletesAuthorizationExchangeRefreshAndUserInfo() throws Exception {
        try (Fixture fixture = Fixture.start()) {
            Config config = fixture.config();
            Client client = Client.discover(config);
            AuthorizationRequest request = client.beginAuthorization();

            Map<String, String> query = query(request.authorizationUri().getRawQuery());
            assertEquals("code", query.get("response_type"));
            assertEquals(config.clientId(), query.get("client_id"));
            assertEquals(config.redirectUri().toString(), query.get("redirect_uri"));
            assertEquals(request.state(), query.get("state"));
            assertEquals(request.nonce(), query.get("nonce"));
            assertEquals("S256", query.get("code_challenge_method"));
            assertNotNull(query.get("code_challenge"));
            assertFalse(query.containsKey("provider"));
            assertFalse(request.toString().contains(request.state()));
            assertFalse(request.toString().contains(request.nonce()));
            assertFalse(request.toString().contains(request.codeVerifier()));

            fixture.expectedNonce = request.nonce();
            fixture.expectedVerifier = request.codeVerifier();
            TokenSet tokens = client.exchange(request, callback(config.redirectUri(), "authorization-code", request.state()));
            assertEquals("access-one", tokens.accessToken());
            assertEquals("refresh-one", tokens.refreshToken());
            assertEquals("user-1", tokens.subject());
            assertEquals(request.codeVerifier(), fixture.receivedVerifier);

            UserInfo profile = client.userInfo(tokens.accessToken());
            assertEquals("user-1", profile.subject());
            assertEquals("Test User", profile.name());

            TokenSet refreshed = client.refresh(tokens.refreshToken());
            assertEquals("access-two", refreshed.accessToken());
            assertEquals("refresh-two", refreshed.refreshToken());
            assertEquals("user-1", refreshed.subject());
        }
    }

    @Test
    void beginAuthorizationCanSelectUpstreamProvider() throws Exception {
        try (Fixture fixture = Fixture.start()) {
            Client client = Client.discover(fixture.config());
            AuthorizationRequest request = client.beginAuthorization("github");
            Map<String, String> query = query(request.authorizationUri().getRawQuery());
            assertEquals("github", query.get("provider"));
            assertEquals("S256", query.get("code_challenge_method"));
            assertThrows(InvalidConfigurationException.class, () -> client.beginAuthorization("GitHub"));
            assertThrows(InvalidConfigurationException.class, () -> client.beginAuthorization("github?x=1"));
        }
    }

    @Test
    void rejectsTamperedCallbacksAndSanitizesAuthorizationErrors() throws Exception {
        try (Fixture fixture = Fixture.start()) {
            Config config = fixture.config();
            Client client = Client.discover(config);
            AuthorizationRequest request = client.beginAuthorization();

            assertThrows(StateMismatchException.class, () -> client.exchange(
                    request,
                    callback(config.redirectUri(), "authorization-code", "attacker-state")
            ));
            assertThrows(InvalidCallbackException.class, () -> client.exchange(
                    request,
                    URI.create(callback(config.redirectUri(), "authorization-code", request.state()) + "&state=duplicate")
            ));
            assertThrows(InvalidCallbackException.class, () -> client.exchange(
                    request,
                    URI.create("http://127.0.0.1:4280/oidc/callback?source=attacker&code=authorization-code&state=" + request.state())
            ));

            URI errorCallback = URI.create(config.redirectUri() + "&error=access_denied&error_description=upstream-secret-detail&state=" + request.state());
            AuthorizationException error = assertThrows(AuthorizationException.class, () -> client.exchange(request, errorCallback));
            assertEquals("access_denied", error.code());
            assertFalse(error.getMessage().contains("upstream-secret-detail"));
        }
    }

    @Test
    void rejectsInvalidIdTokenNonceSignatureIssuerAudienceAndExpiry() throws Exception {
        try (Fixture fixture = Fixture.start()) {
            Config config = fixture.config();
            Client client = Client.discover(config);
            AuthorizationRequest request = client.beginAuthorization();
            fixture.expectedNonce = request.nonce();
            fixture.expectedVerifier = request.codeVerifier();
            URI callback = callback(config.redirectUri(), "authorization-code", request.state());

            for (TokenMode mode : TokenMode.invalidModes()) {
                fixture.tokenMode = mode;
                assertThrows(InvalidIdTokenException.class, () -> client.exchange(request, callback), mode.name());
            }
        }
    }

    @Test
    void rejectsUnsafeConfigurationAndDoesNotExposeSecretsInText() throws Exception {
        Config config = Config.builder(
                "https://sso.example.com",
                "client-test",
                "server-secret",
                "https://app.example.com/oidc/callback"
        ).build();
        assertFalse(config.toString().contains("server-secret"));
        assertThrows(InvalidConfigurationException.class, () -> Config.builder(
                "https://sso.example.com",
                "client-test",
                "server-secret",
                "http://app.example.com/oidc/callback"
        ).build());
        assertThrows(InvalidConfigurationException.class, () -> Config.builder(
                "https://sso.example.com",
                "client-test",
                "server-secret",
                "https://app.example.com/oidc/callback?state=reserved"
        ).build());
        assertThrows(InvalidConfigurationException.class, () -> Config.builder(
                "http://example.com",
                "client-test",
                "server-secret",
                "https://app.example.com/oidc/callback"
        ).build());

        TokenSet tokens = new TokenSet("access-secret", "refresh-secret", "id-secret", "Bearer", Instant.now(), "user-1", "openid profile");
        AuthorizationRequest request = new AuthorizationRequest(URI.create("https://sso.example.com/oidc/authorize"), "state-secret", "nonce-secret", "verifier-secret");
        assertFalse(tokens.toString().contains("secret"));
        assertFalse(request.toString().contains("secret"));
    }

    private static URI callback(URI redirectUri, String code, String state) {
        return URI.create(redirectUri + "&code=" + code + "&state=" + state);
    }

    private static Map<String, String> query(String rawQuery) {
        Map<String, String> result = new LinkedHashMap<>();
        for (String part : rawQuery.split("&")) {
            int separator = part.indexOf('=');
            String key = separator < 0 ? part : part.substring(0, separator);
            String value = separator < 0 ? "" : part.substring(separator + 1);
            result.put(URLDecoder.decode(key, StandardCharsets.UTF_8), URLDecoder.decode(value, StandardCharsets.UTF_8));
        }
        return result;
    }

    private enum TokenMode {
        VALID,
        BAD_NONCE,
        BAD_SIGNATURE,
        BAD_ISSUER,
        BAD_AUDIENCE,
        EXPIRED;

        static TokenMode[] invalidModes() {
            return new TokenMode[]{BAD_NONCE, BAD_SIGNATURE, BAD_ISSUER, BAD_AUDIENCE, EXPIRED};
        }
    }

    private static final class Fixture implements AutoCloseable {
        private final HttpServer server;
        private final KeyPair signingKey;
        private final KeyPair attackerKey;
        private final URI issuer;
        private volatile String expectedNonce;
        private volatile String expectedVerifier;
        private volatile String receivedVerifier;
        private volatile TokenMode tokenMode = TokenMode.VALID;

        private Fixture(HttpServer server, KeyPair signingKey, KeyPair attackerKey, URI issuer) {
            this.server = server;
            this.signingKey = signingKey;
            this.attackerKey = attackerKey;
            this.issuer = issuer;
        }

        static Fixture start() throws Exception {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            KeyPair signingKey = generator.generateKeyPair();
            KeyPair attackerKey = generator.generateKeyPair();
            HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            URI issuer = URI.create("http://127.0.0.1:" + server.getAddress().getPort());
            Fixture fixture = new Fixture(server, signingKey, attackerKey, issuer);
            server.createContext("/", fixture::handle);
            server.start();
            return fixture;
        }

        Config config() throws OidcException {
            return Config.builder(
                    issuer.toString(),
                    "client-test",
                    "secret-test",
                    "http://127.0.0.1:4280/oidc/callback?source=test"
            ).scopes(java.util.List.of(Config.SCOPE_OPENID, Config.SCOPE_PROFILE, Config.SCOPE_OFFLINE_ACCESS)).build();
        }

        private void handle(HttpExchange exchange) throws IOException {
            switch (exchange.getRequestURI().getPath()) {
                case "/.well-known/openid-configuration" -> writeJson(exchange, 200, "{"
                        + "\"issuer\":\"" + issuer + "\","
                        + "\"authorization_endpoint\":\"" + issuer + "/authorize\","
                        + "\"token_endpoint\":\"" + issuer + "/token\","
                        + "\"userinfo_endpoint\":\"" + issuer + "/userinfo\","
                        + "\"jwks_uri\":\"" + issuer + "/jwks\","
                        + "\"response_types_supported\":[\"code\"],"
                        + "\"grant_types_supported\":[\"authorization_code\",\"refresh_token\"],"
                        + "\"subject_types_supported\":[\"public\"],"
                        + "\"id_token_signing_alg_values_supported\":[\"RS256\"]"
                        + "}");
                case "/jwks" -> writeJson(exchange, 200, "{\"keys\":[" + publicJwk() + "]}");
                case "/token" -> token(exchange);
                case "/userinfo" -> userInfo(exchange);
                default -> writeJson(exchange, 404, "{\"error\":\"not_found\"}");
            }
        }

        private void token(HttpExchange exchange) throws IOException {
            if (!"POST".equals(exchange.getRequestMethod()) || !validClientAuthentication(exchange)) {
                writeJson(exchange, 401, "{\"error\":\"invalid_client\"}");
                return;
            }
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            Map<String, String> form = query(body);
            if ("authorization_code".equals(form.get("grant_type"))) {
                receivedVerifier = form.get("code_verifier");
                if (!expectedVerifier.equals(receivedVerifier)) {
                    writeJson(exchange, 400, "{\"error\":\"invalid_grant\"}");
                    return;
                }
                writeToken(exchange, "access-one", "refresh-one", tokenMode == TokenMode.BAD_NONCE ? "unexpected-nonce" : expectedNonce);
                return;
            }
            if ("refresh_token".equals(form.get("grant_type")) && "refresh-one".equals(form.get("refresh_token"))) {
                writeToken(exchange, "access-two", "refresh-two", null);
                return;
            }
            writeJson(exchange, 400, "{\"error\":\"invalid_grant\"}");
        }

        private void userInfo(HttpExchange exchange) throws IOException {
            if (!"Bearer access-one".equals(exchange.getRequestHeaders().getFirst("Authorization"))) {
                writeJson(exchange, 401, "{\"error\":\"invalid_token\"}");
                return;
            }
            writeJson(exchange, 200, "{\"sub\":\"user-1\",\"name\":\"Test User\",\"picture\":\"https://cdn.test/avatar.png\"}");
        }

        private boolean validClientAuthentication(HttpExchange exchange) {
            String header = exchange.getRequestHeaders().getFirst("Authorization");
            if (header == null || !header.startsWith("Basic ")) {
                return false;
            }
            String decoded = new String(Base64.getDecoder().decode(header.substring("Basic ".length())), StandardCharsets.UTF_8);
            return "client-test:secret-test".equals(decoded);
        }

        private void writeToken(HttpExchange exchange, String accessToken, String refreshToken, String nonce) throws IOException {
            try {
                String idToken = signedToken(nonce);
                writeJson(exchange, 200, "{"
                        + "\"access_token\":\"" + accessToken + "\","
                        + "\"token_type\":\"Bearer\","
                        + "\"expires_in\":3600,"
                        + "\"refresh_token\":\"" + refreshToken + "\","
                        + "\"id_token\":\"" + idToken + "\","
                        + "\"scope\":\"openid profile offline_access\""
                        + "}");
            } catch (Exception exception) {
                writeJson(exchange, 500, "{\"error\":\"server_error\"}");
            }
        }

        private String signedToken(String nonce) throws Exception {
            Instant now = Instant.now();
            String tokenIssuer = tokenMode == TokenMode.BAD_ISSUER ? "https://attacker.example" : issuer.toString();
            String audience = tokenMode == TokenMode.BAD_AUDIENCE ? "other-client" : "client-test";
            Instant expiry = tokenMode == TokenMode.EXPIRED ? now.minusSeconds(60) : now.plusSeconds(3600);
            JWTClaimsSet.Builder claims = new JWTClaimsSet.Builder()
                    .issuer(tokenIssuer)
                    .subject("user-1")
                    .audience(audience)
                    .issueTime(Date.from(now))
                    .expirationTime(Date.from(expiry));
            if (nonce != null) {
                claims.claim("nonce", nonce);
            }
            SignedJWT token = new SignedJWT(
                    new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("test-key").build(),
                    claims.build()
            );
            token.sign(new RSASSASigner(tokenMode == TokenMode.BAD_SIGNATURE ? attackerKey.getPrivate() : signingKey.getPrivate()));
            return token.serialize();
        }

        private String publicJwk() {
            return new RSAKey.Builder((java.security.interfaces.RSAPublicKey) signingKey.getPublic())
                    .keyID("test-key")
                    .algorithm(JWSAlgorithm.RS256)
                    .keyUse(com.nimbusds.jose.jwk.KeyUse.SIGNATURE)
                    .build()
                    .toJSONString();
        }

        private void writeJson(HttpExchange exchange, int status, String body) throws IOException {
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        }

        @Override
        public void close() {
            server.stop(0);
        }
    }
}
