package cn.meoshou.oidc;

import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/** Immutable confidential-client configuration. */
public final class Config {
    public static final String SCOPE_OPENID = "openid";
    public static final String SCOPE_PROFILE = "profile";
    public static final String SCOPE_OFFLINE_ACCESS = "offline_access";
    public static final Duration DEFAULT_HTTP_TIMEOUT = Duration.ofSeconds(10);

    private final URI issuerUri;
    private final String clientId;
    private final String clientSecret;
    private final URI redirectUri;
    private final List<String> scopes;

    private Config(Builder builder) throws OidcException {
        clientId = requireText(builder.clientId, "client id is required");
        if (clientId.length() > 64) {
            throw new InvalidConfigurationException("client id is too long");
        }
        clientSecret = requireText(builder.clientSecret, "confidential client secret is required");
        issuerUri = Urls.parseSecureUri(builder.issuerUrl, false, "issuer");
        redirectUri = Urls.parseSecureUri(builder.redirectUrl, true, "redirect URI");
        Urls.rejectReservedCallbackParameters(redirectUri);
        scopes = normalizeScopes(builder.scopes);
    }

    public static Builder builder(String issuerUrl, String clientId, String clientSecret, String redirectUrl) {
        return new Builder(issuerUrl, clientId, clientSecret, redirectUrl);
    }

    public URI issuerUri() {
        return issuerUri;
    }

    public String clientId() {
        return clientId;
    }

    public URI redirectUri() {
        return redirectUri;
    }

    public List<String> scopes() {
        return scopes;
    }

    String clientSecret() {
        return clientSecret;
    }

    @Override
    public String toString() {
        return "Config[issuerUri=" + safeUri(issuerUri) + ", clientId=" + clientId + ", redirectUri=" + safeUri(redirectUri) + "]";
    }

    private static String requireText(String value, String message) throws InvalidConfigurationException {
        if (value == null || value.trim().isEmpty()) {
            throw new InvalidConfigurationException(message);
        }
        return value;
    }

    private static String safeUri(URI uri) {
        return uri.getScheme() + "://" + uri.getRawAuthority() + (uri.getRawPath() == null ? "" : uri.getRawPath());
    }

    private static List<String> normalizeScopes(List<String> supplied) throws InvalidConfigurationException {
        Set<String> normalized = new LinkedHashSet<>();
        List<String> source = supplied == null || supplied.isEmpty() ? List.of(SCOPE_OPENID, SCOPE_PROFILE) : supplied;
        for (String item : source) {
            if (item == null) {
                continue;
            }
            for (String scope : item.trim().split("\\s+")) {
                if (scope.isEmpty()) {
                    continue;
                }
                if (!Set.of(SCOPE_OPENID, SCOPE_PROFILE, SCOPE_OFFLINE_ACCESS).contains(scope)) {
                    throw new InvalidConfigurationException("unsupported scope");
                }
                normalized.add(scope);
            }
        }
        if (!normalized.contains(SCOPE_OPENID) || !normalized.contains(SCOPE_PROFILE)) {
            throw new InvalidConfigurationException("openid and profile scopes are required");
        }
        List<String> result = new ArrayList<>(normalized);
        Collections.sort(result);
        return List.copyOf(result);
    }

    public static final class Builder {
        private final String issuerUrl;
        private final String clientId;
        private final String clientSecret;
        private final String redirectUrl;
        private List<String> scopes = List.of(SCOPE_OPENID, SCOPE_PROFILE);

        private Builder(String issuerUrl, String clientId, String clientSecret, String redirectUrl) {
            this.issuerUrl = issuerUrl;
            this.clientId = clientId;
            this.clientSecret = clientSecret;
            this.redirectUrl = redirectUrl;
        }

        public Builder scopes(List<String> scopes) {
            this.scopes = scopes == null ? List.of() : new ArrayList<>(scopes);
            return this;
        }

        public Config build() throws OidcException {
            return new Config(this);
        }
    }
}
