package cn.meoshou.oidc;

import java.net.URI;

/** Per-login server-side transaction. Keep all fields except authorizationUri in a protected server session. */
public final class AuthorizationRequest {
    private final URI authorizationUri;
    private final String state;
    private final String nonce;
    private final String codeVerifier;

    AuthorizationRequest(URI authorizationUri, String state, String nonce, String codeVerifier) {
        this.authorizationUri = authorizationUri;
        this.state = state;
        this.nonce = nonce;
        this.codeVerifier = codeVerifier;
    }

    public URI authorizationUri() {
        return authorizationUri;
    }

    public String state() {
        return state;
    }

    public String nonce() {
        return nonce;
    }

    public String codeVerifier() {
        return codeVerifier;
    }

    @Override
    public String toString() {
        return "AuthorizationRequest[authorizationUri=<redacted>]";
    }
}
