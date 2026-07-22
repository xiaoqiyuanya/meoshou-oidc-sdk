package cn.meoshou.oidc;

import java.time.Instant;

/** Token values for protected server-side storage only. */
public final class TokenSet {
    private final String accessToken;
    private final String refreshToken;
    private final String idToken;
    private final String tokenType;
    private final Instant expiry;
    private final String subject;
    private final String scope;

    TokenSet(String accessToken, String refreshToken, String idToken, String tokenType, Instant expiry, String subject, String scope) {
        this.accessToken = accessToken;
        this.refreshToken = refreshToken;
        this.idToken = idToken;
        this.tokenType = tokenType;
        this.expiry = expiry;
        this.subject = subject;
        this.scope = scope;
    }

    public String accessToken() {
        return accessToken;
    }

    public String refreshToken() {
        return refreshToken;
    }

    public String idToken() {
        return idToken;
    }

    public String tokenType() {
        return tokenType;
    }

    public Instant expiry() {
        return expiry;
    }

    public String subject() {
        return subject;
    }

    public String scope() {
        return scope;
    }

    @Override
    public String toString() {
        return "TokenSet[tokenType=" + tokenType + ", expiry=" + expiry + ", subject=" + subject + ", scope=" + scope + "]";
    }
}
