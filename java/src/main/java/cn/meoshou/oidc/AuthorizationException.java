package cn.meoshou.oidc;

public final class AuthorizationException extends OidcException {
    private final String code;

    AuthorizationException(String code) {
        super("OIDC authorization failed: " + code);
        this.code = code;
    }

    public String code() {
        return code;
    }
}
