package cn.meoshou.oidc;

public final class InvalidIdTokenException extends OidcException {
    InvalidIdTokenException(String message) {
        super("invalid OIDC ID token: " + message);
    }
}
