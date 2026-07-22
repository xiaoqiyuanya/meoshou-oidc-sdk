package cn.meoshou.oidc;

public final class InvalidCallbackException extends OidcException {
    InvalidCallbackException(String message) {
        super("invalid OIDC callback: " + message);
    }
}
