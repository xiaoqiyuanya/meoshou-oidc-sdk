package cn.meoshou.oidc;

public final class StateMismatchException extends OidcException {
    StateMismatchException() {
        super("OIDC state mismatch");
    }
}
