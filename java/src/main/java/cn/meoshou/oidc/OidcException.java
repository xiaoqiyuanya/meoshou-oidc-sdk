package cn.meoshou.oidc;

/** Base exception whose message is safe to log. */
public class OidcException extends Exception {
    OidcException(String message) {
        super(message);
    }
}
