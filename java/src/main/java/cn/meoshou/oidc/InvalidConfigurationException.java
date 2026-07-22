package cn.meoshou.oidc;

public final class InvalidConfigurationException extends OidcException {
    InvalidConfigurationException(String message) {
        super("invalid OIDC client configuration: " + message);
    }
}
