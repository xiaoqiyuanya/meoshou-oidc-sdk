package cn.meoshou.oidc;

import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

final class Urls {
    private static final Set<String> CALLBACK_PARAMETERS = Set.of("code", "state", "error", "error_description");

    private Urls() {
    }

    static URI parseSecureUri(String raw, boolean allowQuery, String label) throws InvalidConfigurationException {
        if (raw == null || raw.trim().isEmpty()) {
            throw new InvalidConfigurationException(label + " is required");
        }
        try {
            URI uri = new URI(raw.trim());
            if (!uri.isAbsolute() || uri.getHost() == null || uri.getUserInfo() != null || uri.getRawFragment() != null) {
                throw new InvalidConfigurationException(label + " must be an absolute URI without credentials or fragment");
            }
            if (!allowQuery && uri.getRawQuery() != null) {
                throw new InvalidConfigurationException(label + " must not include a query string");
            }
            String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
            if (!"https".equals(scheme) && !("http".equals(scheme) && isLoopback(uri.getHost()))) {
                throw new InvalidConfigurationException(label + " must use HTTPS outside loopback development");
            }
            return uri.normalize();
        } catch (URISyntaxException exception) {
            throw new InvalidConfigurationException(label + " is invalid");
        }
    }

    static void rejectReservedCallbackParameters(URI uri) throws InvalidConfigurationException {
        Map<String, List<String>> query = parseQuery(uri.getRawQuery());
        for (String parameter : CALLBACK_PARAMETERS) {
            if (query.containsKey(parameter)) {
                throw new InvalidConfigurationException("redirect URI must not contain reserved callback parameters");
            }
        }
    }

    static boolean sameRedirectEndpoint(URI expected, URI actual) {
        return expected.getScheme().equalsIgnoreCase(actual.getScheme())
                && expected.getHost().equalsIgnoreCase(actual.getHost())
                && effectivePort(expected) == effectivePort(actual)
                && path(expected).equals(path(actual));
    }

    static Map<String, List<String>> parseQuery(String rawQuery) throws InvalidConfigurationException {
        Map<String, List<String>> values = new LinkedHashMap<>();
        if (rawQuery == null || rawQuery.isEmpty()) {
            return values;
        }
        for (String item : rawQuery.split("&", -1)) {
            int equals = item.indexOf('=');
            String rawKey = equals < 0 ? item : item.substring(0, equals);
            String rawValue = equals < 0 ? "" : item.substring(equals + 1);
            String key = decode(rawKey);
            String value = decode(rawValue);
            if (key.isEmpty()) {
                throw new InvalidConfigurationException("query parameter name is empty");
            }
            values.computeIfAbsent(key, ignored -> new ArrayList<>()).add(value);
        }
        return values;
    }

    static Map<String, List<String>> withoutCallbackParameters(Map<String, List<String>> source) {
        Map<String, List<String>> result = new LinkedHashMap<>();
        for (Map.Entry<String, List<String>> entry : source.entrySet()) {
            if (!CALLBACK_PARAMETERS.contains(entry.getKey())) {
                result.put(entry.getKey(), List.copyOf(entry.getValue()));
            }
        }
        return result;
    }

    static boolean hasDuplicateCallbackParameter(Map<String, List<String>> query) {
        for (String parameter : CALLBACK_PARAMETERS) {
            List<String> values = query.get(parameter);
            if (values != null && values.size() != 1) {
                return true;
            }
        }
        return false;
    }

    static String singleValue(Map<String, List<String>> query, String parameter) {
        List<String> values = query.get(parameter);
        return values != null && values.size() == 1 ? values.get(0) : null;
    }

    static boolean sameQuery(Map<String, List<String>> left, Map<String, List<String>> right) {
        return sortedQuery(left).equals(sortedQuery(right));
    }

    private static Map<String, List<String>> sortedQuery(Map<String, List<String>> query) {
        Map<String, List<String>> sorted = new LinkedHashMap<>();
        List<String> keys = new ArrayList<>(query.keySet());
        Collections.sort(keys);
        for (String key : keys) {
            List<String> values = new ArrayList<>(query.get(key));
            Collections.sort(values);
            sorted.put(key, values);
        }
        return sorted;
    }

    private static boolean isLoopback(String host) {
        if ("localhost".equalsIgnoreCase(host)) {
            return true;
        }
        String literal = host;
        if (literal.startsWith("[") && literal.endsWith("]")) {
            literal = literal.substring(1, literal.length() - 1);
        }
        if (!literal.matches("[0-9a-fA-F:.]+")) {
            return false;
        }
        try {
            return InetAddress.getByName(literal).isLoopbackAddress();
        } catch (Exception exception) {
            return false;
        }
    }

    private static int effectivePort(URI uri) {
        if (uri.getPort() >= 0) {
            return uri.getPort();
        }
        return "https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80;
    }

    private static String path(URI uri) {
        return uri.getRawPath() == null ? "" : uri.getRawPath();
    }

    private static String decode(String value) throws InvalidConfigurationException {
        try {
            return URLDecoder.decode(value, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException exception) {
            throw new InvalidConfigurationException("query parameter encoding is invalid");
        }
    }
}
