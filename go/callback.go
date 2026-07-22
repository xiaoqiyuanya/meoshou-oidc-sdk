package meoshouoidc

import (
	"crypto/subtle"
	"fmt"
	"net/url"
	"reflect"
	"strings"
)

var callbackParameters = []string{"code", "state", "error", "error_description"}

func (c *Client) authorizationCode(request *AuthorizationRequest, rawCallbackURL string) (string, error) {
	if request == nil || request.State == "" || request.CodeVerifier == "" {
		return "", fmt.Errorf("%w: authorization request is missing", ErrInvalidCallback)
	}
	callback, err := parseSecureURL(rawCallbackURL, true)
	if err != nil || !sameRedirectEndpoint(c.redirect, callback) {
		return "", fmt.Errorf("%w: callback URL does not match redirect URI", ErrInvalidCallback)
	}
	expectedQuery, err := url.ParseQuery(c.redirect.RawQuery)
	if err != nil {
		return "", fmt.Errorf("%w: configured redirect query", ErrInvalidCallback)
	}
	actualQuery, err := url.ParseQuery(callback.RawQuery)
	if err != nil {
		return "", fmt.Errorf("%w: callback query", ErrInvalidCallback)
	}
	state, ok := singleValue(actualQuery, "state")
	if !ok || !constantTimeEquals(state, request.State) {
		return "", ErrStateMismatch
	}
	errorCode, hasError := singleValue(actualQuery, "error")
	for _, key := range callbackParameters {
		actualQuery.Del(key)
	}
	if !reflect.DeepEqual(expectedQuery, actualQuery) {
		return "", fmt.Errorf("%w: callback query does not match redirect URI", ErrInvalidCallback)
	}
	if hasError {
		return "", &AuthorizationError{Code: errorCode}
	}
	code, ok := singleValue(url.Values(callback.Query()), "code")
	if !ok || strings.TrimSpace(code) == "" {
		return "", fmt.Errorf("%w: authorization code is missing", ErrInvalidCallback)
	}
	return code, nil
}

func sameRedirectEndpoint(expected *url.URL, actual *url.URL) bool {
	if expected == nil || actual == nil {
		return false
	}
	return strings.EqualFold(expected.Scheme, actual.Scheme) &&
		strings.EqualFold(expected.Hostname(), actual.Hostname()) &&
		effectivePort(expected) == effectivePort(actual) &&
		expected.EscapedPath() == actual.EscapedPath()
}

func effectivePort(value *url.URL) string {
	if port := value.Port(); port != "" {
		return port
	}
	if strings.EqualFold(value.Scheme, "https") {
		return "443"
	}
	return "80"
}

func singleValue(values url.Values, key string) (string, bool) {
	items, ok := values[key]
	returnValue := ""
	if len(items) == 1 {
		returnValue = items[0]
	}
	return returnValue, ok && len(items) == 1
}

func constantTimeEquals(left string, right string) bool {
	return subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}
