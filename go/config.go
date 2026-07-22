package meoshouoidc

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	ScopeOpenID        = "openid"
	ScopeProfile       = "profile"
	ScopeOfflineAccess = "offline_access"
)

type Config struct {
	IssuerURL    string
	ClientID     string
	ClientSecret string `json:"-"`
	RedirectURL  string
	Scopes       []string
	HTTPClient   *http.Client `json:"-"`
}

type validatedConfig struct {
	issuer     *url.URL
	redirect   *url.URL
	scopes     []string
	httpClient *http.Client
}

func (c Config) validate() (*validatedConfig, error) {
	if strings.TrimSpace(c.ClientID) == "" || len(c.ClientID) > 64 {
		return nil, fmt.Errorf("%w: client id is required", ErrInvalidConfig)
	}
	if strings.TrimSpace(c.ClientSecret) == "" {
		return nil, fmt.Errorf("%w: confidential client secret is required", ErrInvalidConfig)
	}
	issuer, err := parseSecureURL(c.IssuerURL, false)
	if err != nil {
		return nil, fmt.Errorf("%w: issuer: %v", ErrInvalidConfig, err)
	}
	redirect, err := parseSecureURL(c.RedirectURL, true)
	if err != nil {
		return nil, fmt.Errorf("%w: redirect url: %v", ErrInvalidConfig, err)
	}
	values, err := url.ParseQuery(redirect.RawQuery)
	if err != nil {
		return nil, fmt.Errorf("%w: redirect query: %v", ErrInvalidConfig, err)
	}
	for _, key := range callbackParameters {
		if values.Has(key) {
			return nil, fmt.Errorf("%w: redirect url must not contain %q", ErrInvalidConfig, key)
		}
	}
	scopes, err := normalizeScopes(c.Scopes)
	if err != nil {
		return nil, err
	}
	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &validatedConfig{issuer: issuer, redirect: redirect, scopes: scopes, httpClient: client}, nil
}

func parseSecureURL(raw string, allowQuery bool) (*url.URL, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return nil, errors.New("must be an absolute url without credentials or fragment")
	}
	if !allowQuery && parsed.RawQuery != "" {
		return nil, errors.New("must not include a query string")
	}
	if parsed.Scheme == "https" {
		return parsed, nil
	}
	if parsed.Scheme == "http" && isLoopbackHost(parsed.Hostname()) {
		return parsed, nil
	}
	return nil, errors.New("must use https outside loopback development")
}

func isLoopbackHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func normalizeScopes(input []string) ([]string, error) {
	if len(input) == 0 {
		return []string{ScopeOpenID, ScopeProfile}, nil
	}
	allowed := map[string]bool{ScopeOpenID: true, ScopeProfile: true, ScopeOfflineAccess: true}
	seen := map[string]bool{}
	for _, value := range input {
		for _, scope := range strings.Fields(value) {
			if !allowed[scope] {
				return nil, fmt.Errorf("%w: unsupported scope %q", ErrInvalidConfig, scope)
			}
			seen[scope] = true
		}
	}
	if !seen[ScopeOpenID] || !seen[ScopeProfile] {
		return nil, fmt.Errorf("%w: openid and profile scopes are required", ErrInvalidConfig)
	}
	result := make([]string, 0, len(seen))
	for scope := range seen {
		result = append(result, scope)
	}
	sort.Strings(result)
	return result, nil
}
