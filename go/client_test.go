package meoshouoidc

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestConfidentialClientAuthorizationExchangeRefreshAndUserInfo(t *testing.T) {
	fixture := newOIDCFixture(t)
	defer fixture.server.Close()
	config := fixture.config()
	client, err := Discover(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	request, err := client.BeginAuthorization()
	if err != nil {
		t.Fatal(err)
	}
	authorizationURL, err := url.Parse(request.AuthorizationURL)
	if err != nil {
		t.Fatal(err)
	}
	query := authorizationURL.Query()
	if query.Get("client_id") != config.ClientID || query.Get("redirect_uri") != config.RedirectURL || query.Get("response_type") != "code" || query.Get("state") != request.State || query.Get("nonce") != request.Nonce || query.Get("code_challenge_method") != "S256" {
		t.Fatalf("unexpected authorization URL: %s", request.AuthorizationURL)
	}
	if query.Get("provider") != "" {
		t.Fatalf("default authorization URL must omit provider: %s", request.AuthorizationURL)
	}
	challenge := sha256.Sum256([]byte(request.CodeVerifier))
	if query.Get("code_challenge") != base64.RawURLEncoding.EncodeToString(challenge[:]) {
		t.Fatalf("authorization URL does not contain the S256 PKCE challenge: %s", request.AuthorizationURL)
	}
	fixture.expectedNonce = request.Nonce
	fixture.expectedVerifier = request.CodeVerifier

	tokens, err := client.Exchange(t.Context(), request, callbackURL(t, config.RedirectURL, "authorization-code", request.State))
	if err != nil {
		t.Fatal(err)
	}
	if tokens.AccessToken != "access-one" || tokens.RefreshToken != "refresh-one" || tokens.Subject != "user-1" || tokens.IDToken == "" {
		t.Fatalf("unexpected exchange tokens: %#v", tokens)
	}
	if fixture.codeVerifier != request.CodeVerifier {
		t.Fatalf("token endpoint did not receive the original verifier")
	}
	profile, err := client.UserInfo(t.Context(), tokens.AccessToken)
	if err != nil || profile.Subject != "user-1" || profile.Name != "Test User" {
		t.Fatalf("unexpected userinfo: %#v, %v", profile, err)
	}
	refreshed, err := client.Refresh(t.Context(), tokens.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	if refreshed.AccessToken != "access-two" || refreshed.RefreshToken != "refresh-two" || refreshed.Subject != "user-1" {
		t.Fatalf("unexpected refresh tokens: %#v", refreshed)
	}
}

func TestBeginAuthorizationWithProvider(t *testing.T) {
	fixture := newOIDCFixture(t)
	defer fixture.server.Close()
	client, err := Discover(t.Context(), fixture.config())
	if err != nil {
		t.Fatal(err)
	}
	request, err := client.BeginAuthorization(WithProvider(ProviderGitHub))
	if err != nil {
		t.Fatal(err)
	}
	authorizationURL, err := url.Parse(request.AuthorizationURL)
	if err != nil {
		t.Fatal(err)
	}
	query := authorizationURL.Query()
	if query.Get("provider") != ProviderGitHub || query.Get("response_type") != "code" || query.Get("code_challenge_method") != "S256" {
		t.Fatalf("unexpected provider authorization URL: %s", request.AuthorizationURL)
	}
	if _, err := client.BeginAuthorization(WithProvider("GitHub")); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected invalid provider rejection, got %v", err)
	}
	if _, err := client.BeginAuthorization(WithProvider("github?x=1")); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected unsafe provider rejection, got %v", err)
	}
}

func TestExchangeRejectsStateAndNonceTampering(t *testing.T) {
	fixture := newOIDCFixture(t)
	defer fixture.server.Close()
	client, err := Discover(t.Context(), fixture.config())
	if err != nil {
		t.Fatal(err)
	}
	request, err := client.BeginAuthorization()
	if err != nil {
		t.Fatal(err)
	}
	fixture.expectedNonce = request.Nonce
	if _, err := client.Exchange(t.Context(), request, callbackURL(t, fixture.config().RedirectURL, "authorization-code", "attacker-state")); !errors.Is(err, ErrStateMismatch) {
		t.Fatalf("expected state mismatch, got %v", err)
	}
	fixture.badNonce = true
	if _, err := client.Exchange(t.Context(), request, callbackURL(t, fixture.config().RedirectURL, "authorization-code", request.State)); !errors.Is(err, ErrIDToken) {
		t.Fatalf("expected id token nonce rejection, got %v", err)
	}
}

func TestExchangeReturnsSanitizedAuthorizationError(t *testing.T) {
	fixture := newOIDCFixture(t)
	defer fixture.server.Close()
	client, err := Discover(t.Context(), fixture.config())
	if err != nil {
		t.Fatal(err)
	}
	request, err := client.BeginAuthorization()
	if err != nil {
		t.Fatal(err)
	}
	callback, err := url.Parse(fixture.config().RedirectURL)
	if err != nil {
		t.Fatal(err)
	}
	query := callback.Query()
	query.Set("error", "access_denied")
	query.Set("error_description", "provider detail must not be returned by Error")
	query.Set("state", request.State)
	callback.RawQuery = query.Encode()
	_, err = client.Exchange(t.Context(), request, callback.String())
	var authorizationError *AuthorizationError
	if !errors.As(err, &authorizationError) || authorizationError.Code != "access_denied" || strings.Contains(err.Error(), "provider detail") {
		t.Fatalf("unexpected authorization error: %#v, %v", authorizationError, err)
	}
}

func TestVerifyBackchannelLogout(t *testing.T) {
	fixture := newOIDCFixture(t)
	defer fixture.server.Close()
	client, err := Discover(t.Context(), fixture.config())
	if err != nil {
		t.Fatal(err)
	}
	value, err := fixture.logoutToken(true)
	if err != nil {
		t.Fatal(err)
	}
	logout, err := client.VerifyBackchannelLogout(t.Context(), value)
	if err != nil || logout.Subject != "user-1" || logout.ID != "logout-1" {
		t.Fatalf("unexpected verified logout token: %#v, %v", logout, err)
	}
	invalid, err := fixture.logoutToken(false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.VerifyBackchannelLogout(t.Context(), invalid); !errors.Is(err, ErrIDToken) {
		t.Fatalf("expected missing event rejection, got %v", err)
	}
}

func TestConfigurationRejectsPublicClientAndUnsafeURLs(t *testing.T) {
	base := Config{IssuerURL: "https://sso.example.com", ClientID: "client", ClientSecret: "secret", RedirectURL: "https://app.example.com/oidc/callback"}
	if _, err := base.validate(); err != nil {
		t.Fatal(err)
	}
	base.ClientSecret = ""
	if _, err := base.validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected confidential client validation, got %v", err)
	}
	base.ClientSecret = "secret"
	base.RedirectURL = "http://app.example.com/oidc/callback"
	if _, err := base.validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected HTTPS callback validation, got %v", err)
	}
	base.RedirectURL = "https://app.example.com/oidc/callback?state=reserved"
	if _, err := base.validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected reserved callback query rejection, got %v", err)
	}
}

func TestSensitiveSDKValuesDoNotMarshalAsJSON(t *testing.T) {
	configJSON, err := json.Marshal(Config{ClientSecret: "server-secret"})
	if err != nil || strings.Contains(string(configJSON), "server-secret") {
		t.Fatalf("client secret must not marshal: %s, %v", configJSON, err)
	}
	requestJSON, err := json.Marshal(AuthorizationRequest{AuthorizationURL: "https://sso.test/oidc/authorize", State: "state", Nonce: "nonce", CodeVerifier: "verifier"})
	if err != nil || strings.Contains(string(requestJSON), "state") || strings.Contains(string(requestJSON), "nonce") || strings.Contains(string(requestJSON), "verifier") {
		t.Fatalf("authorization transaction secrets must not marshal: %s, %v", requestJSON, err)
	}
	tokenJSON, err := json.Marshal(TokenSet{AccessToken: "access", RefreshToken: "refresh", IDToken: "id", Subject: "user-1"})
	if err != nil || strings.Contains(string(tokenJSON), "access") || strings.Contains(string(tokenJSON), "refresh") || strings.Contains(string(tokenJSON), "\"id\"") {
		t.Fatalf("token values must not marshal: %s, %v", tokenJSON, err)
	}
	validated, err := (Config{IssuerURL: "https://sso.example.com", ClientID: "client", ClientSecret: "secret", RedirectURL: "https://app.example.com/callback"}).validate()
	if err != nil || validated.httpClient.Timeout != 10*time.Second {
		t.Fatalf("expected bounded default HTTP client: %#v, %v", validated, err)
	}
}

type oidcFixture struct {
	server           *httptest.Server
	privateKey       *rsa.PrivateKey
	expectedNonce    string
	expectedVerifier string
	codeVerifier     string
	badNonce         bool
}

func newOIDCFixture(t *testing.T) *oidcFixture {
	t.Helper()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	fixture := &oidcFixture{privateKey: privateKey}
	fixture.server = httptest.NewServer(http.HandlerFunc(fixture.handle))
	return fixture
}

func (f *oidcFixture) config() Config {
	return Config{
		IssuerURL:    f.server.URL,
		ClientID:     "client-test",
		ClientSecret: "secret-test",
		RedirectURL:  "http://127.0.0.1:4280/oidc/callback?source=test",
		Scopes:       []string{ScopeOpenID, ScopeProfile, ScopeOfflineAccess},
		HTTPClient:   f.server.Client(),
	}
}

func (f *oidcFixture) handle(writer http.ResponseWriter, request *http.Request) {
	switch request.URL.Path {
	case "/.well-known/openid-configuration":
		f.writeJSON(writer, http.StatusOK, map[string]any{
			"issuer":                                f.server.URL,
			"authorization_endpoint":                f.server.URL + "/authorize",
			"token_endpoint":                        f.server.URL + "/token",
			"userinfo_endpoint":                     f.server.URL + "/userinfo",
			"jwks_uri":                              f.server.URL + "/jwks",
			"response_types_supported":              []string{"code"},
			"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	case "/jwks":
		f.writeJSON(writer, http.StatusOK, map[string]any{"keys": []any{f.jwk()}})
	case "/token":
		f.handleToken(writer, request)
	case "/userinfo":
		if request.Header.Get("Authorization") != "Bearer access-one" {
			f.writeJSON(writer, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
			return
		}
		f.writeJSON(writer, http.StatusOK, map[string]string{"sub": "user-1", "name": "Test User", "picture": "https://cdn.test/avatar.png"})
	default:
		http.NotFound(writer, request)
	}
}

func (f *oidcFixture) handleToken(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPost || request.ParseForm() != nil {
		f.writeJSON(writer, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	clientID, clientSecret, basic := request.BasicAuth()
	if !basic {
		clientID, clientSecret = request.Form.Get("client_id"), request.Form.Get("client_secret")
	}
	if clientID != "client-test" || clientSecret != "secret-test" {
		f.writeJSON(writer, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	switch request.Form.Get("grant_type") {
	case "authorization_code":
		f.codeVerifier = request.Form.Get("code_verifier")
		if f.expectedVerifier != "" && f.codeVerifier != f.expectedVerifier {
			f.writeJSON(writer, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
			return
		}
		nonce := f.expectedNonce
		if f.badNonce {
			nonce = "unexpected-nonce"
		}
		f.writeToken(writer, "access-one", "refresh-one", nonce)
	case "refresh_token":
		if request.Form.Get("refresh_token") != "refresh-one" {
			f.writeJSON(writer, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
			return
		}
		f.writeToken(writer, "access-two", "refresh-two", "")
	default:
		f.writeJSON(writer, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})
	}
}

func (f *oidcFixture) writeToken(writer http.ResponseWriter, accessToken string, refreshToken string, nonce string) {
	idToken, err := f.idToken(nonce)
	if err != nil {
		f.writeJSON(writer, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	f.writeJSON(writer, http.StatusOK, map[string]any{
		"access_token":  accessToken,
		"token_type":    "Bearer",
		"expires_in":    3600,
		"refresh_token": refreshToken,
		"id_token":      idToken,
		"scope":         "openid profile offline_access",
	})
}

func (f *oidcFixture) idToken(nonce string) (string, error) {
	claims := jwt.MapClaims{
		"iss": f.server.URL,
		"sub": "user-1",
		"aud": "client-test",
		"exp": time.Now().Add(time.Hour).Unix(),
		"iat": time.Now().Unix(),
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = "test-key"
	return token.SignedString(f.privateKey)
}

func (f *oidcFixture) logoutToken(includeEvent bool) (string, error) {
	claims := jwt.MapClaims{
		"iss": f.server.URL,
		"sub": "user-1",
		"aud": "client-test",
		"jti": "logout-1",
		"exp": time.Now().Add(time.Hour).Unix(),
		"iat": time.Now().Unix(),
	}
	if includeEvent {
		claims["events"] = map[string]map[string]string{backchannelLogoutEvent: {}}
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = "test-key"
	return token.SignedString(f.privateKey)
}

func (f *oidcFixture) jwk() map[string]string {
	exponent := big.NewInt(int64(f.privateKey.PublicKey.E)).Bytes()
	return map[string]string{
		"kty": "RSA",
		"use": "sig",
		"alg": "RS256",
		"kid": "test-key",
		"n":   base64.RawURLEncoding.EncodeToString(f.privateKey.PublicKey.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString(exponent),
	}
}

func (f *oidcFixture) writeJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}

func callbackURL(t *testing.T, redirectURL string, code string, state string) string {
	t.Helper()
	callback, err := url.Parse(redirectURL)
	if err != nil {
		t.Fatal(err)
	}
	query := callback.Query()
	query.Set("code", code)
	query.Set("state", state)
	callback.RawQuery = query.Encode()
	return callback.String()
}

func TestAuthorizationErrorOnlyExposesProtocolCode(t *testing.T) {
	err := (&AuthorizationError{Code: "access_denied"}).Error()
	if err != "oidc authorization failed: access_denied" {
		t.Fatalf("unexpected authorization error text: %s", err)
	}
}
