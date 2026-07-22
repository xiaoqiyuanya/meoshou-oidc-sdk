package meoshouoidc

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

type Client struct {
	redirect    *url.URL
	provider    *oidc.Provider
	verifier    *oidc.IDTokenVerifier
	oauthConfig oauth2.Config
	httpClient  *http.Client
}

type AuthorizationRequest struct {
	AuthorizationURL string `json:"authorization_url"`
	State            string `json:"-"`
	Nonce            string `json:"-"`
	CodeVerifier     string `json:"-"`
}

type TokenSet struct {
	AccessToken  string    `json:"-"`
	RefreshToken string    `json:"-"`
	IDToken      string    `json:"-"`
	TokenType    string    `json:"token_type"`
	Expiry       time.Time `json:"expiry"`
	Subject      string    `json:"subject"`
	Scope        string    `json:"scope"`
}

type UserInfo struct {
	Subject string `json:"sub"`
	Name    string `json:"name"`
	Picture string `json:"picture"`
}

type LogoutToken struct {
	Subject string `json:"sub"`
	ID      string `json:"jti"`
}

const backchannelLogoutEvent = "http://schemas.openid.net/event/backchannel-logout"

func Discover(ctx context.Context, config Config) (*Client, error) {
	validated, err := config.validate()
	if err != nil {
		return nil, err
	}
	ctx = oidc.ClientContext(ctx, validated.httpClient)
	provider, err := oidc.NewProvider(ctx, validated.issuer.String())
	if err != nil {
		return nil, fmt.Errorf("discover oidc provider: %w", err)
	}
	endpoint := provider.Endpoint()
	if _, err := parseSecureURL(endpoint.AuthURL, false); err != nil {
		return nil, fmt.Errorf("%w: authorization endpoint: %v", ErrInvalidConfig, err)
	}
	if _, err := parseSecureURL(endpoint.TokenURL, false); err != nil {
		return nil, fmt.Errorf("%w: token endpoint: %v", ErrInvalidConfig, err)
	}
	return &Client{
		redirect: validated.redirect,
		provider: provider,
		verifier: provider.Verifier(&oidc.Config{ClientID: config.ClientID}),
		oauthConfig: oauth2.Config{
			ClientID:     config.ClientID,
			ClientSecret: config.ClientSecret,
			Endpoint:     endpoint,
			RedirectURL:  validated.redirect.String(),
			Scopes:       validated.scopes,
		},
		httpClient: validated.httpClient,
	}, nil
}

func (c *Client) Exchange(ctx context.Context, request *AuthorizationRequest, callbackURL string) (*TokenSet, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: client is nil", ErrInvalidConfig)
	}
	code, err := c.authorizationCode(request, callbackURL)
	if err != nil {
		return nil, err
	}
	token, err := c.oauthConfig.Exchange(c.withHTTPClient(ctx), code, oauth2.VerifierOption(request.CodeVerifier))
	if err != nil {
		return nil, fmt.Errorf("exchange authorization code: %w", err)
	}
	return c.toTokenSet(ctx, token, request.Nonce, true)
}

func (c *Client) Refresh(ctx context.Context, refreshToken string) (*TokenSet, error) {
	if c == nil || strings.TrimSpace(refreshToken) == "" {
		return nil, fmt.Errorf("%w: refresh token is required", ErrInvalidConfig)
	}
	token, err := c.oauthConfig.TokenSource(c.withHTTPClient(ctx), &oauth2.Token{RefreshToken: refreshToken}).Token()
	if err != nil {
		return nil, fmt.Errorf("refresh oidc token: %w", err)
	}
	if token.RefreshToken == "" {
		token.RefreshToken = refreshToken
	}
	return c.toTokenSet(ctx, token, "", false)
}

func (c *Client) UserInfo(ctx context.Context, accessToken string) (*UserInfo, error) {
	if c == nil || strings.TrimSpace(accessToken) == "" {
		return nil, fmt.Errorf("%w: access token is required", ErrInvalidConfig)
	}
	info, err := c.provider.UserInfo(c.withHTTPClient(ctx), oauth2.StaticTokenSource(&oauth2.Token{AccessToken: accessToken, TokenType: "Bearer"}))
	if err != nil {
		return nil, fmt.Errorf("retrieve oidc userinfo: %w", err)
	}
	result := &UserInfo{Subject: info.Subject}
	if err := info.Claims(result); err != nil {
		return nil, fmt.Errorf("decode oidc userinfo: %w", err)
	}
	if result.Subject == "" {
		return nil, fmt.Errorf("%w: subject is missing", ErrIDToken)
	}
	return result, nil
}

func (c *Client) VerifyBackchannelLogout(ctx context.Context, rawToken string) (*LogoutToken, error) {
	if c == nil || strings.TrimSpace(rawToken) == "" {
		return nil, fmt.Errorf("%w: logout token is required", ErrInvalidConfig)
	}
	idToken, err := c.verifier.Verify(c.withHTTPClient(ctx), rawToken)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrIDToken, err)
	}
	var claims struct {
		ID     string                     `json:"jti"`
		Events map[string]json.RawMessage `json:"events"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return nil, fmt.Errorf("%w: logout token claims", ErrIDToken)
	}
	if idToken.Subject == "" || claims.ID == "" || claims.Events[backchannelLogoutEvent] == nil {
		return nil, fmt.Errorf("%w: invalid backchannel logout token", ErrIDToken)
	}
	return &LogoutToken{Subject: idToken.Subject, ID: claims.ID}, nil
}

func (c *Client) toTokenSet(ctx context.Context, token *oauth2.Token, nonce string, requireNonce bool) (*TokenSet, error) {
	if token == nil {
		return nil, fmt.Errorf("%w: token response is empty", ErrIDToken)
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || strings.TrimSpace(rawIDToken) == "" {
		return nil, fmt.Errorf("%w: id_token is missing", ErrIDToken)
	}
	idToken, err := c.verifier.Verify(c.withHTTPClient(ctx), rawIDToken)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrIDToken, err)
	}
	if requireNonce && !constantTimeEquals(idToken.Nonce, nonce) {
		return nil, fmt.Errorf("%w: nonce does not match", ErrIDToken)
	}
	return &TokenSet{
		AccessToken:  token.AccessToken,
		RefreshToken: token.RefreshToken,
		IDToken:      rawIDToken,
		TokenType:    token.Type(),
		Expiry:       token.Expiry,
		Subject:      idToken.Subject,
		Scope:        tokenScope(token, c.oauthConfig.Scopes),
	}, nil
}

func (c *Client) withHTTPClient(ctx context.Context) context.Context {
	return oidc.ClientContext(ctx, c.httpClient)
}

func randomURLValue(size int) (string, error) {
	bytes := make([]byte, size)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(bytes), nil
}

func tokenScope(token *oauth2.Token, fallback []string) string {
	if value, ok := token.Extra("scope").(string); ok && strings.TrimSpace(value) != "" {
		return value
	}
	return strings.Join(fallback, " ")
}
