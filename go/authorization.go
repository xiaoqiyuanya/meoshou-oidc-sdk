package meoshouoidc

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	ProviderGitHub = "github"
	ProviderYuu    = "yuu"
	ProviderQQ     = "qq"
	ProviderWeChat = "wechat"
	ProviderWeibo  = "weibo"
)

var providerCodePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

type authorizationParams struct {
	provider string
}

type AuthorizationOption func(*authorizationParams)

func WithProvider(provider string) AuthorizationOption {
	return func(params *authorizationParams) {
		params.provider = strings.TrimSpace(provider)
	}
}

func (c *Client) BeginAuthorization(opts ...AuthorizationOption) (*AuthorizationRequest, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: client is nil", ErrInvalidConfig)
	}
	params := authorizationParams{}
	for _, opt := range opts {
		if opt != nil {
			opt(&params)
		}
	}
	if err := validateProviderCode(params.provider); err != nil {
		return nil, err
	}
	state, err := randomURLValue(32)
	if err != nil {
		return nil, err
	}
	nonce, err := randomURLValue(32)
	if err != nil {
		return nil, err
	}
	verifier, err := randomURLValue(64)
	if err != nil {
		return nil, err
	}
	authURL := c.oauthConfig.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier))
	if params.provider != "" {
		parsed, err := url.Parse(authURL)
		if err != nil {
			return nil, fmt.Errorf("%w: authorization url: %v", ErrInvalidConfig, err)
		}
		query := parsed.Query()
		query.Set("provider", params.provider)
		parsed.RawQuery = query.Encode()
		authURL = parsed.String()
	}
	return &AuthorizationRequest{
		AuthorizationURL: authURL,
		State:            state,
		Nonce:            nonce,
		CodeVerifier:     verifier,
	}, nil
}

func validateProviderCode(provider string) error {
	if provider == "" {
		return nil
	}
	if !providerCodePattern.MatchString(provider) {
		return fmt.Errorf("%w: provider must be a lowercase platform code such as github or yuu", ErrInvalidConfig)
	}
	return nil
}
