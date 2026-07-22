package meoshouoidc

import "errors"

var (
	ErrInvalidConfig   = errors.New("invalid oidc client configuration")
	ErrInvalidCallback = errors.New("invalid oidc callback")
	ErrStateMismatch   = errors.New("oidc state mismatch")
	ErrIDToken         = errors.New("invalid oidc id token")
)

type AuthorizationError struct {
	Code string
}

func (e *AuthorizationError) Error() string {
	if e == nil || e.Code == "" {
		return "oidc authorization failed"
	}
	return "oidc authorization failed: " + e.Code
}
