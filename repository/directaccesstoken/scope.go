package directaccesstoken

import (
	"errors"
	"fmt"
	"slices"

	"github.com/geniusrabbit/blaze-api/pkg/context/session"
)

const (
	ScopeRead  = session.CredentialScopeRead
	ScopeWrite = session.CredentialScopeWrite
)

var ErrUnknownScope = errors.New("unknown access token scope")

func AllScopes() []string {
	return []string{ScopeRead, ScopeWrite}
}

func NormalizeScopes(scopes []string) ([]string, error) {
	allScopes := AllScopes()
	normalized := []string{ScopeRead}
	for _, scope := range scopes {
		if !slices.Contains(allScopes, scope) {
			return nil, fmt.Errorf("%w: %q", ErrUnknownScope, scope)
		}
		if !slices.Contains(normalized, scope) {
			normalized = append(normalized, scope)
		}
	}
	slices.Sort(normalized)
	return normalized, nil
}

func IsKnownScope(scope string) bool {
	return slices.Contains(AllScopes(), scope)
}
