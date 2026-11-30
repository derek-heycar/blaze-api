package directaccesstoken

import (
	"errors"
	"fmt"
	"slices"
)

const (
	ScopeRead     = "read"
	ScopeWrite    = "write"
	ScopeRunPause = "run_pause"
)

var ErrUnknownScope = errors.New("unknown access token scope")

func AllScopes() []string {
	return []string{ScopeRead, ScopeRunPause, ScopeWrite}
}

func NormalizeScopes(scopes []string) ([]string, error) {
	if scopes == nil {
		return AllScopes(), nil
	}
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
