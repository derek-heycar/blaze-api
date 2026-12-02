package directives

import (
	"errors"

	"github.com/vektah/gqlparser/v2/gqlerror"

	"github.com/geniusrabbit/blaze-api/pkg/context/session"
)

// APIKeyScopeErrorCode is the extensions.code of a refusal for a missing API key scope.
const APIKeyScopeErrorCode = "API_KEY_SCOPE"

var (
	ErrValueIsNil       = errors.New("value is nil")
	ErrValueIsEmpty     = errors.New("value is empty")
	ErrValueOutOfRange  = errors.New("value is out of range")
	ErrValueIsNotNumber = errors.New("value is not a number")
)

// NewAPIKeyScopeError returns the refusal for an API key without the write scope.
func NewAPIKeyScopeError() *gqlerror.Error {
	return &gqlerror.Error{
		Message: "the API key lacks the " + session.CredentialScopeWrite + " scope: access forbidden",
		Extensions: map[string]any{
			"code":  APIKeyScopeErrorCode,
			"scope": session.CredentialScopeWrite,
		},
	}
}
