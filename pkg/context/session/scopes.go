package session

import (
	"context"
	"slices"
	"sync"
)

const (
	CredentialScopeRead  = "read"
	CredentialScopeWrite = "write"
)

type credentialScopeHolder struct {
	mutex  sync.RWMutex
	scopes []string
	isSet  bool
}

var ctxCredentialScopesKey = &struct{ s string }{"credential_scopes"}

func WithCredentialScopeHolder(ctx context.Context) context.Context {
	return context.WithValue(ctx, ctxCredentialScopesKey, &credentialScopeHolder{})
}

func SetCredentialScopes(ctx context.Context, scopes []string) {
	holder, _ := ctx.Value(ctxCredentialScopesKey).(*credentialScopeHolder)
	if holder == nil {
		return
	}
	holder.mutex.Lock()
	defer holder.mutex.Unlock()
	if holder.isSet {
		return
	}
	holder.scopes = slices.Clone(scopes)
	holder.isSet = true
}

func CredentialScopes(ctx context.Context) ([]string, bool) {
	holder, _ := ctx.Value(ctxCredentialScopesKey).(*credentialScopeHolder)
	if holder == nil {
		return nil, false
	}
	holder.mutex.RLock()
	defer holder.mutex.RUnlock()
	return slices.Clone(holder.scopes), holder.isSet
}

func HasCredentialScope(ctx context.Context, scope string) bool {
	scopes, ok := CredentialScopes(ctx)
	return ok && slices.Contains(scopes, scope)
}

func IsReadOnlyCredential(ctx context.Context) bool {
	if HasCredentialScope(ctx, CredentialScopeWrite) {
		return false
	}
	_, isSet := CredentialScopes(ctx)
	return isSet || IsDirectTokenSession(ctx)
}
