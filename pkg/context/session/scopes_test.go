package session

import (
	"context"
	"testing"
)

func TestCredentialScopesAreSetThroughTheHolder(t *testing.T) {
	t.Parallel()

	ctx := WithCredentialScopeHolder(context.Background())
	if _, ok := CredentialScopes(ctx); ok {
		t.Fatal("empty holder reported scopes")
	}

	SetCredentialScopes(ctx, []string{"read", "run_pause"})
	scopes, ok := CredentialScopes(ctx)
	if !ok {
		t.Fatal("scopes not stored")
	}
	if len(scopes) != 2 || scopes[0] != "read" || scopes[1] != "run_pause" {
		t.Fatalf("scopes = %v, want [read run_pause]", scopes)
	}
}

func TestCredentialScopesWithoutHolder(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	SetCredentialScopes(ctx, []string{"read"})
	if _, ok := CredentialScopes(ctx); ok {
		t.Fatal("scopes stored without a holder")
	}
}

func TestHasCredentialScope(t *testing.T) {
	t.Parallel()

	ctx := WithCredentialScopeHolder(context.Background())
	SetCredentialScopes(ctx, []string{"read"})
	if !HasCredentialScope(ctx, "read") {
		t.Fatal("read scope not found")
	}
	if HasCredentialScope(ctx, "write") {
		t.Fatal("write scope reported without being granted")
	}
	if HasCredentialScope(context.Background(), "read") {
		t.Fatal("scope reported for a context without scopes")
	}
}

func TestCredentialScopesAreSetOnce(t *testing.T) {
	t.Parallel()

	ctx := WithCredentialScopeHolder(context.Background())
	SetCredentialScopes(ctx, []string{"read"})
	SetCredentialScopes(ctx, []string{"read", "write", "run_pause"})
	scopes, _ := CredentialScopes(ctx)
	if len(scopes) != 1 || scopes[0] != "read" {
		t.Fatalf("scopes = %v, want the first value [read]", scopes)
	}
}
