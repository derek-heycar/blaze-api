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

	SetCredentialScopes(ctx, []string{"read", "write"})
	scopes, ok := CredentialScopes(ctx)
	if !ok {
		t.Fatal("scopes not stored")
	}
	if len(scopes) != 2 || scopes[0] != "read" || scopes[1] != "write" {
		t.Fatalf("scopes = %v, want [read write]", scopes)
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
	SetCredentialScopes(ctx, []string{"read", "write", "write"})
	scopes, _ := CredentialScopes(ctx)
	if len(scopes) != 1 || scopes[0] != "read" {
		t.Fatalf("scopes = %v, want the first value [read]", scopes)
	}
}

func TestIsReadOnlyCredential(t *testing.T) {
	t.Parallel()

	keyContext := func(scopes ...string) context.Context {
		ctx := WithAuthorizerCode(WithCredentialScopeHolder(context.Background()), AuthorizerCodeDirectToken)
		SetCredentialScopes(ctx, scopes)
		return ctx
	}
	cases := map[string]struct {
		ctx      context.Context
		readOnly bool
	}{
		"read key":                    {ctx: keyContext(CredentialScopeRead), readOnly: true},
		"key with an empty list":      {ctx: keyContext(), readOnly: true},
		"key with unknown scopes":     {ctx: keyContext("run_pause", "admin"), readOnly: true},
		"write key":                   {ctx: keyContext(CredentialScopeRead, CredentialScopeWrite), readOnly: false},
		"key session without scopes":  {ctx: WithAuthorizerCode(context.Background(), AuthorizerCodeDirectToken), readOnly: true},
		"key session with unset list": {ctx: WithAuthorizerCode(WithCredentialScopeHolder(context.Background()), AuthorizerCodeDirectToken), readOnly: true},
		"login":                       {ctx: WithAuthorizerCode(context.Background(), "jwt"), readOnly: false},
		"login with a holder":         {ctx: WithAuthorizerCode(WithCredentialScopeHolder(context.Background()), "jwt"), readOnly: false},
		"no session":                  {ctx: context.Background(), readOnly: false},
	}
	for name, testCase := range cases {
		if IsReadOnlyCredential(testCase.ctx) != testCase.readOnly {
			t.Errorf("%s: IsReadOnlyCredential = %v, want %v", name, !testCase.readOnly, testCase.readOnly)
		}
	}
}
