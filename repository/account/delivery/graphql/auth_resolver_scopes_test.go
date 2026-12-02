package graphql

import (
	"context"
	"testing"
	"time"

	"github.com/geniusrabbit/blaze-api/pkg/auth/jwt"
	"github.com/geniusrabbit/blaze-api/pkg/context/session"
	"github.com/geniusrabbit/blaze-api/repository/user/testutil"
	gqlmodels "github.com/geniusrabbit/blaze-api/server/graphql/models"
)

func currentSessionContext(scopes []string) context.Context {
	accountObject := &guardAccount{}
	accountObject.SetID(9)
	ctx := session.WithUserAccount(context.Background(), testutil.Stub(7), accountObject)
	ctx = session.WithCredentialScopeHolder(ctx)
	if scopes != nil {
		ctx = session.WithAuthorizerCode(ctx, session.AuthorizerCodeDirectToken)
		session.SetCredentialScopes(ctx, scopes)
	}
	return ctx
}

func TestCurrentSessionReturnsAPIKeyScopes(t *testing.T) {
	t.Parallel()

	resolver := &AuthResolver[*testutil.User, *guardAccount]{provider: jwt.NewDefaultProvider("secret", time.Hour, false)}
	sessionToken, err := resolver.CurrentSession(currentSessionContext([]string{"read", "run_pause"}))
	if err != nil {
		t.Fatalf("current session: %v", err)
	}
	want := []gqlmodels.DirectAccessTokenScope{gqlmodels.DirectAccessTokenScopeRead, gqlmodels.DirectAccessTokenScopeRunPause}
	if len(sessionToken.Scopes) != len(want) || sessionToken.Scopes[0] != want[0] || sessionToken.Scopes[1] != want[1] {
		t.Fatalf("scopes = %v, want %v", sessionToken.Scopes, want)
	}
}

func TestCurrentSessionHasNoScopesForLoginToken(t *testing.T) {
	t.Parallel()

	resolver := &AuthResolver[*testutil.User, *guardAccount]{provider: jwt.NewDefaultProvider("secret", time.Hour, false)}
	sessionToken, err := resolver.CurrentSession(currentSessionContext(nil))
	if err != nil {
		t.Fatalf("current session: %v", err)
	}
	if sessionToken.Scopes != nil {
		t.Fatalf("scopes = %v, want nil for a login token", sessionToken.Scopes)
	}
}
