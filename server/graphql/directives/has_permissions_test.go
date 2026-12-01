package directives

import (
	"context"
	"errors"
	"testing"

	"github.com/demdxx/rbac"
	"github.com/vektah/gqlparser/v2/gqlerror"

	"github.com/geniusrabbit/blaze-api/pkg/acl"
	"github.com/geniusrabbit/blaze-api/pkg/context/session"
	"github.com/geniusrabbit/blaze-api/pkg/permissions"
	"github.com/geniusrabbit/blaze-api/repository/user"
	userModels "github.com/geniusrabbit/blaze-api/repository/user/models"
)

// permUser is a consumer user type registered as the "user" resource.
type permUser struct{ userModels.UserBase }

func (*permUser) RBACResourceName() string { return "user" }
func (*permUser) NewWithID(id uint64) user.Model {
	return &permUser{UserBase: userModels.UserBase{ID: id}}
}

func TestHasPermissionsAnonymousUserResource(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	pm := &permissions.Manager{Manager: rbac.NewManager(nil)}
	acl.InitModelPermissions(pm, &permUser{})
	_ = pm.RegisterNewOwningPermissions(&permUser{}, []string{"password.reset"})
	pm.RegisterRole(ctx,
		rbac.MustNewRole(session.AnonymousDefaultRole, rbac.WithPermissions("user.password.reset.all")))
	ctx = session.WithAnonymousUserAccount(permissions.WithManager(ctx, pm))

	called := false
	next := func(context.Context) (any, error) { called = true; return "ok", nil }

	// Before the fix the object was built from the anonymous session user
	// type, which never matches the registered "user" resource
	if _, err := HasPermissions[*permUser, *cacheTestAccount](ctx, nil, next, []string{"user.password.reset.*"}); err != nil || !called {
		t.Fatalf("anonymous with user.password.reset.all: err = %v, called = %v", err, called)
	}

	called = false
	if _, err := HasPermissions[*permUser, *cacheTestAccount](ctx, nil, next, []string{"user.update.*"}); !errors.Is(err, errAuthorizationRequired) || called {
		t.Fatalf("permission the role doesn't have: err = %v, called = %v", err, called)
	}
}

type scopeResource struct{ AccountID uint64 }

func (*scopeResource) RBACResourceName() string { return "scope_resource" }

func scopeDirectiveContext(t *testing.T, authorizerCode string, scopes ...string) context.Context {
	t.Helper()
	ctx := context.Background()
	pm := &permissions.Manager{Manager: rbac.NewManager(nil)}
	acl.InitModelPermissions(pm, &scopeResource{})
	if err := pm.RegisterNewOwningPermissions(&scopeResource{}, []string{acl.PermView, acl.PermUpdate, acl.PermApprove}); err != nil {
		t.Fatalf("register permissions: %v", err)
	}
	pm.RegisterRole(ctx, rbac.MustNewRole(session.AnonymousDefaultRole, rbac.WithPermissions("scope_resource.view.all", "scope_resource.update.all", "scope_resource.approve.all")))
	ctx = session.WithAnonymousUserAccount(permissions.WithManager(ctx, pm))
	ctx = session.WithAuthorizerCode(session.WithCredentialScopeHolder(ctx), authorizerCode)
	if scopes != nil {
		session.SetCredentialScopes(ctx, scopes)
	}
	return ctx
}

func TestDirectivesRefuseChangesToAReadOnlyKey(t *testing.T) {
	t.Parallel()

	next := func(context.Context) (any, error) { return "ok", nil }
	readKey := scopeDirectiveContext(t, session.AuthorizerCodeDirectToken, session.CredentialScopeRead)

	_, err := HasPermissions[*permUser, *cacheTestAccount](readKey, nil, next, []string{"scope_resource.update.*"})
	var scopeError *gqlerror.Error
	if !errors.As(err, &scopeError) || scopeError.Extensions["code"] != APIKeyScopeErrorCode || scopeError.Extensions["scope"] != session.CredentialScopeWrite {
		t.Fatalf("update with a read key: err = %v, want the API key scope error", err)
	}
	if scopeError.Message != "the API key lacks the write scope: access forbidden" {
		t.Fatalf("message = %q", scopeError.Message)
	}
	if result, err := HasPermissions[*permUser, *cacheTestAccount](readKey, nil, next, []string{"scope_resource.view.*"}); err != nil || result != "ok" {
		t.Fatalf("view with a read key: result = %v, err = %v", result, err)
	}
	if result, err := SkipNoPermissions(readKey, nil, next, []string{"scope_resource.update.*"}); err != nil || result != nil {
		t.Fatalf("skip directive with a read key: result = %v, err = %v", result, err)
	}
	if result, err := SkipNoPermissions(readKey, nil, next, []string{"scope_resource.view.*"}); err != nil || result != "ok" {
		t.Fatalf("skip directive read with a read key: result = %v, err = %v", result, err)
	}
}

func TestDirectivesPassChangesToAWriteKeyAndALogin(t *testing.T) {
	t.Parallel()

	next := func(context.Context) (any, error) { return "ok", nil }
	for name, ctx := range map[string]context.Context{
		"write key": scopeDirectiveContext(t, session.AuthorizerCodeDirectToken, session.CredentialScopeRead, session.CredentialScopeWrite),
		"login":     scopeDirectiveContext(t, "jwt"),
	} {
		if result, err := HasPermissions[*permUser, *cacheTestAccount](ctx, nil, next, []string{"scope_resource.update.*"}); err != nil || result != "ok" {
			t.Errorf("%s: result = %v, err = %v", name, result, err)
		}
		if result, err := SkipNoPermissions(ctx, nil, next, []string{"scope_resource.update.*"}); err != nil || result != "ok" {
			t.Errorf("%s skip directive: result = %v, err = %v", name, result, err)
		}
	}
}

func TestDirectivesRefuseModerationToEveryKey(t *testing.T) {
	t.Parallel()

	next := func(context.Context) (any, error) { return "ok", nil }
	writeKey := scopeDirectiveContext(t, session.AuthorizerCodeDirectToken, session.CredentialScopeRead, session.CredentialScopeWrite)
	if _, err := HasPermissions[*permUser, *cacheTestAccount](writeKey, nil, next, []string{"scope_resource.approve.*"}); !errors.Is(err, session.ErrDirectTokenSessionForbidden) {
		t.Fatalf("approve with a write key: err = %v, want %v", err, session.ErrDirectTokenSessionForbidden)
	}
	if result, err := SkipNoPermissions(writeKey, nil, next, []string{"scope_resource.approve.*"}); err != nil || result != nil {
		t.Fatalf("skip directive approve with a write key: result = %v, err = %v", result, err)
	}
	login := scopeDirectiveContext(t, "jwt")
	if result, err := HasPermissions[*permUser, *cacheTestAccount](login, nil, next, []string{"scope_resource.approve.*"}); err != nil || result != "ok" {
		t.Fatalf("approve with a login: result = %v, err = %v", result, err)
	}
}

func TestDirectiveRefusesAKeyBeforeTheRoleWhenAnyPermissionIsForbidden(t *testing.T) {
	t.Parallel()

	next := func(context.Context) (any, error) { return "ok", nil }
	writeKey := scopeDirectiveContext(t, session.AuthorizerCodeDirectToken, session.CredentialScopeRead, session.CredentialScopeWrite)
	if _, err := HasPermissions[*permUser, *cacheTestAccount](writeKey, nil, next, []string{"other_resource.list.*", "scope_resource.approve.*"}); !errors.Is(err, session.ErrDirectTokenSessionForbidden) {
		t.Fatalf("err = %v, want %v", err, session.ErrDirectTokenSessionForbidden)
	}
}
