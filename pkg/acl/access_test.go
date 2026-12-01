package acl_test

import (
	"context"
	"testing"

	"github.com/demdxx/rbac"

	"github.com/geniusrabbit/blaze-api/pkg/acl"
	"github.com/geniusrabbit/blaze-api/pkg/context/session"
	"github.com/geniusrabbit/blaze-api/pkg/permissions"
	"github.com/geniusrabbit/blaze-api/repository/account"
	accountModels "github.com/geniusrabbit/blaze-api/repository/account/models"
	"github.com/geniusrabbit/blaze-api/repository/user/testutil"
)

type campaignResource struct {
	AccountID uint64
}

func (*campaignResource) RBACResourceName() string { return "campaign" }

func (resource *campaignResource) OwnerAccountID() uint64 { return resource.AccountID }

type memberResource struct{}

func (*memberResource) RBACResourceName() string { return "account.member" }

type accountResource struct{}

func (*accountResource) RBACResourceName() string { return "account" }

type roleResource struct{}

func (*roleResource) RBACResourceName() string { return "role" }

type certificateResource struct{}

func (*certificateResource) RBACResourceName() string { return "certificate" }

type testAccount struct {
	accountModels.AccountBase
}

func (*testAccount) NewWithIDs(id uint64, _ ...uint64) account.Model {
	accountObject := &testAccount{}
	accountObject.SetID(id)
	return accountObject
}

const sessionAccountID = 9

func testManager(t *testing.T) *permissions.Manager {
	t.Helper()
	manager := &permissions.Manager{Manager: rbac.NewManager(nil)}
	acl.InitModelPermissions(manager, &campaignResource{}, &memberResource{}, &accountResource{}, &roleResource{}, &certificateResource{})
	registrations := map[any][]string{
		&campaignResource{}: {acl.PermView, acl.PermList, acl.PermCount, acl.PermCreate, acl.PermUpdate, acl.PermDelete, "run", "pause", acl.PermApprove, acl.PermReject},
		&memberResource{}:   {acl.PermView, acl.PermList, acl.PermCount, "invite", acl.PermUpdate, acl.PermReject},
		&accountResource{}:  {acl.PermView, acl.PermUpdate},
	}
	for resource, names := range registrations {
		if err := manager.RegisterNewOwningPermissions(resource, names); err != nil {
			t.Fatalf("register owning permissions: %v", err)
		}
	}
	if err := manager.RegisterNewPermissions(&memberResource{}, []string{"roles.set.account"}); err != nil {
		t.Fatalf("register member permissions: %v", err)
	}
	if err := manager.RegisterNewPermission(&roleResource{}, acl.PermCheck); err != nil {
		t.Fatalf("register role check: %v", err)
	}
	if err := manager.RegisterNewPermission(nil, "account.register"); err != nil {
		t.Fatalf("register account.register: %v", err)
	}
	return manager
}

func roleContext(t *testing.T, permissionNames ...string) context.Context {
	t.Helper()
	ctx := context.Background()
	manager := testManager(t)
	rolePermissions := make([]any, 0, len(permissionNames))
	for _, permissionName := range permissionNames {
		rolePermissions = append(rolePermissions, permissionName)
	}
	manager.RegisterRole(ctx, rbac.MustNewRole("test-role", rbac.WithPermissions(rolePermissions...)))
	accountObject := &testAccount{}
	accountObject.SetID(sessionAccountID)
	accountObject.SetPermissions(manager.Role(ctx, "test-role"))
	ctx = permissions.WithManager(ctx, manager)
	return session.WithUserAccount(ctx, testutil.Stub(7), accountObject)
}

func asKey(ctx context.Context, scopes ...string) context.Context {
	ctx = session.WithAuthorizerCode(session.WithCredentialScopeHolder(ctx), session.AuthorizerCodeDirectToken)
	session.SetCredentialScopes(ctx, scopes)
	return ctx
}

func allCampaignPermissions(t *testing.T) context.Context {
	t.Helper()
	return roleContext(t, "campaign.*.all", "role.check", "account.register")
}

func ownCampaign() *campaignResource {
	return &campaignResource{AccountID: sessionAccountID}
}

func changeChecks() map[string]func(context.Context) bool {
	return map[string]func(context.Context) bool{
		"create": func(ctx context.Context) bool { return acl.HaveAccessCreate(ctx, ownCampaign()) },
		"update": func(ctx context.Context) bool { return acl.HaveAccessUpdate(ctx, ownCampaign()) },
		"delete": func(ctx context.Context) bool { return acl.HaveAccessDelete(ctx, ownCampaign()) },
		"run":    func(ctx context.Context) bool { return acl.HaveObjectPermissions(ctx, ownCampaign(), "run.*") },
		"pause":  func(ctx context.Context) bool { return acl.HaveObjectPermissions(ctx, ownCampaign(), "pause.*") },
		"has":    func(ctx context.Context) bool { return acl.HasPermission(ctx, "campaign.create.all") },
	}
}

func readChecks() map[string]func(context.Context) bool {
	return map[string]func(context.Context) bool{
		"view":  func(ctx context.Context) bool { return acl.HaveAccessView(ctx, ownCampaign()) },
		"list":  func(ctx context.Context) bool { return acl.HaveAccessList(ctx, ownCampaign()) },
		"count": func(ctx context.Context) bool { return acl.HaveAccessCount(ctx, ownCampaign()) },
		"has":   func(ctx context.Context) bool { return acl.HasPermission(ctx, "campaign.view.all") },
	}
}

func TestReadOnlyKeyIsRefusedChanges(t *testing.T) {
	t.Parallel()

	for keyName, ctx := range map[string]context.Context{
		"read key":          asKey(allCampaignPermissions(t), session.CredentialScopeRead),
		"key without scope": session.WithAuthorizerCode(allCampaignPermissions(t), session.AuthorizerCodeDirectToken),
	} {
		for name, check := range changeChecks() {
			if check(ctx) {
				t.Errorf("%s %s: passed a change check", keyName, name)
			}
		}
		for name, check := range readChecks() {
			if !check(ctx) {
				t.Errorf("%s %s: refused a read check", keyName, name)
			}
		}
	}
}

func TestWriteKeyAndLoginPassChanges(t *testing.T) {
	t.Parallel()

	for sessionName, ctx := range map[string]context.Context{
		"write key": asKey(allCampaignPermissions(t), session.CredentialScopeRead, session.CredentialScopeWrite),
		"login":     session.WithAuthorizerCode(allCampaignPermissions(t), "jwt"),
	} {
		for name, check := range changeChecks() {
			if !check(ctx) {
				t.Errorf("%s %s: refused", sessionName, name)
			}
		}
	}
}

func TestRoleStillLimitsAWriteKey(t *testing.T) {
	t.Parallel()

	ctx := asKey(roleContext(t, "campaign.view.all"), session.CredentialScopeRead, session.CredentialScopeWrite)
	if acl.HaveAccessUpdate(ctx, ownCampaign()) {
		t.Error("a write key passed update without the role permission")
	}
	if acl.HasPermission(ctx, "campaign.create.all") {
		t.Error("HasPermission passed without the role permission")
	}
}

func TestNoPermCheckIsNotLimitedByScopes(t *testing.T) {
	t.Parallel()

	ctx := acl.WithNoPermCheck(asKey(roleContext(t), session.CredentialScopeRead))
	if !acl.HaveAccessUpdate(ctx, ownCampaign()) {
		t.Error("an internal no-perm-check context was refused")
	}
}

func TestIsReadPermission(t *testing.T) {
	t.Parallel()

	ctx := permissions.WithManager(context.Background(), testManager(t))
	withObject := map[string]bool{
		"view.*":         true,
		"list.account":   true,
		"count.owner":    true,
		"get.*":          true,
		"create.*":       false,
		"update.account": false,
		"run.*":          false,
		"pause.account":  false,
		"password.set.*": false,
		"roles.set.*":    false,
		"*":              false,
		"":               false,
	}
	for permission, isRead := range withObject {
		if acl.IsReadPermission(ctx, ownCampaign(), permission) != isRead {
			t.Errorf("object %q: IsReadPermission = %v, want %v", permission, !isRead, isRead)
		}
	}
	byName := map[string]bool{
		"campaign.view.*":                  true,
		"campaign.list.account":            true,
		"account.member.list.*":            true,
		"account.member.view.owner":        true,
		"certificate.view.statistic.owner": true,
		"role.check":                       true,
		"permission.list":                  true,
		"campaign.update.account":          false,
		"campaign.run.*":                   false,
		"account.member.invite.*":          false,
		"account.member.roles.set.account": false,
		"account.register":                 false,
		"account.update.owner":             false,
		"user.password.reset.owner":        false,
		"permissions":                      false,
	}
	for permission, isRead := range byName {
		if acl.IsReadPermission(ctx, nil, permission) != isRead {
			t.Errorf("name %q: IsReadPermission = %v, want %v", permission, !isRead, isRead)
		}
	}
}

func TestRefusedToReadOnlyCredentialWithSeveralPermissions(t *testing.T) {
	t.Parallel()

	ctx := asKey(permissions.WithManager(context.Background(), testManager(t)), session.CredentialScopeRead)
	if acl.RefusedToReadOnlyCredential(ctx, nil, "campaign.view.*", "campaign.list.*") {
		t.Error("reads were refused")
	}
	if !acl.RefusedToReadOnlyCredential(ctx, nil, "campaign.view.*", "campaign.update.*") {
		t.Error("a list with one change was not refused")
	}
}

type walletResource struct{}

func (*walletResource) RBACResourceName() string { return "wallet" }

func TestKeySessionsAreRefusedModerationAndAccounts(t *testing.T) {
	t.Parallel()

	manager := testManager(t)
	ctx := permissions.WithManager(context.Background(), manager)
	writeKey := asKey(ctx, session.CredentialScopeRead, session.CredentialScopeWrite)
	login := session.WithAuthorizerCode(ctx, "jwt")
	forbidden := map[string]struct {
		obj        any
		permission string
	}{
		"approve by name":     {permission: "campaign.approve.all"},
		"reject by name":      {permission: "account.member.reject.account"},
		"approve with object": {obj: ownCampaign(), permission: "approve.*"},
		"reject with object":  {obj: ownCampaign(), permission: "reject.account"},
		"account create":      {permission: "account.create.*"},
		"account update":      {permission: "account.update.owner"},
		"account update obj":  {obj: &accountResource{}, permission: "update.*"},
		"account register":    {permission: "account.register"},
	}
	for name, testCase := range forbidden {
		if !acl.RefusedToKeySession(writeKey, testCase.obj, testCase.permission) {
			t.Errorf("%s: a write key is not refused", name)
		}
		if acl.RefusedToKeySession(login, testCase.obj, testCase.permission) {
			t.Errorf("%s: a login is refused", name)
		}
	}
	allowed := map[string]struct {
		obj        any
		permission string
	}{
		"campaign update":     {permission: "campaign.update.account"},
		"campaign run":        {obj: ownCampaign(), permission: "run.*"},
		"account view":        {permission: "account.view.owner"},
		"member invite":       {permission: "account.member.invite.*"},
		"member update":       {permission: "account.member.update.account"},
		"campaign create obj": {obj: ownCampaign(), permission: "create.*"},
	}
	for name, testCase := range allowed {
		if acl.RefusedToKeySession(writeKey, testCase.obj, testCase.permission) {
			t.Errorf("%s: a write key is refused", name)
		}
	}
}

func TestForbidToKeySessionsAddsAResource(t *testing.T) {
	manager := testManager(t)
	acl.InitModelPermissions(manager, &walletResource{})
	ctx := asKey(permissions.WithManager(context.Background(), manager), session.CredentialScopeRead, session.CredentialScopeWrite)
	if acl.RefusedToKeySession(ctx, &walletResource{}, "transfer_test.*") {
		t.Fatal("an unregistered action was refused")
	}
	acl.ForbidToKeySessions("wallet", "transfer_test")
	if !acl.RefusedToKeySession(ctx, &walletResource{}, "transfer_test.*") || !acl.RefusedToKeySession(ctx, nil, "wallet.transfer_test.all") {
		t.Fatal("a forbidden wallet action was not refused")
	}
	if acl.RefusedToKeySession(ctx, ownCampaign(), "transfer_test.*") {
		t.Fatal("the rule leaked to another resource")
	}
}

func TestWriteKeyIsRefusedModerationInHelpers(t *testing.T) {
	t.Parallel()

	ctx := asKey(roleContext(t, "campaign.*.all"), session.CredentialScopeRead, session.CredentialScopeWrite)
	if acl.HaveAccessApprove(ctx, ownCampaign()) || acl.HaveAccessReject(ctx, ownCampaign()) {
		t.Fatal("a write key passed approve or reject")
	}
	if !acl.HaveAccessUpdate(ctx, ownCampaign()) {
		t.Fatal("a write key lost update")
	}
	login := session.WithAuthorizerCode(roleContext(t, "campaign.*.all"), "jwt")
	if !acl.HaveAccessApprove(login, ownCampaign()) {
		t.Fatal("a login lost approve")
	}
}
