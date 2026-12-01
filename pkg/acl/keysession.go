package acl

import (
	"context"
	"slices"
	"strings"
	"sync"

	"github.com/geniusrabbit/blaze-api/pkg/context/session"
)

// AnyResource matches every resource in ForbidToKeySessions.
const AnyResource = `*`

type keySessionRule struct {
	resource string
	action   string
}

var (
	keySessionRulesMutex sync.RWMutex
	keySessionRules      = []keySessionRule{
		{resource: AnyResource, action: PermApprove},
		{resource: AnyResource, action: PermReject},
		{resource: `account`, action: PermCreate},
		{resource: `account`, action: PermUpdate},
		{resource: `account`, action: `register`},
	}
)

// ForbidToKeySessions refuses the actions on the resource to every API key
// session, whatever its scopes and role. Moderation (approve, reject) and
// account creation, registration and update are refused by default.
// It is meant to be called at start-up, with the permission registration;
// the rules are never removed.
func ForbidToKeySessions(resource string, actions ...string) {
	keySessionRulesMutex.Lock()
	defer keySessionRulesMutex.Unlock()
	for _, action := range actions {
		rule := keySessionRule{resource: resource, action: action}
		if !slices.Contains(keySessionRules, rule) {
			keySessionRules = append(keySessionRules, rule)
		}
	}
}

// IsForbiddenToKeySessions reports whether no API key session may use the permission.
func IsForbiddenToKeySessions(ctx context.Context, obj any, permission string) bool {
	resource, actionPath := permissionParts(ctx, obj, permission)
	action, _, _ := strings.Cut(actionPath, `.`)
	keySessionRulesMutex.RLock()
	defer keySessionRulesMutex.RUnlock()
	return slices.ContainsFunc(keySessionRules, func(rule keySessionRule) bool {
		return rule.action == action && (rule.resource == AnyResource || rule.resource == resource)
	})
}

// RefusedToKeySession reports whether an API key session asks for a permission
// that no key may use.
func RefusedToKeySession(ctx context.Context, obj any, permissions ...string) bool {
	if !session.IsDirectTokenSession(ctx) {
		return false
	}
	return slices.ContainsFunc(permissions, func(permission string) bool {
		return IsForbiddenToKeySessions(ctx, obj, permission)
	})
}
