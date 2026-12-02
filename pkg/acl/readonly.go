package acl

import (
	"context"
	"slices"
	"strings"

	"github.com/geniusrabbit/blaze-api/pkg/context/session"
	"github.com/geniusrabbit/blaze-api/pkg/permissions"
)

// ReadActions are the permission actions a read-only API key may use.
var ReadActions = []string{PermView, PermList, PermCount, PermGet, PermCheck}

// IsReadPermission reports whether the permission only reads.
// A registered object name at the start of the permission is skipped, so
// `account.member.list.*` and `list.*` both read. Without a registered object
// the first part is the resource unless obj is given. The action is the next
// part, and it reads when it is one of ReadActions.
func IsReadPermission(ctx context.Context, obj any, permission string) bool {
	_, actionPath := permissionParts(ctx, obj, permission)
	action, _, _ := strings.Cut(actionPath, `.`)
	return slices.Contains(ReadActions, action)
}

// RefusedToReadOnlyCredential reports whether a read-only API key session asks
// for a permission that is not a read.
func RefusedToReadOnlyCredential(ctx context.Context, obj any, permissions ...string) bool {
	if !session.IsReadOnlyCredential(ctx) {
		return false
	}
	return slices.ContainsFunc(permissions, func(permission string) bool {
		return !IsReadPermission(ctx, obj, permission)
	})
}

func permissionParts(ctx context.Context, obj any, permission string) (string, string) {
	if objectName := registeredObjectPrefix(ctx, permission); objectName != `` {
		return objectName, permission[len(objectName)+1:]
	}
	if obj != nil {
		return objectResourceName(obj), permission
	}
	resource, action, _ := strings.Cut(permission, `.`)
	return resource, action
}

func objectResourceName(obj any) string {
	if named, isNamed := obj.(interface{ RBACResourceName() string }); isNamed {
		return named.RBACResourceName()
	}
	return ``
}

func registeredObjectPrefix(ctx context.Context, permission string) string {
	manager, _ := ctx.Value(permissions.CtxPermissionManagerObject).(*permissions.Manager)
	if manager == nil {
		return ``
	}
	for index := len(permission) - 1; index > 0; index-- {
		if permission[index] == '.' && manager.ObjectByName(permission[:index]) != nil {
			return permission[:index]
		}
	}
	return ``
}
