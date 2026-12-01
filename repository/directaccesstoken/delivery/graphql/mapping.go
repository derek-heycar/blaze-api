package graphql

import (
	"strings"
	"time"

	"github.com/demdxx/gocast/v2"
	"github.com/demdxx/xtypes"
	pkgModels "github.com/geniusrabbit/blaze-api/pkg/models"
	"github.com/geniusrabbit/blaze-api/repository/directaccesstoken"
	gqlmodels "github.com/geniusrabbit/blaze-api/server/graphql/models"
)

func FromDirectAccessToken(token *directaccesstoken.DirectAccessToken) *gqlmodels.DirectAccessToken {
	if token == nil {
		return nil
	}
	return &gqlmodels.DirectAccessToken{
		ID:          token.ID,
		Token:       token.Token,
		UserID:      gocast.IfThen(token.UserID.Valid, &token.UserID.V, nil),
		AccountID:   token.AccountID,
		Scopes:      ScopesToGraphQL(token.Scopes),
		Description: token.Description,
		CreatedAt:   token.CreatedAt,
		ExpiresAt:   gocast.IfThen(token.ExpiresAt.Valid, &token.ExpiresAt.V, nil),
	}
}

func FromDirectAccessTokenModelList(list []*directaccesstoken.DirectAccessToken) []*gqlmodels.DirectAccessToken {
	return xtypes.SliceApply(list, FromDirectAccessToken)
}

func FromFilterGraphQL(fl *gqlmodels.DirectAccessTokenListFilter) *directaccesstoken.Filter {
	if fl == nil {
		return nil
	}
	return &directaccesstoken.Filter{
		ID:        fl.ID,
		Token:     fl.Token,
		UserID:    fl.UserID,
		AccountID: fl.AccountID,
		MinExpiresAt: gocast.IfThenExec(fl.MinExpiresAt != nil,
			func() time.Time { return *fl.MinExpiresAt }, func() time.Time { return time.Time{} }),
		MaxExpiresAt: gocast.IfThenExec(fl.MaxExpiresAt != nil,
			func() time.Time { return *fl.MaxExpiresAt }, func() time.Time { return time.Time{} }),
		Active: fl.Active,
	}
}

func FromOrderGraphQL(ord *gqlmodels.DirectAccessTokenListOrder) *directaccesstoken.ListOrder {
	if ord == nil {
		return nil
	}
	return &directaccesstoken.ListOrder{
		ID:        pkgModels.Order(ord.ID.AsOrder()),
		Token:     pkgModels.Order(ord.Token.AsOrder()),
		UserID:    pkgModels.Order(ord.UserID.AsOrder()),
		AccountID: pkgModels.Order(ord.AccountID.AsOrder()),
		ExpiresAt: pkgModels.Order(ord.ExpiresAt.AsOrder()),
		CreatedAt: pkgModels.Order(ord.CreatedAt.AsOrder()),
	}
}

func ScopesFromGraphQL(scopes []gqlmodels.DirectAccessTokenScope) []string {
	if scopes == nil {
		return nil
	}
	return xtypes.SliceApply(scopes, func(scope gqlmodels.DirectAccessTokenScope) string {
		return strings.ToLower(string(scope))
	})
}

func ScopesToGraphQL(scopes []string) []gqlmodels.DirectAccessTokenScope {
	knownScopes := xtypes.Slice[string](scopes).Filter(directaccesstoken.IsKnownScope)
	return xtypes.SliceApply(knownScopes, func(scope string) gqlmodels.DirectAccessTokenScope {
		return gqlmodels.DirectAccessTokenScope(strings.ToUpper(scope))
	})
}
