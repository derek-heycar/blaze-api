package usecase

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"errors"

	"github.com/geniusrabbit/blaze-api/pkg/acl"
	"github.com/geniusrabbit/blaze-api/pkg/context/session"
	"github.com/geniusrabbit/blaze-api/repository/directaccesstoken"
	"github.com/geniusrabbit/blaze-api/repository/directaccesstoken/models"
)

var (
	// ErrTokenForAnotherUser is returned when userID names a user other than the session user.
	ErrTokenForAnotherUser = errors.New("an access token can be generated only for the session user")
	// ErrTokenWithoutUser is returned when a token is generated outside a user session.
	ErrTokenWithoutUser = errors.New("an access token must belong to a user")
	// ErrDescriptionTooLong is returned when the token name is longer than MaxDescriptionLength characters.
	ErrDescriptionTooLong = fmt.Errorf("description is too long, at most %d characters", MaxDescriptionLength)
)

// MaxDescriptionLength is the longest token name, in characters, after trimming.
const MaxDescriptionLength = 100

type tokenScope int

const (
	scopeOwner tokenScope = iota
	scopeAccount
	scopeAll
)

// Usecase handles business logic for direct access tokens.
type Usecase struct {
	repo directaccesstoken.Repository
}

// New creates a new direct access token usecase instance.
func New(repo directaccesstoken.Repository) *Usecase {
	return &Usecase{repo: repo}
}

// Get retrieves a direct access token by ID with permission checks.
// Without the account or all cover only the session user's tokens are visible.
func (u *Usecase) Get(ctx context.Context, id uint64) (*models.DirectAccessToken, error) {
	if err := session.DenyDirectTokenSession(ctx); err != nil {
		return nil, err
	}
	accToken, err := u.repo.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if !acl.HaveAccessView(ctx, accToken) || !tokenInScope(ctx, accToken, scopeFor(ctx, acl.PermView)) {
		return nil, fmt.Errorf("%s: %w", "get access token", acl.ErrNoPermissions)
	}
	return accToken, nil
}

// FetchList retrieves a filtered and paginated list of direct access tokens.
func (u *Usecase) FetchList(ctx context.Context, opts ...directaccesstoken.QOption) ([]*models.DirectAccessToken, error) {
	if err := session.DenyDirectTokenSession(ctx); err != nil {
		return nil, err
	}
	if !acl.HaveAccessList(ctx, &models.DirectAccessToken{AccountID: session.AccountID(ctx)}) {
		return nil, fmt.Errorf("%s: %w", "list access tokens", acl.ErrNoPermissions)
	}
	return u.repo.FetchList(ctx, scopedOptions(ctx, opts, scopeFor(ctx, acl.PermList))...)
}

// Count returns the total count of direct access tokens matching the filter.
func (u *Usecase) Count(ctx context.Context, opts ...directaccesstoken.QOption) (int64, error) {
	if err := session.DenyDirectTokenSession(ctx); err != nil {
		return 0, err
	}
	if !acl.HaveAccessCount(ctx, &models.DirectAccessToken{AccountID: session.AccountID(ctx)}) {
		return 0, fmt.Errorf("%s: %w", "count access tokens", acl.ErrNoPermissions)
	}
	return u.repo.Count(ctx, scopedOptions(ctx, opts, scopeFor(ctx, acl.PermCount))...)
}

// Generate creates a new direct access token.
// The token always belongs to the session user; userID is accepted only when it is 0 or the session user.
// The description is trimmed. An invalid expiresAt gives a token without expiration.
func (u *Usecase) Generate(ctx context.Context, userID, accountID uint64, description string, expiresAt sql.Null[time.Time], scopes []string) (*models.DirectAccessToken, error) {
	if err := session.DenyDirectTokenSession(ctx); err != nil {
		return nil, err
	}
	description = strings.TrimSpace(description)
	if utf8.RuneCountInString(description) > MaxDescriptionLength {
		return nil, ErrDescriptionTooLong
	}
	sessionUserID := session.UserID(ctx)
	if sessionUserID == 0 {
		return nil, ErrTokenWithoutUser
	}
	if userID == 0 {
		userID = sessionUserID
	}
	if userID != sessionUserID {
		return nil, ErrTokenForAnotherUser
	}
	normalizedScopes, err := directaccesstoken.NormalizeScopes(scopes)
	if err != nil {
		return nil, err
	}
	if !acl.HaveAccessCreate(ctx, &models.DirectAccessToken{
		UserID:    sql.Null[uint64]{V: userID, Valid: true},
		AccountID: accountID,
	}) {
		return nil, fmt.Errorf("%s: %w", "generate access token", acl.ErrNoPermissions)
	}
	return u.repo.Generate(ctx, userID, accountID, description, expiresAt, normalizedScopes)
}

// Revoke revokes direct access tokens matching the filter criteria.
// Without directaccesstoken.delete.account or .all only the session user's tokens are revoked.
func (u *Usecase) Revoke(ctx context.Context, opts ...directaccesstoken.QOption) error {
	if err := session.DenyDirectTokenSession(ctx); err != nil {
		return err
	}
	accountToken := &models.DirectAccessToken{AccountID: session.AccountID(ctx)}
	if !acl.HaveAccessDelete(ctx, accountToken) && !acl.HaveAccessList(ctx, accountToken) {
		return fmt.Errorf("%s: %w", "revoke access tokens", acl.ErrNoPermissions)
	}
	return u.repo.Revoke(ctx, scopedOptions(ctx, opts, scopeFor(ctx, acl.PermDelete))...)
}

func scopeFor(ctx context.Context, action string) tokenScope {
	resource := &models.DirectAccessToken{}
	switch {
	case acl.HaveObjectPermissions(ctx, resource, action+".all"):
		return scopeAll
	case acl.HaveObjectPermissions(ctx, resource, action+".account"):
		return scopeAccount
	}
	return scopeOwner
}

func scopedOptions(ctx context.Context, opts []directaccesstoken.QOption, scope tokenScope) []directaccesstoken.QOption {
	switch scope {
	case scopeAll:
		return opts
	case scopeAccount:
		return append(opts, &directaccesstoken.Filter{AccountID: []uint64{session.AccountID(ctx)}})
	}
	return append(opts, &directaccesstoken.Filter{
		AccountID: []uint64{session.AccountID(ctx)},
		UserID:    []uint64{session.UserID(ctx)},
	})
}

func tokenInScope(ctx context.Context, token *models.DirectAccessToken, scope tokenScope) bool {
	switch scope {
	case scopeAll:
		return true
	case scopeAccount:
		return token.AccountID == session.AccountID(ctx)
	}
	return token.AccountID == session.AccountID(ctx) && token.UserID.Valid && token.UserID.V == session.UserID(ctx)
}
