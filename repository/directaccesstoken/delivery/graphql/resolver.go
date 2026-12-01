package graphql

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/demdxx/gocast/v2"

	"github.com/geniusrabbit/blaze-api/pkg/context/session"
	"github.com/geniusrabbit/blaze-api/pkg/requestid"
	"github.com/geniusrabbit/blaze-api/repository/directaccesstoken"
	datModels "github.com/geniusrabbit/blaze-api/repository/directaccesstoken/models"
	datokenrepo "github.com/geniusrabbit/blaze-api/repository/directaccesstoken/repository"
	datokenusecase "github.com/geniusrabbit/blaze-api/repository/directaccesstoken/usecase"
	"github.com/geniusrabbit/blaze-api/server/graphql/models"
)

const (
	defaultTokenLifetime    = 30 * 24 * time.Hour
	maskPrefix              = "…"
	maskedVisibleCharacters = 4
)

var (
	errExpiryCombined = errors.New("expiresAt and noExpiration cannot be combined")
	errExpiryInPast   = errors.New("expiresAt should be in future")
)

// QueryResolver handles GraphQL queries for direct access tokens.
type QueryResolver struct {
	uc directaccesstoken.Usecase
}

// NewQueryResolver creates a new QueryResolver instance.
func NewQueryResolver(uc directaccesstoken.Usecase) *QueryResolver {
	return &QueryResolver{uc: uc}
}

// NewDefaultQueryResolver returns a new QueryResolver with the default usecase.
func NewDefaultQueryResolver() *QueryResolver {
	return &QueryResolver{uc: datokenusecase.New(datokenrepo.NewDirectAccessTokenRepository())}
}

// Generate creates a new direct access token with the specified parameters.
func (r *QueryResolver) Generate(ctx context.Context, userID *uint64, description string, expiresAt *time.Time, noExpiration bool, scopes []models.DirectAccessTokenScope) (*models.DirectAccessTokenPayload, error) {
	if err := session.DenyDirectTokenSession(ctx); err != nil {
		return nil, err
	}
	tokenExpiresAt, err := generatedTokenExpiry(expiresAt, noExpiration)
	if err != nil {
		return nil, err
	}
	token, err := r.uc.Generate(ctx,
		gocast.IfThenExec(userID != nil, func() uint64 { return *userID }, func() uint64 { return 0 }),
		session.AccountID(ctx),
		description,
		tokenExpiresAt,
		ScopesFromGraphQL(scopes),
	)
	if err != nil {
		return nil, err
	}

	return &models.DirectAccessTokenPayload{
		ClientMutationID: requestid.Get(ctx),
		Token:            FromDirectAccessToken(token),
	}, nil
}

// Revoke revokes direct access tokens matching the provided filter.
func (r *QueryResolver) Revoke(ctx context.Context, filter models.DirectAccessTokenListFilter) (*models.StatusResponse, error) {
	if err := session.DenyDirectTokenSession(ctx); err != nil {
		return nil, err
	}
	err := r.uc.Revoke(ctx, FromFilterGraphQL(&filter))
	if err != nil {
		return nil, err
	}

	return &models.StatusResponse{
		ClientMutationID: requestid.Get(ctx),
		Status:           "ok",
		Message:          gocast.Ptr("token(s) revoked"),
	}, nil
}

// Get retrieves a direct access token by its ID.
// The token value is masked: it is returned only once, by Generate.
func (r *QueryResolver) Get(ctx context.Context, id uint64) (*models.DirectAccessTokenPayload, error) {
	token, err := r.uc.Get(ctx, id)
	if err != nil {
		return nil, err
	}

	return &models.DirectAccessTokenPayload{
		ClientMutationID: requestid.Get(ctx),
		Token:            FromDirectAccessToken(maskTokenValue(token)),
	}, nil
}

// List retrieves a paginated collection of direct access tokens with optional filtering and ordering.
// Token values are masked: a value is returned only once, by Generate.
func (r *QueryResolver) List(ctx context.Context, filter *models.DirectAccessTokenListFilter, order []*models.DirectAccessTokenListOrder, page *models.Page) (*DirectAccessTokenConnection, error) {
	if err := session.DenyDirectTokenSession(ctx); err != nil {
		return nil, err
	}
	return NewDirectAccessTokenConnection(ctx, r.uc, filter, order, page, maskTokenValue), nil
}

func generatedTokenExpiry(expiresAt *time.Time, noExpiration bool) (sql.Null[time.Time], error) {
	switch {
	case noExpiration && expiresAt != nil:
		return sql.Null[time.Time]{}, errExpiryCombined
	case noExpiration:
		return sql.Null[time.Time]{}, nil
	case expiresAt == nil || expiresAt.IsZero():
		return sql.Null[time.Time]{V: time.Now().Add(defaultTokenLifetime), Valid: true}, nil
	case expiresAt.Before(time.Now()):
		return sql.Null[time.Time]{}, errExpiryInPast
	}
	return sql.Null[time.Time]{V: *expiresAt, Valid: true}, nil
}

func maskTokenValue(token *datModels.DirectAccessToken) *datModels.DirectAccessToken {
	if token == nil {
		return nil
	}
	masked := *token
	masked.Token = maskedValue(token.Token)
	return &masked
}

func maskedValue(value string) string {
	characters := []rune(value)
	if len(characters) <= maskedVisibleCharacters {
		return maskPrefix
	}
	return maskPrefix + string(characters[len(characters)-maskedVisibleCharacters:])
}
