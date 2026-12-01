package repository

import (
	"context"
	"database/sql"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/geniusrabbit/blaze-api/repository"
	"github.com/geniusrabbit/blaze-api/repository/directaccesstoken"
	"github.com/geniusrabbit/blaze-api/repository/directaccesstoken/models"
)

// Repository handles direct access token database operations.
type Repository struct {
	repository.Repository
}

// NewDirectAccessTokenRepository creates and returns a new direct access token repository instance.
func NewDirectAccessTokenRepository() *Repository {
	return &Repository{}
}

// Get retrieves a direct access token by ID that has not expired; a token without expiration never expires.
func (r *Repository) Get(ctx context.Context, id uint64) (*models.DirectAccessToken, error) {
	object := new(models.DirectAccessToken)
	err := withoutStatementLog(r.Slave(ctx)).Model(object).
		First(object, "id=? AND (expires_at IS NULL OR expires_at>?)", id, time.Now()).Error
	if err != nil {
		return nil, err
	}
	return object, nil
}

// GetByToken retrieves a direct access token by its value that has not expired; a token without expiration never expires.
func (r *Repository) GetByToken(ctx context.Context, token string) (*models.DirectAccessToken, error) {
	object := new(models.DirectAccessToken)
	err := withoutStatementLog(r.Slave(ctx)).Model(object).
		First(object, "token=? AND (expires_at IS NULL OR expires_at>?)", token, time.Now()).Error
	if err != nil {
		return nil, err
	}
	return object, nil
}

// FetchList retrieves a paginated list of direct access tokens with optional filtering and ordering.
func (r *Repository) FetchList(ctx context.Context, opts ...directaccesstoken.QOption) ([]*models.DirectAccessToken, error) {
	objects := make([]*models.DirectAccessToken, 0)
	query := withoutStatementLog(r.Slave(ctx)).Model(&models.DirectAccessToken{})
	query = directaccesstoken.ListOptions(opts).PrepareQuery(query)
	err := query.Find(&objects).Error
	if err != nil {
		return nil, err
	}
	return objects, nil
}

// Count returns the total number of direct access tokens matching the filter criteria.
func (r *Repository) Count(ctx context.Context, opts ...directaccesstoken.QOption) (int64, error) {
	var count int64
	query := withoutStatementLog(r.Slave(ctx)).Model(&models.DirectAccessToken{})
	query = directaccesstoken.ListOptions(opts).PrepareQuery(query)
	err := query.Count(&count).Error
	if err != nil {
		return 0, err
	}
	return count, nil
}

// Generate creates and stores a new direct access token. An invalid expiresAt stores a token without expiration.
func (r *Repository) Generate(ctx context.Context, userID, accountID uint64, description string, expiresAt sql.Null[time.Time], scopes []string) (*models.DirectAccessToken, error) {
	token, err := directaccesstoken.GenerateToken(32)
	if err != nil {
		return nil, err
	}

	object := &models.DirectAccessToken{
		Token:       token,
		Description: description,
		UserID:      sql.Null[uint64]{V: userID, Valid: userID > 0},
		AccountID:   accountID,
		Scopes:      scopes,
		CreatedAt:   time.Now(),
		ExpiresAt:   expiresAt,
	}
	err = withoutStatementLog(r.Master(ctx)).Create(object).Error
	if err != nil {
		return nil, err
	}

	return object, nil
}

// Revoke invalidates direct access tokens by setting their expiration to the past.
func (r *Repository) Revoke(ctx context.Context, opts ...directaccesstoken.QOption) error {
	query := withoutStatementLog(r.Master(ctx)).Model(&models.DirectAccessToken{})
	query = directaccesstoken.ListOptions(opts).PrepareQuery(query)
	return query.UpdateColumn("expires_at", time.Now().Add(-time.Hour)).Error
}

func withoutStatementLog(connection *gorm.DB) *gorm.DB {
	return connection.Session(&gorm.Session{Logger: connection.Logger.LogMode(logger.Silent)})
}
