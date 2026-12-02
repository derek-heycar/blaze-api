package repository

import (
	"context"
	"errors"
	"fmt"

	"gorm.io/gorm"

	"github.com/geniusrabbit/blaze-api/repository/directaccesstoken/models"
)

var ErrScopesColumnMissing = errors.New("direct_access_tokens.scopes is missing: apply blaze-api migration 013_direct_access_token_scopes before starting the service")

func EnsureScopesColumn(ctx context.Context, database *gorm.DB) error {
	migrator := database.WithContext(ctx).Migrator()
	if !migrator.HasTable(&models.DirectAccessToken{}) {
		return fmt.Errorf("%w (table direct_access_tokens not found)", ErrScopesColumnMissing)
	}
	if !migrator.HasColumn(&models.DirectAccessToken{}, "scopes") {
		return ErrScopesColumnMissing
	}
	return nil
}
