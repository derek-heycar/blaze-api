package repository

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/geniusrabbit/blaze-api/pkg/context/database"
	"github.com/geniusrabbit/blaze-api/repository/directaccesstoken"
	"github.com/geniusrabbit/blaze-api/repository/directaccesstoken/models"
)

func expiryTestContext(t *testing.T) context.Context {
	t.Helper()
	connection, err := gorm.Open(sqlite.Open("file::memory:"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	err = connection.Exec(`CREATE TABLE direct_access_tokens (
		id INTEGER PRIMARY KEY AUTOINCREMENT, token TEXT, description TEXT,
		user_id INTEGER, account_id INTEGER, scopes TEXT, created_at DATETIME, expires_at DATETIME)`).Error
	if err != nil {
		t.Fatalf("create table: %v", err)
	}
	return database.WithDatabase(context.Background(), connection, connection)
}

func tokenIDs(tokens []*models.DirectAccessToken) map[uint64]bool {
	ids := map[uint64]bool{}
	for _, token := range tokens {
		ids[token.ID] = true
	}
	return ids
}

func TestTokenWithoutExpiration(t *testing.T) {
	t.Parallel()

	ctx := expiryTestContext(t)
	repository := NewDirectAccessTokenRepository()
	permanent, err := repository.Generate(ctx, 7, 9, "permanent", sql.Null[time.Time]{}, []string{"read"})
	if err != nil {
		t.Fatalf("generate permanent: %v", err)
	}
	if permanent.ExpiresAt.Valid {
		t.Fatalf("permanent token expires at %v, want null", permanent.ExpiresAt.V)
	}
	weekly, err := repository.Generate(ctx, 7, 9, "weekly", sql.Null[time.Time]{V: time.Now().Add(7 * 24 * time.Hour), Valid: true}, []string{"read"})
	if err != nil {
		t.Fatalf("generate weekly: %v", err)
	}
	revoked, err := repository.Generate(ctx, 7, 9, "revoked", sql.Null[time.Time]{V: time.Now().Add(time.Hour), Valid: true}, []string{"read"})
	if err != nil {
		t.Fatalf("generate revoked: %v", err)
	}
	if err := repository.Revoke(ctx, &directaccesstoken.Filter{ID: []uint64{revoked.ID}}); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	found, err := repository.GetByToken(ctx, permanent.Token)
	if err != nil || found.ID != permanent.ID || found.ExpiresAt.Valid {
		t.Fatalf("lookup of the permanent token: %v, %v", found, err)
	}
	if _, err := repository.Get(ctx, permanent.ID); err != nil {
		t.Fatalf("get of the permanent token: %v", err)
	}

	active := true
	activeTokens, err := repository.FetchList(ctx, &directaccesstoken.Filter{Active: &active})
	if err != nil {
		t.Fatalf("list active: %v", err)
	}
	if ids := tokenIDs(activeTokens); len(ids) != 2 || !ids[permanent.ID] || !ids[weekly.ID] {
		t.Fatalf("active tokens = %v, want the permanent and the weekly one", ids)
	}
	inactive := false
	inactiveTokens, err := repository.FetchList(ctx, &directaccesstoken.Filter{Active: &inactive})
	if err != nil {
		t.Fatalf("list inactive: %v", err)
	}
	if ids := tokenIDs(inactiveTokens); len(ids) != 1 || !ids[revoked.ID] {
		t.Fatalf("inactive tokens = %v, want the revoked one", ids)
	}

	laterThanAMonth, err := repository.FetchList(ctx, &directaccesstoken.Filter{MinExpiresAt: time.Now().Add(30 * 24 * time.Hour)})
	if err != nil {
		t.Fatalf("list by min expiry: %v", err)
	}
	if ids := tokenIDs(laterThanAMonth); len(ids) != 1 || !ids[permanent.ID] {
		t.Fatalf("tokens expiring after a month = %v, want the permanent one", ids)
	}
	withinAMonth, err := repository.FetchList(ctx, &directaccesstoken.Filter{MaxExpiresAt: time.Now().Add(30 * 24 * time.Hour)})
	if err != nil {
		t.Fatalf("list by max expiry: %v", err)
	}
	if ids := tokenIDs(withinAMonth); ids[permanent.ID] || !ids[weekly.ID] {
		t.Fatalf("tokens expiring within a month = %v, want the weekly one and not the permanent one", ids)
	}

	if err := repository.Revoke(ctx, &directaccesstoken.Filter{ID: []uint64{permanent.ID}}); err != nil {
		t.Fatalf("revoke permanent: %v", err)
	}
	if _, err := repository.GetByToken(ctx, permanent.Token); err == nil {
		t.Fatal("a revoked permanent token was still found")
	}
}
