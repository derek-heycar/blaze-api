package repository

import (
	"context"
	"errors"
	"testing"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func openTestDatabase(t *testing.T, createTable string) *gorm.DB {
	t.Helper()
	database, err := gorm.Open(sqlite.Open("file::memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	if err := database.Exec(createTable).Error; err != nil {
		t.Fatalf("create table: %v", err)
	}
	return database
}

func TestEnsureScopesColumnFailsWithoutTheColumn(t *testing.T) {
	t.Parallel()

	database := openTestDatabase(t, `CREATE TABLE direct_access_tokens (id INTEGER PRIMARY KEY, token TEXT)`)
	err := EnsureScopesColumn(context.Background(), database)
	if !errors.Is(err, ErrScopesColumnMissing) {
		t.Fatalf("err = %v, want %v", err, ErrScopesColumnMissing)
	}
}

func TestEnsureScopesColumnPassesWithTheColumn(t *testing.T) {
	t.Parallel()

	database := openTestDatabase(t, `CREATE TABLE direct_access_tokens (id INTEGER PRIMARY KEY, token TEXT, scopes TEXT)`)
	if err := EnsureScopesColumn(context.Background(), database); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
}
