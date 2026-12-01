package repository

import (
	"context"
	"database/sql"
	"strings"
	"sync"
	"testing"
	"time"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/geniusrabbit/blaze-api/pkg/context/database"
	"github.com/geniusrabbit/blaze-api/repository/directaccesstoken"
)

type capturingLogger struct {
	mutex      sync.Mutex
	statements []string
}

func (capture *capturingLogger) LogMode(level logger.LogLevel) logger.Interface {
	if level == logger.Silent {
		return logger.Discard
	}
	return capture
}
func (*capturingLogger) Info(context.Context, string, ...any)  {}
func (*capturingLogger) Warn(context.Context, string, ...any)  {}
func (*capturingLogger) Error(context.Context, string, ...any) {}
func (capture *capturingLogger) Trace(_ context.Context, _ time.Time, statement func() (string, int64), _ error) {
	sql, _ := statement()
	capture.mutex.Lock()
	defer capture.mutex.Unlock()
	capture.statements = append(capture.statements, sql)
}

func (capture *capturingLogger) contains(text string) bool {
	capture.mutex.Lock()
	defer capture.mutex.Unlock()
	for _, statement := range capture.statements {
		if strings.Contains(statement, text) {
			return true
		}
	}
	return false
}

func TestTokenValuesStayOutOfTheSQLLog(t *testing.T) {
	t.Parallel()

	capture := &capturingLogger{}
	connection, err := gorm.Open(sqlite.Open("file::memory:"), &gorm.Config{Logger: capture})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	err = connection.Exec(`CREATE TABLE direct_access_tokens (
		id INTEGER PRIMARY KEY AUTOINCREMENT, token TEXT, description TEXT,
		user_id INTEGER, account_id INTEGER, scopes TEXT, created_at DATETIME, expires_at DATETIME)`).Error
	if err != nil {
		t.Fatalf("create table: %v", err)
	}
	ctx := database.WithDatabase(context.Background(), connection, connection)
	repository := NewDirectAccessTokenRepository()

	generated, err := repository.Generate(ctx, 7, 9, "test", sql.Null[time.Time]{V: time.Now().Add(time.Hour), Valid: true}, []string{"read"})
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	_, _ = repository.GetByToken(ctx, generated.Token)
	_, _ = repository.FetchList(ctx, &directaccesstoken.Filter{Token: []string{generated.Token}})
	_ = repository.Revoke(ctx, &directaccesstoken.Filter{Token: []string{generated.Token}})

	if capture.contains(generated.Token) {
		t.Fatal("a token value was written to the SQL log")
	}
}
