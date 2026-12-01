package graphql

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/geniusrabbit/blaze-api/pkg/context/session"
	"github.com/geniusrabbit/blaze-api/repository/directaccesstoken"
	datModels "github.com/geniusrabbit/blaze-api/repository/directaccesstoken/models"
	"github.com/geniusrabbit/blaze-api/server/graphql/models"
)

func TestTokenMutationsDeniedForDirectTokenSession(t *testing.T) {
	t.Parallel()

	resolver := NewQueryResolver(nil)
	ctx := session.WithAuthorizerCode(context.Background(), session.AuthorizerCodeDirectToken)

	if _, err := resolver.Generate(ctx, nil, "", nil, false, nil); !errors.Is(err, session.ErrDirectTokenSessionForbidden) {
		t.Fatalf("generate err = %v, want %v", err, session.ErrDirectTokenSessionForbidden)
	}
	if _, err := resolver.Revoke(ctx, models.DirectAccessTokenListFilter{}); !errors.Is(err, session.ErrDirectTokenSessionForbidden) {
		t.Fatalf("revoke err = %v, want %v", err, session.ErrDirectTokenSessionForbidden)
	}
}

type stubTokenUsecase struct {
	token           *datModels.DirectAccessToken
	requestedScopes *[]string
	requestedExpiry *sql.Null[time.Time]
}

func (stub stubTokenUsecase) Get(context.Context, uint64) (*datModels.DirectAccessToken, error) {
	copied := *stub.token
	return &copied, nil
}
func (stub stubTokenUsecase) FetchList(context.Context, ...directaccesstoken.QOption) ([]*datModels.DirectAccessToken, error) {
	copied := *stub.token
	return []*datModels.DirectAccessToken{&copied}, nil
}
func (stubTokenUsecase) Count(context.Context, ...directaccesstoken.QOption) (int64, error) {
	return 1, nil
}
func (stub stubTokenUsecase) Generate(_ context.Context, _ uint64, _ uint64, _ string, expiresAt sql.Null[time.Time], scopes []string) (*datModels.DirectAccessToken, error) {
	copied := *stub.token
	if stub.requestedScopes != nil {
		*stub.requestedScopes = scopes
	}
	if stub.requestedExpiry != nil {
		*stub.requestedExpiry = expiresAt
	}
	copied.Scopes = scopes
	copied.ExpiresAt = expiresAt
	return &copied, nil
}
func (stubTokenUsecase) Revoke(context.Context, ...directaccesstoken.QOption) error { return nil }

const secretToken = "secret-token-value"

func freshTokenUsecase() stubTokenUsecase {
	return stubTokenUsecase{token: &datModels.DirectAccessToken{ID: 1, Token: secretToken, AccountID: 9, CreatedAt: time.Now()}}
}

func TestTokenValueIsReturnedOnlyByGenerate(t *testing.T) {
	t.Parallel()

	resolver := NewQueryResolver(freshTokenUsecase())
	ctx := context.Background()

	generated, err := resolver.Generate(ctx, nil, "", nil, false, nil)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if generated.Token.Token != secretToken {
		t.Fatalf("generate token = %q, want the value", generated.Token.Token)
	}

	fetched, err := resolver.Get(ctx, 1)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if fetched.Token.Token != "…alue" {
		t.Fatalf("get token = %q, want \"…alue\"", fetched.Token.Token)
	}

	connection, err := resolver.List(ctx, nil, nil, nil)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	for _, token := range connection.List() {
		if token.Token != "…alue" {
			t.Fatalf("list token = %q, want \"…alue\"", token.Token)
		}
	}
}

func TestGenerateMapsScopes(t *testing.T) {
	t.Parallel()

	requestedScopes := []string{}
	usecase := freshTokenUsecase()
	usecase.requestedScopes = &requestedScopes
	resolver := NewQueryResolver(usecase)

	payload, err := resolver.Generate(context.Background(), nil, "", nil, false,
		[]models.DirectAccessTokenScope{models.DirectAccessTokenScopeRead, models.DirectAccessTokenScopeWrite})
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if strings.Join(requestedScopes, ",") != "read,write" {
		t.Fatalf("usecase scopes = %v, want [read write]", requestedScopes)
	}
	if len(payload.Token.Scopes) != 2 || payload.Token.Scopes[0] != models.DirectAccessTokenScopeRead || payload.Token.Scopes[1] != models.DirectAccessTokenScopeWrite {
		t.Fatalf("payload scopes = %v, want [READ WRITE]", payload.Token.Scopes)
	}
}

func TestGenerateWithoutScopesRequestsDefault(t *testing.T) {
	t.Parallel()

	requestedScopes := []string{"marker"}
	usecase := freshTokenUsecase()
	usecase.requestedScopes = &requestedScopes
	if _, err := NewQueryResolver(usecase).Generate(context.Background(), nil, "", nil, false, nil); err != nil {
		t.Fatalf("generate: %v", err)
	}
	if requestedScopes != nil {
		t.Fatalf("usecase scopes = %v, want nil for the default", requestedScopes)
	}
}

func TestScopesToGraphQLDropsUnknownValues(t *testing.T) {
	t.Parallel()

	scopes := ScopesToGraphQL([]string{"read", "admin", "write", ""})
	if len(scopes) != 2 || scopes[0] != models.DirectAccessTokenScopeRead || scopes[1] != models.DirectAccessTokenScopeWrite {
		t.Fatalf("scopes = %v, want [READ WRITE]", scopes)
	}
}

func TestGenerateExpiry(t *testing.T) {
	t.Parallel()

	future := time.Now().Add(7 * 24 * time.Hour)
	past := time.Now().Add(-time.Minute)
	cases := map[string]struct {
		expiresAt    *time.Time
		noExpiration bool
		errorText    string
		check        func(requested sql.Null[time.Time]) bool
		nullInAnswer bool
	}{
		"default is 30 days": {check: func(requested sql.Null[time.Time]) bool {
			return requested.Valid && requested.V.Sub(time.Now().Add(defaultTokenLifetime)).Abs() < time.Minute
		}},
		"explicit date":      {expiresAt: &future, check: func(requested sql.Null[time.Time]) bool { return requested.Valid && requested.V.Equal(future) }},
		"no expiration":      {noExpiration: true, check: func(requested sql.Null[time.Time]) bool { return !requested.Valid }, nullInAnswer: true},
		"date in the past":   {expiresAt: &past, errorText: "expiresAt should be in future"},
		"date and no expiry": {expiresAt: &future, noExpiration: true, errorText: "expiresAt and noExpiration cannot be combined"},
	}
	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			requested := sql.Null[time.Time]{V: time.Now(), Valid: true}
			usecase := freshTokenUsecase()
			usecase.requestedExpiry = &requested
			payload, err := NewQueryResolver(usecase).Generate(context.Background(), nil, "", testCase.expiresAt, testCase.noExpiration, nil)
			if testCase.errorText != "" {
				if err == nil || err.Error() != testCase.errorText {
					t.Fatalf("err = %v, want %q", err, testCase.errorText)
				}
				return
			}
			if err != nil {
				t.Fatalf("generate: %v", err)
			}
			if !testCase.check(requested) {
				t.Fatalf("requested expiry = %v", requested)
			}
			if (payload.Token.ExpiresAt == nil) != testCase.nullInAnswer {
				t.Fatalf("expiresAt in the answer = %v, want null %v", payload.Token.ExpiresAt, testCase.nullInAnswer)
			}
		})
	}
}

func TestMaskedValue(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"abcdefghijkl": "…ijkl",
		"abcd":         "…",
		"":             "…",
	}
	for value, masked := range cases {
		if got := maskedValue(value); got != masked {
			t.Errorf("maskedValue(%q) = %q, want %q", value, got, masked)
		}
	}
}
