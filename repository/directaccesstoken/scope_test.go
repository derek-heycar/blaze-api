package directaccesstoken

import (
	"errors"
	"reflect"
	"testing"
)

func TestNormalizeScopes(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		input []string
		want  []string
		err   error
	}{
		"nil means read only":        {input: nil, want: []string{ScopeRead}},
		"empty list means read only": {input: []string{}, want: []string{ScopeRead}},
		"read is always added":       {input: []string{ScopeWrite}, want: []string{ScopeRead, ScopeWrite}},
		"duplicates are removed":     {input: []string{ScopeRead, ScopeRead}, want: []string{ScopeRead}},
		"run_pause is unknown":       {input: []string{"run_pause"}, err: ErrUnknownScope},
		"unknown scope is rejected":  {input: []string{ScopeRead, "admin"}, err: ErrUnknownScope},
	}
	for name, testCase := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			scopes, err := NormalizeScopes(testCase.input)
			if testCase.err != nil {
				if !errors.Is(err, testCase.err) {
					t.Fatalf("err = %v, want %v", err, testCase.err)
				}
				return
			}
			if err != nil {
				t.Fatalf("normalize: %v", err)
			}
			if !reflect.DeepEqual(scopes, testCase.want) {
				t.Fatalf("scopes = %v, want %v", scopes, testCase.want)
			}
		})
	}
}
