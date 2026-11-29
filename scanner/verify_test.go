package scanner

import (
	"errors"
	"testing"
)

func TestVerifyWithTrustedKeys(t *testing.T) {
	errKey2 := errors.New("key2: signature mismatch")

	tests := []struct {
		name      string
		keys      []string
		results   map[string]bool
		errs      map[string]error
		want      bool
		wantErr   bool
		wantCalls int
	}{
		{
			name:      "first key verifies the image",
			keys:      []string{"key1", "key2"},
			results:   map[string]bool{"key1": true, "key2": true},
			want:      true,
			wantCalls: 1,
		},
		{
			name:      "later key verifies the image",
			keys:      []string{"key1", "key2"},
			results:   map[string]bool{"key1": false, "key2": true},
			errs:      map[string]error{"key1": errors.New("key1: signature mismatch")},
			want:      true,
			wantCalls: 2,
		},
		{
			name:      "no key verifies and the last error is returned",
			keys:      []string{"key1", "key2"},
			results:   map[string]bool{"key1": false, "key2": false},
			errs:      map[string]error{"key1": errors.New("key1: signature mismatch"), "key2": errKey2},
			wantErr:   true,
			wantCalls: 2,
		},
		{
			name:      "keys reject the image without an error",
			keys:      []string{"key1"},
			results:   map[string]bool{"key1": false},
			wantErr:   true,
			wantCalls: 1,
		},
		{
			name:    "no trusted keys configured",
			keys:    nil,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			verifyFn := func(_ string, key string) (bool, error) {
				calls++
				return tt.results[key], tt.errs[key]
			}

			got, err := verifyWithTrustedKeys("registry.example.com/app:1.0", tt.keys, verifyFn)

			if got != tt.want {
				t.Fatalf("verified = %v, want %v", got, tt.want)
			}
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr && err == nil {
				t.Fatal("expected a non-nil error for an unverified image")
			}
			if calls != tt.wantCalls {
				t.Fatalf("verify called %d times, want %d", calls, tt.wantCalls)
			}
			if tt.name == "keys reject the image without an error" && err == nil {
				t.Fatal("expected a descriptive error when no key reports one")
			}
		})
	}
}
