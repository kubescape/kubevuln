package scanner

import (
	"errors"
	"strings"
	"testing"
)

func TestVerifyWithTrustedKeys(t *testing.T) {
	firstKeyErr := errors.New("key1: signature mismatch")
	secondKeyErr := errors.New("key2: signature mismatch")

	tests := []struct {
		name      string
		keys      []string
		results   map[string]bool
		errs      map[string]error
		want      bool
		wantErr   string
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
			errs:      map[string]error{"key1": firstKeyErr},
			want:      true,
			wantCalls: 2,
		},
		{
			name:      "no key verifies and the last error is returned",
			keys:      []string{"key1", "key2"},
			results:   map[string]bool{"key1": false, "key2": false},
			errs:      map[string]error{"key1": firstKeyErr, "key2": secondKeyErr},
			wantErr:   secondKeyErr.Error(),
			wantCalls: 2,
		},
		{
			name:      "keys reject the image without an error",
			keys:      []string{"key1"},
			results:   map[string]bool{"key1": false},
			wantErr:   "no trusted signing key verified the image",
			wantCalls: 1,
		},
		{
			name:    "no trusted keys configured",
			keys:    nil,
			wantErr: "no trusted signing keys are configured",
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
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("err = %v, want nil", err)
				}
			} else {
				if err == nil {
					t.Fatalf("err = nil, want an error containing %q", tt.wantErr)
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %q, want it to contain %q", err, tt.wantErr)
				}
			}
			if calls != tt.wantCalls {
				t.Fatalf("verify called %d times, want %d", calls, tt.wantCalls)
			}
		})
	}
}
