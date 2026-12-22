package sbomreuse

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func testPolicy(t *testing.T, repository string) (Policy, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	return Policy{Repositories: map[string]Producer{repository: {PublicKeys: []string{string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}, SyftVersion: "1.32.0", SchemaVersion: "16.0.39"}}}, key
}

func TestPolicyScopeAndRotation(t *testing.T) {
	p, _ := testPolicy(t, "registry.example/team/image")
	c, err := CompilePolicy(p)
	require.NoError(t, err)
	_, approved := c.repositories["registry.example/team/image-other"]
	require.False(t, approved)
	first := c.fingerprint
	p2, _ := testPolicy(t, "registry.example/team/image")
	c2, err := CompilePolicy(p2)
	require.NoError(t, err)
	require.NotEqual(t, first, c2.fingerprint)
	delete(p.Repositories, "registry.example/team/image")
	require.Len(t, c.repositories, 1)
}

func TestPolicyRejectsInvalidConfiguration(t *testing.T) {
	for _, mutation := range []func(*Policy){
		func(p *Policy) { p.MaxBytes = -1 }, func(p *Policy) { p.MaxCandidates = 100 }, func(p *Policy) { p.TimeoutSeconds = 61 },
		func(p *Policy) { p.Repositories = nil },
		func(p *Policy) { p.Repositories["image"] = p.Repositories["registry.example/team/image"] },
		func(p *Policy) {
			v := p.Repositories["registry.example/team/image"]
			v.PublicKeys = []string{"not a key"}
			p.Repositories["registry.example/team/image"] = v
		},
	} {
		p, _ := testPolicy(t, "registry.example/team/image")
		mutation(&p)
		_, err := CompilePolicy(p)
		require.Error(t, err)
	}
}

func TestPolicyRepositoryGrammar(t *testing.T) {
	for _, tc := range []struct {
		repository string
		valid      bool
	}{
		{"registry.example/a", true},
		{"registry.example/a/b", true},
		{"registry.example:5000/team/image", true},
		{"localhost/image", true},
		{"index.docker.io/library/alpine", true},
		{"docker.io/library/alpine", false},
		{"registry.example/team//image", false},
		{"registry.example/team/", false},
		{"registry.example/Team/image", false},
		{"registry.example/team/image:latest", false},
		{"registry.example/team/image@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", false},
		{"image", false},
		{"team/image", false},
		{"docker.io/alpine", false},
	} {
		t.Run(tc.repository, func(t *testing.T) {
			p, _ := testPolicy(t, tc.repository)
			compiled, err := CompilePolicy(p)
			if !tc.valid {
				require.ErrorContains(t, err, "canonical")
				return
			}
			require.NoError(t, err)
			require.Contains(t, compiled.repositories, tc.repository)
		})
	}
}

func writePolicyFile(t *testing.T, content []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.json")
	require.NoError(t, os.WriteFile(path, content, 0o600))
	return path
}

func TestLoadPolicy_ValidFile(t *testing.T) {
	t.Run("defaults applied", func(t *testing.T) {
		p, _ := testPolicy(t, "registry.example/team/image")
		raw, err := json.Marshal(p)
		require.NoError(t, err)

		compiled, err := LoadPolicy(writePolicyFile(t, raw))
		require.NoError(t, err)
		require.NotNil(t, compiled)
		require.Contains(t, compiled.repositories, "registry.example/team/image")
		require.Equal(t, int64(8*1024*1024), compiled.maxBytes)
		require.Equal(t, 8, compiled.maxCandidates)
		require.Equal(t, 10*time.Second, compiled.timeout)
	})

	t.Run("explicit limits preserved", func(t *testing.T) {
		p, _ := testPolicy(t, "registry.example/team/image")
		p.MaxBytes = 2 * 1024 * 1024
		p.MaxCandidates = 4
		p.TimeoutSeconds = 15
		raw, err := json.Marshal(p)
		require.NoError(t, err)

		compiled, err := LoadPolicy(writePolicyFile(t, raw))
		require.NoError(t, err)
		require.Equal(t, int64(2*1024*1024), compiled.maxBytes)
		require.Equal(t, 4, compiled.maxCandidates)
		require.Equal(t, 15*time.Second, compiled.timeout)
	})
}

func TestLoadPolicy_MissingFile(t *testing.T) {
	_, err := LoadPolicy(filepath.Join(t.TempDir(), "missing.json"))
	require.Error(t, err)
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestLoadPolicy_SizeLimit(t *testing.T) {
	p, _ := testPolicy(t, "registry.example/team/image")
	raw, err := json.Marshal(p)
	require.NoError(t, err)

	const maxPolicyBytes = 256 * 1024
	require.Less(t, len(raw), maxPolicyBytes)

	t.Run("exact 256 KiB limit accepted", func(t *testing.T) {
		padded := append(append([]byte(nil), raw...), []byte(strings.Repeat(" ", maxPolicyBytes-len(raw)))...)
		require.Len(t, padded, maxPolicyBytes)

		compiled, err := LoadPolicy(writePolicyFile(t, padded))
		require.NoError(t, err)
		require.NotNil(t, compiled)
	})

	t.Run("exceeding 256 KiB limit rejected", func(t *testing.T) {
		oversized := append(append([]byte(nil), raw...), []byte(strings.Repeat(" ", maxPolicyBytes-len(raw)+1))...)
		require.Len(t, oversized, maxPolicyBytes+1)

		_, err := LoadPolicy(writePolicyFile(t, oversized))
		require.ErrorContains(t, err, "exceeds 256 KiB")
	})
}

func TestLoadPolicy_RejectsInvalidJSON(t *testing.T) {
	p, _ := testPolicy(t, "registry.example/team/image")
	validJSON, err := json.Marshal(p)
	require.NoError(t, err)

	var withUnknownTopLevel map[string]any
	require.NoError(t, json.Unmarshal(validJSON, &withUnknownTopLevel))
	withUnknownTopLevel["unexpectedField"] = true
	unknownTopLevelJSON, err := json.Marshal(withUnknownTopLevel)
	require.NoError(t, err)

	var withUnknownNested map[string]any
	require.NoError(t, json.Unmarshal(validJSON, &withUnknownNested))
	repos := withUnknownNested["repositories"].(map[string]any)
	prod := repos["registry.example/team/image"].(map[string]any)
	prod["unknownProducerField"] = "value"
	unknownNestedJSON, err := json.Marshal(withUnknownNested)
	require.NoError(t, err)

	tests := []struct {
		name    string
		content []byte
		wantErr string
	}{
		{
			name:    "unknown top-level field",
			content: unknownTopLevelJSON,
			wantErr: "decoding SBOM trust policy",
		},
		{
			name:    "unknown producer field",
			content: unknownNestedJSON,
			wantErr: "decoding SBOM trust policy",
		},
		{
			name:    "trailing JSON object",
			content: append(append([]byte(nil), validJSON...), []byte(" {}")...),
			wantErr: "unexpected data after SBOM trust policy",
		},
		{
			name:    "trailing non-JSON garbage",
			content: append(append([]byte(nil), validJSON...), []byte(" trailing")...),
			wantErr: "unexpected data after SBOM trust policy",
		},
		{
			name:    "malformed JSON",
			content: []byte(`{"repositories": {`),
			wantErr: "decoding SBOM trust policy",
		},
		{
			name:    "empty file",
			content: []byte{},
			wantErr: "decoding SBOM trust policy",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := LoadPolicy(writePolicyFile(t, tt.content))
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}
