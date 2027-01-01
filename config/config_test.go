package config

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	v3 "github.com/kubescape/backend/pkg/servicediscovery/v3"
)

func TestLoadConfig(t *testing.T) {
	viper.Reset()
	_, err := LoadConfig("testdata")
	assert.NoError(t, err)
}

func TestLoadConfigShutdownTimeoutDefault(t *testing.T) {
	viper.Reset()
	c, err := LoadConfig("testdata")
	assert.NoError(t, err)
	assert.Equal(t, 20*time.Second, c.ShutdownTimeout)
}

// TestLoadConfigMaxQueueDepthDefault is a regression test for #748: maxQueueDepth must
// default to 0 (unbounded), preserving the pre-existing behavior for anyone who doesn't
// explicitly opt in to bounding the HTTP controller's admission queue.
func TestLoadConfigMaxQueueDepthDefault(t *testing.T) {
	viper.Reset()
	c, err := LoadConfig("testdata")
	assert.NoError(t, err)
	assert.Equal(t, 0, c.MaxQueueDepth)
}

func TestLoadConfigNotFound(t *testing.T) {
	viper.Reset()
	_, err := LoadConfig("testdataInvalid")
	assert.Error(t, err)
}

// A non-positive ScanTimeout reaches tools.StartPeriodicTempDirSweep as both the sweep
// interval and staleness threshold, which hands it to time.NewTicker: NewTicker panics on a
// non-positive duration. LoadConfig must reject this at startup instead of letting the panic
// happen later.
func TestLoadConfigRejectsNonPositiveScanTimeout(t *testing.T) {
	for _, v := range []string{"0", "-1s"} {
		t.Run(v, func(t *testing.T) {
			viper.Reset()
			t.Setenv("SCANTIMEOUT", v)
			_, err := LoadConfig("testdata")
			require.Error(t, err)
			assert.Contains(t, err.Error(), "scanTimeout")
		})
	}
}

func TestLoadConfigAcceptsNonPositiveReadinessAndShutdownTimeouts(t *testing.T) {
	for _, v := range []string{"0", "-1s"} {
		t.Run("scannerReadinessTimeout_"+v, func(t *testing.T) {
			viper.Reset()
			t.Setenv("SCANNERREADINESSTIMEOUT", v)
			cfg, err := LoadConfig("testdata")
			require.NoError(t, err)
			assert.LessOrEqual(t, cfg.ScannerReadinessTimeout, time.Duration(0))
		})
		t.Run("shutdownTimeout_"+v, func(t *testing.T) {
			viper.Reset()
			t.Setenv("SHUTDOWNTIMEOUT", v)
			cfg, err := LoadConfig("testdata")
			require.NoError(t, err)
			assert.LessOrEqual(t, cfg.ShutdownTimeout, time.Duration(0))
		})
	}
}

func TestLoadConfigRejectsNonPositiveScanConcurrency(t *testing.T) {
	for _, v := range []string{"0", "-1"} {
		t.Run(v, func(t *testing.T) {
			viper.Reset()
			t.Setenv("SCANCONCURRENCY", v)
			_, err := LoadConfig("testdata")
			require.Error(t, err)
			assert.Contains(t, err.Error(), "scanConcurrency")
		})
	}
}

func TestLoadConfigRejectsNonPositiveMaxImageSize(t *testing.T) {
	for _, v := range []string{"0", "-1"} {
		t.Run(v, func(t *testing.T) {
			viper.Reset()
			t.Setenv("MAXIMAGESIZE", v)
			_, err := LoadConfig("testdata")
			require.Error(t, err)
			assert.Contains(t, err.Error(), "maxImageSize")
		})
	}
}

func TestLoadConfigRejectsNonPositiveMaxSBOMSize(t *testing.T) {
	for _, v := range []string{"0", "-1"} {
		t.Run(v, func(t *testing.T) {
			viper.Reset()
			t.Setenv("MAXSBOMSIZE", v)
			_, err := LoadConfig("testdata")
			require.Error(t, err)
			assert.Contains(t, err.Error(), "maxSBOMSize")
		})
	}
}

func TestLoadBackendServicesConfig(t *testing.T) {
	services, err := LoadBackendServicesConfig("testdata", "")
	assert.NoError(t, err)
	assert.Equal(t, "https://api.armosec.io", services.GetApiServerUrl())
}

func TestLoadBackendServicesConfig_FallbackToClusterData(t *testing.T) {
	t.Run("fallback when API_URL is missing", func(t *testing.T) {
		dir := t.TempDir()
		clusterData := `{
			"backendOpenAPI":"https://api.armosec.io/api",
			"eventReceiverRestURL":"https://report.armo.cloud"
		}`
		err := os.WriteFile(filepath.Join(dir, "clusterData.json"), []byte(clusterData), 0o600)
		assert.NoError(t, err)

		services, err := LoadBackendServicesConfig(dir, "")
		assert.NoError(t, err)
		assert.Equal(t, "https://api.armosec.io", services.GetApiServerUrl())
		assert.Equal(t, "https://report.armo.cloud", services.GetReportReceiverHttpUrl())
	})

	t.Run("fallback when API_URL discovery returns 404", func(t *testing.T) {
		dir := t.TempDir()
		clusterData := `{
			"backendOpenAPI":"https://api.armosec.io/api",
			"eventReceiverRestURL":"https://report.armo.cloud"
		}`
		err := os.WriteFile(filepath.Join(dir, "clusterData.json"), []byte(clusterData), 0o600)
		assert.NoError(t, err)

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		defer server.Close()

		services, err := LoadBackendServicesConfig(dir, server.URL)
		assert.NoError(t, err)
		assert.Equal(t, "https://api.armosec.io", services.GetApiServerUrl())
		assert.Equal(t, "https://report.armo.cloud", services.GetReportReceiverHttpUrl())
	})

	t.Run("does not mutate http.DefaultClient when API_URL discovery runs", func(t *testing.T) {
		dir := t.TempDir()
		clusterData := `{
			"backendOpenAPI":"https://api.armosec.io/api",
			"eventReceiverRestURL":"https://report.armo.cloud"
		}`
		err := os.WriteFile(filepath.Join(dir, "clusterData.json"), []byte(clusterData), 0o600)
		require.NoError(t, err)

		originalDefaultClient := http.DefaultClient
		http.DefaultClient = &http.Client{}
		t.Cleanup(func() {
			http.DefaultClient = originalDefaultClient
		})

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		defer server.Close()

		defaultClient := http.DefaultClient
		services, err := LoadBackendServicesConfig(dir, server.URL)
		require.NoError(t, err)
		assert.Same(t, defaultClient, http.DefaultClient)
		assert.Zero(t, http.DefaultClient.Timeout)
		assert.Equal(t, "https://api.armosec.io", services.GetApiServerUrl())
	})

	t.Run("returns joined error when discovery and fallback fail", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		defer server.Close()

		_, err := LoadBackendServicesConfig(t.TempDir(), server.URL)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "404")
		assert.Contains(t, err.Error(), "clusterData.json")
	})
}

func TestLoadBackendServicesFromAPI_UsesProvidedTimeoutBoundClient(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(100 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"version":"v3","response":{"api-server":"https://api.armosec.io","event-receiver-http":"https://report.armo.cloud"}}`))
	}))
	defer server.Close()

	client, err := v3.NewServiceDiscoveryClientV3(server.URL)
	require.NoError(t, err)

	start := time.Now()
	_, err = loadBackendServicesFromAPI(client, &http.Client{Timeout: 20 * time.Millisecond})
	require.Error(t, err)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, time.Since(start), 500*time.Millisecond)
}

func TestNormalizeServiceURL(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "empty", input: "", want: ""},
		{name: "spaces only", input: "   ", want: ""},
		{name: "https with path", input: "https://api.armosec.io/api", want: "https://api.armosec.io"},
		{name: "http with path", input: "http://operator:4002/api/v3/servicediscovery", want: "http://operator:4002"},
		{name: "host without scheme", input: "api.armosec.io/api", want: "https://api.armosec.io"},
		{name: "host and port without scheme", input: "operator:4002/path", want: "https://operator:4002"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, normalizeServiceURL(tt.input))
		})
	}
}

func TestLoadBackendServicesFromClusterData_Errors(t *testing.T) {
	t.Run("missing clusterData file", func(t *testing.T) {
		_, err := loadBackendServicesFromClusterData(t.TempDir())
		assert.Error(t, err)
	})

	t.Run("invalid clusterData json", func(t *testing.T) {
		dir := t.TempDir()
		err := os.WriteFile(filepath.Join(dir, "clusterData.json"), []byte("{invalid-json"), 0o600)
		assert.NoError(t, err)

		_, err = loadBackendServicesFromClusterData(dir)
		assert.Error(t, err)
	})

	t.Run("missing required backend urls", func(t *testing.T) {
		dir := t.TempDir()
		err := os.WriteFile(filepath.Join(dir, "clusterData.json"), []byte(`{"clusterName":"test"}`), 0o600)
		assert.NoError(t, err)

		_, err = loadBackendServicesFromClusterData(dir)
		assert.Error(t, err)
	})
}

// TestLoadConfigCVEMatchingMode covers mode resolution and backward compatibility.
func TestLoadConfigCVEMatchingMode(t *testing.T) {
	tests := []struct {
		name     string
		path     string
		wantMode CVEMatchingMode
		wantErr  bool
	}{
		{name: "neither set defaults to adaptive", path: "testdata", wantMode: CVEMatchingAdaptive},
		{name: "legacy true maps to off", path: "testdata_matching/legacy_true", wantMode: CVEMatchingOff},
		{name: "legacy false maps to on", path: "testdata_matching/legacy_false", wantMode: CVEMatchingOn},
		{name: "explicit mode wins over legacy", path: "testdata_matching/explicit_wins", wantMode: CVEMatchingOn},
		{name: "explicit adaptive", path: "testdata_matching/explicit_adaptive", wantMode: CVEMatchingAdaptive},
		{name: "invalid mode errors", path: "testdata_matching/invalid", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			viper.Reset()
			c, err := LoadConfig(tt.path)
			if tt.wantErr {
				assert.Error(t, err)
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, tt.wantMode, c.CVEMatchingMode)
		})
	}
}

// TestLoadConfigCVEMatchingModeEnv verifies env-var overrides are honored and
// do not crash LoadConfig (AutomaticEnv values are not unmarshalled, so the
// resolution must read through viper's getters).
func TestLoadConfigCVEMatchingModeEnv(t *testing.T) {
	t.Run("mode via env on empty-key config", func(t *testing.T) {
		viper.Reset()
		t.Setenv("CVEMATCHINGMODE", "on")
		c, err := LoadConfig("testdata")
		assert.NoError(t, err)
		assert.Equal(t, CVEMatchingOn, c.CVEMatchingMode)
	})
	t.Run("legacy bool via env maps to off", func(t *testing.T) {
		viper.Reset()
		t.Setenv("USEDEFAULTMATCHERS", "true")
		c, err := LoadConfig("testdata")
		assert.NoError(t, err)
		assert.Equal(t, CVEMatchingOff, c.CVEMatchingMode)
	})
}

// TestLoadConfigTrustedVendors covers the trusted-vendor default and override.
func TestLoadConfigTrustedVendors(t *testing.T) {
	viper.Reset()
	c, err := LoadConfig("testdata")
	assert.NoError(t, err)
	assert.Equal(t, defaultTrustedVendors, c.TrustedVendors)
	// RHEL/UBI and its rebuilds: Red Hat backports fixes without changing the upstream
	// version, so CPE matches against NVD report fix versions the RPMs never reach.
	for _, v := range []string{"redhat", "centos", "rockylinux", "almalinux"} {
		assert.Contains(t, c.TrustedVendors, v)
	}
	assert.NotContains(t, c.TrustedVendors, "oraclelinux", "Oracle's feed lists fixed advisories only")

	viper.Reset()
	c, err = LoadConfig("testdata_matching/explicit_adaptive")
	assert.NoError(t, err)
	assert.Equal(t, []string{"echo", "acme"}, c.TrustedVendors)
}

// test proxyRegistryMap is loaded correctly
func TestLoadConfigProxyRegistryMap(t *testing.T) {
	viper.Reset()
	config, err := LoadConfig("testdata")
	assert.NoError(t, err)
	expected := map[string]string{
		"docker.io": "my-mirror.example.com",
		"quay.io":   "my-mirror.example.com",
		"gcr.io":    "my-mirror.example.com",
	}
	assert.Equal(t, expected, config.ProxyRegistryMap)
}

// TestLoadConfigTrustedVendorsEnv verifies an env-only TRUSTEDVENDORS override is
// honored instead of being silently dropped and replaced by defaultTrustedVendors
// (AutomaticEnv values for []string fields are not populated by Unmarshal, so the
// resolution must read through viper's getters, same as cveMatchingMode).
func TestLoadConfigTrustedVendorsEnv(t *testing.T) {
	viper.Reset()
	t.Setenv("TRUSTEDVENDORS", "foo, bar")
	c, err := LoadConfig("testdata")
	assert.NoError(t, err)
	assert.Equal(t, []string{"foo", "bar"}, c.TrustedVendors)
}

// TestLoadConfigProxyRegistryMapEnv verifies an env-only PROXYREGISTRYMAP override
// (a JSON object string) is honored instead of being silently dropped
// (AutomaticEnv values for map[string]string fields are not populated by
// Unmarshal, so the resolution must read through viper's getters).
func TestLoadConfigProxyRegistryMapEnv(t *testing.T) {
	viper.Reset()
	t.Setenv("PROXYREGISTRYMAP", `{"docker.io":"env-mirror.example.com"}`)
	c, err := LoadConfig("testdata")
	assert.NoError(t, err)
	assert.Equal(t, map[string]string{"docker.io": "env-mirror.example.com"}, c.ProxyRegistryMap)
}

// TestLoadConfigProxyRegistryMapEnv_Invalid verifies a malformed PROXYREGISTRYMAP
// env value fails config loading with an error instead of GetStringMapString's
// default behavior of silently discarding the decode error and returning an
// empty map, which would disable registry mirroring with no indication why.
func TestLoadConfigProxyRegistryMapEnv_Invalid(t *testing.T) {
	viper.Reset()
	t.Setenv("PROXYREGISTRYMAP", `{"docker.io":`)
	_, err := LoadConfig("testdata")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "proxyRegistryMap")
}

// TestLoadConfigEnvOnlyFieldsWithoutDefaults verifies that a field carried only by the
// environment reaches the struct. AutomaticEnv does not achieve that on its own: viper
// unmarshals the keys it knows about, and it cannot enumerate the environment, so a key
// with no default and no entry in clusterData.json was dropped. STORAGE is the one that
// matters most, since kubevuln would then run with storage off while looking configured
// for it.
func TestLoadConfigEnvOnlyFieldsWithoutDefaults(t *testing.T) {
	tests := []struct {
		name  string
		env   string
		value string
		got   func(Config) bool
	}{
		{"storage", "STORAGE", "true", func(c Config) bool { return c.Storage }},
		{"keepLocal", "KEEPLOCAL", "true", func(c Config) bool { return c.KeepLocal }},
		{"riskAcceptance", "RISKACCEPTANCE", "true", func(c Config) bool { return c.RiskAcceptance }},
		{"vexSourceController", "VEXSOURCECONTROLLER", "true", func(c Config) bool { return c.VEXSourceController }},
		{"storeFilteredSbom", "STOREFILTEREDSBOM", "true", func(c Config) bool { return c.StoreFilteredSbom }},
		{"nodeSbomGeneration", "NODESBOMGENERATION", "true", func(c Config) bool { return c.NodeSbomGeneration }},
		{"partialRelevancy", "PARTIALRELEVANCY", "true", func(c Config) bool { return c.PartialRelevancy }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			viper.Reset()
			t.Setenv(tt.env, tt.value)
			c, err := LoadConfig("testdata")
			require.NoError(t, err)
			assert.True(t, tt.got(c), "%s set in the environment must reach the config", tt.env)
		})
	}
}

// Binding those keys to the environment must not change where a value comes from when the
// environment is silent, nor the usual precedence when it is not.
func TestLoadConfigEnvBindingKeepsFilePrecedence(t *testing.T) {
	viper.Reset()
	c, err := LoadConfig("testdata")
	require.NoError(t, err)
	assert.Equal(t, "12345", c.AccountID, "the file value must still be used when the environment is silent")

	viper.Reset()
	t.Setenv("ACCOUNTID", "from-env")
	c, err = LoadConfig("testdata")
	require.NoError(t, err)
	assert.Equal(t, "from-env", c.AccountID, "the environment must still win over the file")
}

// With no API_URL, clusterData.json is the last place LoadBackendServicesConfig looks, and
// its failure used to be discarded in favour of a fixed message telling the operator to set
// backendOpenAPI. That reads as "the file is missing" for all three ways it can fail, two of
// which mean the file was found and rejected. This runs at startup and is fatal, so it is
// the only message they get.
func TestLoadBackendServicesConfig_NoAPIURL_SurfacesClusterDataError(t *testing.T) {
	tests := []struct {
		name     string
		contents string
		wantIn   string
	}{
		{
			name:     "clusterData parses but carries no usable URLs",
			contents: `{"clusterName":"test"}`,
			wantIn:   "no static backend URLs",
		},
		{
			name:     "clusterData is not valid json",
			contents: "{invalid-json",
			wantIn:   "failed to parse",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "clusterData.json"), []byte(tt.contents), 0o600))

			_, err := LoadBackendServicesConfig(dir, "")
			require.Error(t, err)
			// the guidance is still there, so a genuinely absent file still reads the same
			assert.Contains(t, err.Error(), "no service configuration")
			// and now says why the file it did find was rejected
			assert.Contains(t, err.Error(), tt.wantIn)
		})
	}

	t.Run("a genuinely absent clusterData still reports the guidance", func(t *testing.T) {
		_, err := LoadBackendServicesConfig(t.TempDir(), "")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no service configuration")
	})
}

// TestLoadConfigRejectsNonPositiveSizeLimits covers the guard on the two size limits.
//
// Both are compared with a strict > against a measured size, so 0 does not mean unlimited,
// it means everything exceeds the limit. maxSBOMSize at 0 classifies every SBOM TooLarge,
// so no CVEs are reported at all and a cluster reads as clean. That is the failure mode
// worth failing startup over rather than accepting silently.
func TestLoadConfigRejectsNonPositiveSizeLimits(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{"maxSBOMSize zero", `{"maxSBOMSize": 0}`, "maxSBOMSize must be positive"},
		{"maxSBOMSize negative", `{"maxSBOMSize": -1}`, "maxSBOMSize must be positive"},
		{"maxImageSize zero", `{"maxImageSize": 0}`, "maxImageSize must be positive"},
		{"maxImageSize negative", `{"maxImageSize": -100}`, "maxImageSize must be positive"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "clusterData.json"), []byte(tt.body), 0o600))
			viper.Reset()
			_, err := LoadConfig(dir)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)
		})
	}
}

// The defaults must still load, so the guard cannot be satisfied by rejecting everything.
func TestLoadConfigAcceptsDefaultSizeLimits(t *testing.T) {
	viper.Reset()
	c, err := LoadConfig("testdata")
	require.NoError(t, err)
	assert.Positive(t, c.MaxImageSize)
	assert.Positive(t, c.MaxSBOMSize)
}

// maxQueueDepth's 0 genuinely means unbounded, because nothing compares a measured value
// against it. Pinned here so the new guard is not later extended to it by analogy.
func TestLoadConfigStillAcceptsZeroMaxQueueDepth(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "clusterData.json"), []byte(`{"maxQueueDepth": 0}`), 0o600))
	viper.Reset()
	c, err := LoadConfig(dir)
	require.NoError(t, err)
	assert.Zero(t, c.MaxQueueDepth)
}

func TestProxyRegistryMapFromViper_NilAndNullHandling(t *testing.T) {
	v := viper.New()
	m, err := proxyRegistryMapFromViper(v)
	require.NoError(t, err)
	assert.Nil(t, m)

	v.Set("proxyRegistryMap", "null")
	m, err = proxyRegistryMapFromViper(v)
	require.NoError(t, err)
	assert.Nil(t, m)

	v.Set("proxyRegistryMap", `{"docker.io":"mirror.io"}`)
	m, err = proxyRegistryMapFromViper(v)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"docker.io": "mirror.io"}, m)
}

// A whitespace-only PROXYREGISTRYMAP is malformed, not an opt-out: silently treating it as "no
// map" would clear a previously configured mirror without any indication why.
func TestProxyRegistryMapFromViper_WhitespaceIsAnError(t *testing.T) {
	v := viper.New()
	v.Set("proxyRegistryMap", "   ")
	_, err := proxyRegistryMapFromViper(v)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid proxyRegistryMap")
}

// Non-string shapes and non-string values must be rejected explicitly instead of silently
// producing an empty or partially-empty map that consumers can't distinguish from "no mirrors".
func TestProxyRegistryMapFromViper_RejectsUnsupportedShapes(t *testing.T) {
	v := viper.New()
	v.Set("proxyRegistryMap", []interface{}{"docker.io"})
	_, err := proxyRegistryMapFromViper(v)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid proxyRegistryMap")

	v2 := viper.New()
	v2.Set("proxyRegistryMap", map[string]interface{}{"docker.io": nil})
	_, err = proxyRegistryMapFromViper(v2)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid proxyRegistryMap")

	v3 := viper.New()
	v3.Set("proxyRegistryMap", `{"docker.io": null}`)
	_, err = proxyRegistryMapFromViper(v3)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid proxyRegistryMap")
}

func TestLoadConfigProxyRegistryMapEnv_NullMember(t *testing.T) {
	viper.Reset()
	t.Setenv("PROXYREGISTRYMAP", `{"docker.io": null}`)
	_, err := LoadConfig("testdata")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "proxyRegistryMap")
}

// writeClusterDataWithVEXSources copies testdata/clusterData.json into a temp dir with a
// vexSources entry added, for the cases where the file carries the key as well.
func writeClusterDataWithVEXSources(t *testing.T, sources string) string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join("testdata", "clusterData.json"))
	require.NoError(t, err)
	var data map[string]interface{}
	require.NoError(t, json.Unmarshal(content, &data))
	var parsed interface{}
	require.NoError(t, json.Unmarshal([]byte(sources), &parsed))
	data["vexSources"] = parsed
	out, err := json.Marshal(data)
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "clusterData.json"), out, 0o600))
	return dir
}

// An env-only VEXSOURCES used to be dropped by Unmarshal (the key is unknown without a
// file entry), so kubevuln ran without external VEX feeds while looking configured.
func TestLoadConfigVEXSourcesEnv(t *testing.T) {
	viper.Reset()
	t.Setenv("VEXSOURCES", `[{"url":" https://vex.example.com/openvex.json "},{"url":"https://security.example.com/csaf.json","format":"CSAF"}]`)
	c, err := LoadConfig("testdata")
	require.NoError(t, err)
	assert.Equal(t, []VEXSourceConfig{
		{URL: "https://vex.example.com/openvex.json", Format: "openvex"},
		{URL: "https://security.example.com/csaf.json", Format: "csaf"},
	}, c.VEXSources)
}

// With the key in clusterData.json too, the environment wins, as for every other option.
// Before, Unmarshal failed on the string with a mapstructure error that named no variable.
func TestLoadConfigVEXSourcesEnvOverridesFile(t *testing.T) {
	viper.Reset()
	dir := writeClusterDataWithVEXSources(t, `[{"url":"https://file.example.com/openvex.json"}]`)

	c, err := LoadConfig(dir)
	require.NoError(t, err)
	assert.Equal(t, []VEXSourceConfig{{URL: "https://file.example.com/openvex.json", Format: "openvex"}}, c.VEXSources)

	t.Setenv("VEXSOURCES", `[{"url":"https://env.example.com/openvex.json"}]`)
	c, err = LoadConfig(dir)
	require.NoError(t, err)
	assert.Equal(t, []VEXSourceConfig{{URL: "https://env.example.com/openvex.json", Format: "openvex"}}, c.VEXSources)

	t.Setenv("VEXSOURCES", `null`)
	c, err = LoadConfig(dir)
	require.NoError(t, err)
	assert.Empty(t, c.VEXSources)

	// viper reads an empty variable as unset, as it does for every other option, so the
	// file entry stays in effect. JSON null above is the way to clear it from the env.
	t.Setenv("VEXSOURCES", "")
	c, err = LoadConfig(dir)
	require.NoError(t, err)
	assert.Equal(t, []VEXSourceConfig{{URL: "https://file.example.com/openvex.json", Format: "openvex"}}, c.VEXSources)
}

func TestLoadConfigVEXSourcesEnvInvalid(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		wantErr string
	}{
		{"truncated JSON", `[{"url":`, "invalid vexSources"},
		{"object instead of array", `{"url":"https://vex.example.com/openvex.json"}`, "invalid vexSources"},
		{"whitespace only", `   `, "invalid vexSources"},
		{"comma separated URLs", `https://a.example.com/vex.json,https://b.example.com/vex.json`, "invalid vexSources"},
		{"plain HTTP URL", `[{"url":"http://vex.example.com/openvex.json"}]`, "vexSources[0].url must be an absolute HTTPS URL"},
		{"embedded credentials", `[{"url":"https://user:pass@vex.example.com/openvex.json"}]`, "vexSources[0].url must be an absolute HTTPS URL"},
		{"null entry", `[null]`, "vexSources[0].url must be an absolute HTTPS URL"},
		{"unsupported format", `[{"url":"https://vex.example.com/a.json","format":"cyclonedx"}]`, `vexSources[0].format "cyclonedx" is unsupported`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			viper.Reset()
			t.Setenv("VEXSOURCES", tt.value)
			_, err := LoadConfig("testdata")
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

// matchUpstreamKernelHeaders is off by default, like the Grype CLI's
// match-upstream-kernel-headers, and can be turned on from the file or the environment.
func TestLoadConfigMatchUpstreamKernelHeaders(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		viper.Reset()
		c, err := LoadConfig("testdata")
		require.NoError(t, err)
		assert.False(t, c.MatchUpstreamKernelHeaders)
	})
	t.Run("file", func(t *testing.T) {
		viper.Reset()
		c, err := LoadConfig("testdata_kernel_headers")
		require.NoError(t, err)
		assert.True(t, c.MatchUpstreamKernelHeaders)
	})
	t.Run("env", func(t *testing.T) {
		viper.Reset()
		t.Setenv("MATCHUPSTREAMKERNELHEADERS", "true")
		c, err := LoadConfig("testdata")
		require.NoError(t, err)
		assert.True(t, c.MatchUpstreamKernelHeaders)
	})
	t.Run("env overrides file", func(t *testing.T) {
		viper.Reset()
		t.Setenv("MATCHUPSTREAMKERNELHEADERS", "false")
		c, err := LoadConfig("testdata_kernel_headers")
		require.NoError(t, err)
		assert.False(t, c.MatchUpstreamKernelHeaders)
	})
}
