package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kubescape/backend/pkg/servicediscovery"
	"github.com/kubescape/backend/pkg/servicediscovery/schema"
	v3 "github.com/kubescape/backend/pkg/servicediscovery/v3"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/spf13/viper"
)

type timeoutBoundServiceDiscoveryGetter struct {
	schema.IServiceDiscoveryClient
	httpClient *http.Client
}

func (g timeoutBoundServiceDiscoveryGetter) Get() (io.Reader, error) {
	response, err := g.httpClient.Get(g.GetServiceDiscoveryUrl())
	if err != nil {
		return nil, err
	}

	if response.StatusCode < 200 || response.StatusCode >= 300 {
		_ = response.Body.Close()
		return nil, fmt.Errorf("server (%s) responded: %v", g.GetHost(), response.StatusCode)
	}
	return response.Body, nil
}

// CVEMatchingMode controls how kubevuln configures Grype's CPE-based matching.
type CVEMatchingMode string

const (
	// CVEMatchingOff disables CPE matching everywhere (Grype defaults).
	// Equivalent to the legacy useDefaultMatchers: true.
	CVEMatchingOff CVEMatchingMode = "off"
	// CVEMatchingOn enables CPE matching everywhere.
	// Equivalent to the legacy useDefaultMatchers: false.
	CVEMatchingOn CVEMatchingMode = "on"
	// CVEMatchingAdaptive enables CPE matching everywhere except for images
	// from trusted vendors (identified via Grype's distro detection), where
	// Grype defaults apply for that scan. This is the default mode.
	CVEMatchingAdaptive CVEMatchingMode = "adaptive"
)

// defaultTrustedVendors are the distro identifiers (as recognised by Grype's
// distro detection) of vendors that maintain authoritative vulnerability feeds
// already integrated into the Grype DB. For these images CPE name-fuzzing only
// adds false positives, so adaptive mode falls back to Grype defaults.
//
// centos, rockylinux and almalinux are matched against Red Hat's feed (Grype aliases
// them to rhel), which also lists unfixed vulnerabilities. Oracle Linux is left out on
// purpose: its feed only carries fixed advisories, so CPE matching is the only way an
// unpatched vulnerability shows up there.
var defaultTrustedVendors = []string{"echo", "chainguard", "wolfi", "minimos", "redhat", "centos", "rockylinux", "almalinux"}

// VEXSourceConfig describes one external VEX feed configured in clusterData.json
// or, as a JSON array, in the VEXSOURCES environment variable.
type VEXSourceConfig struct {
	URL    string `json:"url" mapstructure:"url"`
	Format string `json:"format" mapstructure:"format"`
}

type Config struct {
	SBOMReusePolicyFile     string            `mapstructure:"sbomReusePolicyFile"`
	AccountID               string            `mapstructure:"accountID"`
	ClusterName             string            `mapstructure:"clusterName"`
	KeepLocal               bool              `mapstructure:"keepLocal"`
	ListingURL              string            `mapstructure:"listingURL"`
	MaxImageSize            int64             `mapstructure:"maxImageSize"`
	MaxQueueDepth           int               `mapstructure:"maxQueueDepth"`
	MaxSBOMSize             int               `mapstructure:"maxSBOMSize"`
	Namespace               string            `mapstructure:"namespace"`
	NodeSbomGeneration      bool              `mapstructure:"nodeSbomGeneration"`
	PartialRelevancy        bool              `mapstructure:"partialRelevancy"`
	ScanConcurrency         int               `mapstructure:"scanConcurrency"`
	ProxyRegistryMap        map[string]string `mapstructure:"proxyRegistryMap"`
	ScanEmbeddedSboms       bool              `mapstructure:"scanEmbeddedSBOMs"`
	ScanTimeout             time.Duration     `mapstructure:"scanTimeout"`
	ScannerReadinessTimeout time.Duration     `mapstructure:"scannerReadinessTimeout"`
	ShutdownTimeout         time.Duration     `mapstructure:"shutdownTimeout"`
	RiskAcceptance          bool              `mapstructure:"riskAcceptance"`
	Storage                 bool              `mapstructure:"storage"`
	StoreFilteredSbom       bool              `mapstructure:"storeFilteredSbom"`
	UseDefaultMatchers      bool              `mapstructure:"useDefaultMatchers"` // Deprecated: use CVEMatchingMode. Kept for backward compatibility (true -> off, false -> on).
	CVEMatchingMode         CVEMatchingMode   `mapstructure:"cveMatchingMode"`
	TrustedVendors          []string          `mapstructure:"trustedVendors"` // distro slugs trusted in adaptive mode; empty/unset reverts to defaultTrustedVendors
	VexGeneration           bool              `mapstructure:"vexGeneration"`
	VEXSourceController     bool              `mapstructure:"vexSourceController"`
	VEXSources              []VEXSourceConfig `mapstructure:"vexSources"`

	// MatchUpstreamKernelHeaders keeps the matches kernel-header packages get through the
	// upstream kernel, which the Grype CLI ignores by default (match-upstream-kernel-headers).
	MatchUpstreamKernelHeaders bool `mapstructure:"matchUpstreamKernelHeaders"`
}

// LoadConfig reads configuration from file or environment variables.
func LoadConfig(path string) (Config, error) {
	// set key delimiter to :: to allow nested config when using JSON files
	v := viper.NewWithOptions(viper.KeyDelimiter("::"))
	v.AddConfigPath(path)
	v.SetConfigName("clusterData")
	v.SetConfigType("json")

	v.SetDefault("listingURL", "https://grype.anchore.io/databases")
	v.SetDefault("maxImageSize", 512*1024*1024)
	v.SetDefault("maxSBOMSize", 20*1024*1024)
	v.SetDefault("scanConcurrency", 1)
	// maxQueueDepth bounds how many scans HTTPController will accept but not yet finish
	// (queued or running) before rejecting new requests instead of queuing them (see #748:
	// the underlying workerpool.Submit never blocks and its queue is otherwise unbounded).
	// 0 (or less) preserves the pre-existing unbounded behavior, so this ships without
	// changing anyone's runtime behavior until they opt in.
	v.SetDefault("maxQueueDepth", 0)
	v.SetDefault("scanTimeout", 5*time.Minute)
	v.SetDefault("scannerReadinessTimeout", 60*time.Second)
	// cmd/http/main.go spends up to 5s on the HTTP server's own Shutdown before this
	// phase (the worker-pool drain, see controllers.HTTPController.Shutdown) even
	// starts. 20s here keeps the combined worst case at 25s, safely under Kubernetes'
	// typical terminationGracePeriodSeconds (30s default), so the drain has a chance
	// to log an explicit abandonment before the kubelet SIGKILLs the process, instead
	// of silently running out the clock past the grace period.
	v.SetDefault("shutdownTimeout", 20*time.Second)
	v.SetDefault("vexGeneration", false)
	v.SetDefault("namespace", "kubescape")
	v.SetDefault("scanEmbeddedSBOMs", false)
	v.SetDefault("matchUpstreamKernelHeaders", false)
	// NB: cveMatchingMode is intentionally NOT given a viper default. viper
	// reports SetDefault keys as "set" via IsSet, which would defeat the
	// presence detection used below for backward compatibility. The default
	// (adaptive) is applied in code instead.

	v.AutomaticEnv()

	// AutomaticEnv on its own does not make a key reachable by Unmarshal. viper can only
	// unmarshal keys it knows about, from the config file, a default, or an explicit
	// binding, and it cannot enumerate the environment, so a key that appears in none of
	// those is silently dropped. Everything with a SetDefault above is already covered;
	// these are the remaining fields, which clusterData.json does not always carry. Without
	// this, STORAGE=true on a config file that has no "storage" key reads back as false and
	// kubevuln runs with storage off while looking correctly configured. Same gap #593 fixed
	// for trustedVendors and proxyRegistryMap by reading through viper's getters.
	//
	// cveMatchingMode and useDefaultMatchers are deliberately left out: they are resolved
	// through IsSet below, which already handles the env case.
	for _, key := range []string{
		"accountID",
		"clusterName",
		"keepLocal",
		"nodeSbomGeneration",
		"partialRelevancy",
		"riskAcceptance",
		"storage",
		"storeFilteredSbom",
		"vexSourceController",
		"sbomReusePolicyFile",
	} {
		if err := v.BindEnv(key); err != nil {
			return Config{}, fmt.Errorf("binding %s to the environment: %w", key, err)
		}
	}

	err := v.ReadInConfig()
	if err != nil {
		return Config{}, err
	}

	// An env-only VEXSOURCES is a JSON string, which Unmarshal neither picks up (the key
	// is unknown without a file entry) nor decodes into []VEXSourceConfig (with a file
	// entry it fails on the string). Parse it here and hand viper the decoded list, so
	// the validation below applies to it exactly as to the file form.
	if raw, ok := v.Get("vexSources").(string); ok {
		sources, err := vexSourcesFromEnv(raw)
		if err != nil {
			return Config{}, err
		}
		v.Set("vexSources", sources)
	}

	var config Config
	if err = v.Unmarshal(&config); err != nil {
		return Config{}, err
	}

	// External VEX feeds are fetched by safefetch, which deliberately accepts only
	// absolute HTTPS URLs. Normalize formats here so unsupported values fail at startup.
	for i := range config.VEXSources {
		source := &config.VEXSources[i]
		source.URL = strings.TrimSpace(source.URL)
		parsed, parseErr := url.Parse(source.URL)
		if parseErr != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
			return Config{}, fmt.Errorf("vexSources[%d].url must be an absolute HTTPS URL without embedded credentials", i)
		}
		source.Format = strings.ToLower(strings.TrimSpace(source.Format))
		if source.Format == "" {
			source.Format = "openvex"
		}
		switch source.Format {
		case "openvex", "csaf":
		default:
			return Config{}, fmt.Errorf("vexSources[%d].format %q is unsupported: use openvex or csaf", i, source.Format)
		}
	}

	// cmd/http passes ScanTimeout straight through to
	// tools.StartPeriodicTempDirSweep as both the sweep interval and staleness threshold,
	// which hands it to time.NewTicker: NewTicker panics on a non-positive duration, which
	// would crash the process at startup instead of failing config validation cleanly.
	if config.ScanTimeout <= 0 {
		return Config{}, fmt.Errorf("scanTimeout must be positive, got %s", config.ScanTimeout)
	}

	// Both limits are compared with a strict > against a measured size, so a non-positive
	// value does not mean "unlimited": it means every image or SBOM exceeds it. maxSBOMSize
	// at 0 classifies every SBOM TooLarge, so no CVEs are ever reported and the cluster reads
	// as clean. Failing startup is the fail-closed answer for a scanner, and matches
	// scanTimeout above rather than maxQueueDepth, whose 0 genuinely means unbounded because
	// nothing compares against it.
	if config.MaxImageSize <= 0 {
		return Config{}, fmt.Errorf("maxImageSize must be positive, got %d", config.MaxImageSize)
	}
	if config.MaxSBOMSize <= 0 {
		return Config{}, fmt.Errorf("maxSBOMSize must be positive, got %d", config.MaxSBOMSize)
	}
	if config.ScanConcurrency <= 0 {
		return Config{}, fmt.Errorf("scanConcurrency must be positive, got %d", config.ScanConcurrency)
	}

	// Resolve the effective CVE matching mode. An explicit cveMatchingMode
	// always wins. Backward compatibility: when cveMatchingMode is absent but
	// the legacy useDefaultMatchers boolean is set, derive the mode from it
	// (true -> off, false -> on). With neither set, the default is adaptive.
	// Read through viper's getters rather than the unmarshalled struct: with
	// AutomaticEnv, a value supplied purely via environment variable is visible
	// to IsSet/GetString but is NOT populated by Unmarshal, so relying on the
	// struct field here would drop env overrides (and, for the mode, fail
	// validation below).
	switch {
	case v.IsSet("cveMatchingMode"):
		config.CVEMatchingMode = CVEMatchingMode(v.GetString("cveMatchingMode"))
	case v.IsSet("useDefaultMatchers"):
		if v.GetBool("useDefaultMatchers") {
			config.CVEMatchingMode = CVEMatchingOff
		} else {
			config.CVEMatchingMode = CVEMatchingOn
		}
	default:
		config.CVEMatchingMode = CVEMatchingAdaptive
	}

	switch config.CVEMatchingMode {
	case CVEMatchingOff, CVEMatchingOn, CVEMatchingAdaptive:
		// valid
	default:
		return Config{}, fmt.Errorf("invalid cveMatchingMode %q: must be one of %q, %q, %q",
			config.CVEMatchingMode, CVEMatchingOff, CVEMatchingOn, CVEMatchingAdaptive)
	}

	// Same AutomaticEnv/Unmarshal gap as cveMatchingMode above, but for slice/map
	// fields: Unmarshal silently drops env-only values for []string and
	// map[string]string, so an env-only TRUSTEDVENDORS/PROXYREGISTRYMAP would
	// otherwise be lost. Read through viper's getters when the field was
	// actually set (via file or env) rather than trusting the unmarshalled
	// struct field alone.
	if v.IsSet("trustedVendors") {
		config.TrustedVendors = trustedVendorsFromViper(v)
	}
	if len(config.TrustedVendors) == 0 {
		// copy to avoid aliasing the package-level default slice
		config.TrustedVendors = append([]string{}, defaultTrustedVendors...)
	}

	if v.IsSet("proxyRegistryMap") {
		proxyMap, err := proxyRegistryMapFromViper(v)
		if err != nil {
			return Config{}, err
		}
		config.ProxyRegistryMap = proxyMap
	}

	return config, nil
}

// trustedVendorsFromViper resolves trustedVendors regardless of whether it came
// from the JSON config file (already a []interface{}, handled fine by
// GetStringSlice) or from a TRUSTEDVENDORS environment variable (a plain string,
// which GetStringSlice does not split): env values are a comma-separated list,
// e.g. TRUSTEDVENDORS=echo,chainguard.
func trustedVendorsFromViper(v *viper.Viper) []string {
	raw, ok := v.Get("trustedVendors").(string)
	if !ok {
		return v.GetStringSlice("trustedVendors")
	}
	var vendors []string
	for _, part := range strings.Split(raw, ",") {
		if part = strings.TrimSpace(part); part != "" {
			vendors = append(vendors, part)
		}
	}
	return vendors
}

// proxyRegistryMapFromViper resolves proxyRegistryMap regardless of whether it
// came from the JSON config file (already a map[string]interface{}, handled
// fine by GetStringMapString) or from a PROXYREGISTRYMAP environment variable
// (a plain JSON-object string, e.g. PROXYREGISTRYMAP={"docker.io":"mirror"}).
// GetStringMapString discards JSON decode errors and silently returns an empty
// map, which would disable registry mirroring on a malformed env value without
// any indication why, so the env case is parsed explicitly here and any error
// is surfaced to the caller instead.
func proxyRegistryMapFromViper(v *viper.Viper) (map[string]string, error) {
	val := v.Get("proxyRegistryMap")
	if val == nil {
		return nil, nil
	}
	if raw, ok := val.(string); ok {
		var rawMap map[string]interface{}
		if err := json.Unmarshal([]byte(raw), &rawMap); err != nil {
			return nil, fmt.Errorf("invalid proxyRegistryMap: %w", err)
		}
		if rawMap == nil {
			return nil, nil
		}
		val = rawMap
	}
	rawMap, ok := val.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("invalid proxyRegistryMap: expected a JSON object, got %T", val)
	}
	proxyMap := make(map[string]string, len(rawMap))
	for k, mv := range rawMap {
		s, ok := mv.(string)
		if !ok {
			return nil, fmt.Errorf("invalid proxyRegistryMap: value for %q must be a string, got %T", k, mv)
		}
		proxyMap[k] = s
	}
	return proxyMap, nil
}

// vexSourcesFromEnv parses a VEXSOURCES environment value, a JSON array of
// {"url": ..., "format": ...} objects such as
// VEXSOURCES=[{"url":"https://vex.example.com/openvex.json"}]. JSON null means no
// sources. Anything that is not a JSON array, including a blank value, is an error
// rather than an empty list, so a typo cannot turn the feeds off without notice.
func vexSourcesFromEnv(raw string) ([]VEXSourceConfig, error) {
	var sources []VEXSourceConfig
	if err := json.Unmarshal([]byte(raw), &sources); err != nil {
		return nil, fmt.Errorf("invalid vexSources: expected a JSON array of {\"url\", \"format\"} objects: %w", err)
	}
	if sources == nil {
		sources = []VEXSourceConfig{}
	}
	return sources, nil
}

type clusterDataBackendServicesConfig struct {
	BackendOpenAPI       string `json:"backendOpenAPI"`
	EventReceiverRestURL string `json:"eventReceiverRestURL"`
}

// normalizeServiceURL returns a base service URL (scheme + host), dropping any path.
func normalizeServiceURL(input string) string {
	normalized := strings.TrimSpace(input)
	if normalized == "" {
		return ""
	}

	parsed, err := url.Parse(normalized)
	if err == nil && parsed.Host != "" {
		scheme := parsed.Scheme
		if scheme == "" {
			scheme = "https"
		}
		return (&url.URL{Scheme: scheme, Host: parsed.Host}).String()
	}

	hasHTTP := strings.HasPrefix(normalized, "http://")
	normalized = strings.TrimPrefix(normalized, "http://")
	normalized = strings.TrimPrefix(normalized, "https://")
	normalized, _, _ = strings.Cut(normalized, "/")
	if normalized == "" {
		return ""
	}
	if hasHTTP {
		return "http://" + normalized
	}
	return "https://" + normalized
}

func loadBackendServicesFromClusterData(configDir string) (schema.IBackendServices, error) {
	filePath := filepath.Join(configDir, "clusterData.json")
	content, err := os.ReadFile(filepath.Clean(filePath))
	if err != nil {
		return nil, err
	}

	var clusterData clusterDataBackendServicesConfig
	if err := json.Unmarshal(content, &clusterData); err != nil {
		return nil, fmt.Errorf("failed to parse %s: %w", filePath, err)
	}

	apiServerURL := normalizeServiceURL(clusterData.BackendOpenAPI)
	reportReceiverURL := normalizeServiceURL(clusterData.EventReceiverRestURL)

	if apiServerURL == "" || reportReceiverURL == "" {
		return nil, fmt.Errorf("no static backend URLs in %s", filePath)
	}

	return &v3.ServicesV3{
		ApiServerUrl:         apiServerURL,
		EventReceiverHttpUrl: reportReceiverURL,
	}, nil
}

// LoadBackendServicesConfig loads backend service URLs from configDir/services.json if
// present. When services.json is absent, it first attempts API_URL service discovery and
// falls back to static URLs in clusterData.json.
func LoadBackendServicesConfig(configDir, apiURL string) (schema.IBackendServices, error) {
	filePath := filepath.Join(configDir, "services.json")
	if _, err := os.Stat(filePath); err == nil {
		return servicediscovery.GetServices(v3.NewServiceDiscoveryFileV3(filePath))
	}

	if apiURL == "" {
		services, err := loadBackendServicesFromClusterData(configDir)
		if err == nil {
			return services, nil
		}
		// Wrapped rather than replaced: clusterData.json being absent is only one of the
		// three ways this fails. It also reports a parse failure and a file that parses but
		// carries no usable URLs, and dropping those told an operator who had already set
		// backendOpenAPI to go and set it, with nothing saying the file had been read and
		// rejected. This runs at startup and is fatal, so it is the only message they get.
		return nil, fmt.Errorf("no service configuration: provide %s/services.json, set API_URL, or set backendOpenAPI/eventReceiverRestURL in clusterData.json: %w", configDir, err)
	}

	client, err := v3.NewServiceDiscoveryClientV3(apiURL)
	if err != nil {
		return nil, err
	}
	services, err := loadBackendServicesFromAPI(client, &http.Client{Timeout: 30 * time.Second})
	if err == nil {
		return services, nil
	}

	fallbackServices, fallbackErr := loadBackendServicesFromClusterData(configDir)
	if fallbackErr == nil {
		logger.L().Warning("API_URL service discovery failed, falling back to static backend URLs from clusterData.json",
			helpers.Error(err))
		return fallbackServices, nil
	}
	return nil, errors.Join(err, fallbackErr)
}

func loadBackendServicesFromAPI(client schema.IServiceDiscoveryClient, httpClient *http.Client) (schema.IBackendServices, error) {
	return servicediscovery.GetServices(timeoutBoundServiceDiscoveryGetter{
		IServiceDiscoveryClient: client,
		httpClient:              httpClient,
	})
}
