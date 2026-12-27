package v1

import (
	"github.com/anchore/grype/grype/db/v6/distribution"
	"github.com/anchore/grype/grype/db/v6/installation"
	"github.com/anchore/grype/grype/vulnerability"
)

// VulnerabilityDBLoader abstracts loading the vulnerability database for GrypeAdapter.
type VulnerabilityDBLoader interface {
	LoadDB(distCfg distribution.Config, installCfg installation.Config) (vulnerability.Provider, *vulnerability.ProviderStatus, error)
}

// DefaultVulnerabilityDBLoader is the production implementation of VulnerabilityDBLoader using grype.LoadVulnerabilityDB.
type DefaultVulnerabilityDBLoader struct{}

var _ VulnerabilityDBLoader = DefaultVulnerabilityDBLoader{}

// LoadDB updates the database and opens the vulnerability provider, see loadLinkedDB.
func (DefaultVulnerabilityDBLoader) LoadDB(distCfg distribution.Config, installCfg installation.Config) (vulnerability.Provider, *vulnerability.ProviderStatus, error) {
	return loadLinkedDB(distCfg, installCfg)
}

// VulnerabilityDBLoaderFunc adapts a function to the VulnerabilityDBLoader interface.
type VulnerabilityDBLoaderFunc func(distCfg distribution.Config, installCfg installation.Config) (vulnerability.Provider, *vulnerability.ProviderStatus, error)

var _ VulnerabilityDBLoader = VulnerabilityDBLoaderFunc(nil)

// LoadDB calls the underlying function.
func (f VulnerabilityDBLoaderFunc) LoadDB(distCfg distribution.Config, installCfg installation.Config) (vulnerability.Provider, *vulnerability.ProviderStatus, error) {
	return f(distCfg, installCfg)
}
