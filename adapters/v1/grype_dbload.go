package v1

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/anchore/grype/grype"
	"github.com/anchore/grype/grype/db/v6/distribution"
	"github.com/anchore/grype/grype/db/v6/installation"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
)

// servingDirName is the directory under DBRootDir holding the paths loaded databases are
// read through.
const servingDirName = "serving"

// clearedServingDirs records, per DBRootDir, that what an earlier process left behind in
// its serving directory has been removed. Later loads must not remove it: it then holds the
// paths of the stores in use.
var clearedServingDirs sync.Map

// grypeStore is what Grype's database provider implements. Grype finds the optional
// interfaces by type assertion, so a wrapper has to keep every one of them.
type grypeStore interface {
	vulnerability.Provider
	vulnerability.StoreMetadataProvider
	vulnerability.EOLChecker
}

// linkedStore removes the path its database was read through once it is closed.
type linkedStore struct {
	grypeStore
	dir string
}

func (s *linkedStore) Close() error {
	err := s.grypeStore.Close()
	if removeErr := os.RemoveAll(s.dir); removeErr != nil && err == nil {
		err = fmt.Errorf("remove grype DB serving directory: %w", removeErr)
	}
	return err
}

// loadLinkedDB updates the database in DBRootDir and opens it through a path of its own.
//
// Grype's SQLite connections use a shared cache, which SQLite looks up by path. An update
// puts the new database at the path of the old one, so while the old store is open, a new
// one opened there reads the old file. Hard links give each load another path to the same
// files, without copying them and without waiting for the scans on the old store.
func loadLinkedDB(distCfg distribution.Config, installCfg installation.Config) (vulnerability.Provider, *vulnerability.ProviderStatus, error) {
	root := installCfg.DBRootDir
	if _, cleared := clearedServingDirs.LoadOrStore(root, true); !cleared {
		if err := os.RemoveAll(filepath.Join(root, servingDirName)); err != nil {
			logger.L().Warning("failed to remove leftover grype DB serving directory", helpers.Error(err))
		}
	}

	updated, status, err := grype.LoadVulnerabilityDB(distCfg, installCfg, true)
	if err != nil || status == nil || status.Error != nil {
		return updated, status, err
	}

	linkedCfg, err := linkDB(installCfg)
	if err != nil {
		logger.L().Warning("failed to link grype DB, a later update may not take effect until a restart", helpers.Error(err))
		return updated, status, nil
	}
	store, linkedStatus, err := grype.LoadVulnerabilityDB(distCfg, linkedCfg, false)
	if err == nil && linkedStatus != nil {
		err = linkedStatus.Error
	}
	serving, ok := store.(grypeStore)
	if err != nil || !ok {
		logger.L().Warning("failed to open linked grype DB, a later update may not take effect until a restart",
			helpers.Error(err))
		if store != nil {
			_ = store.Close()
		}
		_ = os.RemoveAll(linkedCfg.DBRootDir)
		return updated, status, nil
	}
	if err := updated.Close(); err != nil {
		logger.L().Warning("failed to close grype DB after update", helpers.Error(err))
	}
	return &linkedStore{grypeStore: serving, dir: linkedCfg.DBRootDir}, linkedStatus, nil
}

// linkDB hard links the database files into a new directory under DBRootDir and returns
// the configuration that reads them there.
func linkDB(installCfg installation.Config) (installation.Config, error) {
	parent := filepath.Join(installCfg.DBRootDir, servingDirName)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return installCfg, err
	}
	dir, err := os.MkdirTemp(parent, "db-")
	if err != nil {
		return installCfg, err
	}
	linked := installCfg
	linked.DBRootDir = dir

	link := func() error {
		if err := os.Mkdir(linked.DBDirectoryPath(), 0o755); err != nil {
			return err
		}
		entries, err := os.ReadDir(installCfg.DBDirectoryPath())
		if err != nil {
			return err
		}
		for _, e := range entries {
			if !e.Type().IsRegular() {
				continue
			}
			if err := os.Link(filepath.Join(installCfg.DBDirectoryPath(), e.Name()), filepath.Join(linked.DBDirectoryPath(), e.Name())); err != nil {
				return err
			}
		}
		return nil
	}
	if err := link(); err != nil {
		_ = os.RemoveAll(dir)
		return installCfg, err
	}
	return linked, nil
}
