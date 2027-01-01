package management

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// configEditor is implemented by token stores shared between replicas. EditConfig
// runs write, which changes the config file, and stores the result, reporting a
// concurrent change by another replica as ErrStoreConflict.
type configEditor interface {
	EditConfig(ctx context.Context, write func() error) error
}

// errConfigSynced refuses an edit made on top of a config that another replica
// has replaced since it was loaded.
var errConfigSynced = fmt.Errorf("the config changed since it was loaded: %w", coreauth.ErrStoreConflict)

// storeIsShared reports whether the token store is shared between replicas.
func (h *Handler) storeIsShared() bool {
	_, shared := h.tokenStore.(configEditor)
	return shared
}

// editConfigFile runs write, which changes the config file, and in a shared
// backend also stores the result before returning.
func (h *Handler) editConfigFile(ctx context.Context, write func() error) error {
	if editor, ok := h.tokenStore.(configEditor); ok {
		return editor.EditConfig(ctx, write)
	}
	return write()
}

// saveConfigLocked saves h.cfg to the config file and, in a shared backend, to
// every replica. When another replica changed the config first, nothing is
// overwritten: h.cfg is reloaded without the edit and the error matches
// ErrStoreConflict. It expects the caller to hold h.mu.
func (h *Handler) saveConfigLocked(c *gin.Context) error {
	save := func() error {
		return config.SaveConfigPreserveComments(h.configFilePath, h.cfg, c.GetBool(ConfigV8ContextKey))
	}
	if !h.storeIsShared() {
		return save()
	}
	var saved string
	err := h.editConfigFile(c.Request.Context(), func() error {
		if hash := h.configFileHash(); hash != h.savedConfigHash && h.isStaleConfigFileSnapshotLocked(h.cfg) {
			return errConfigSynced
		}
		if err := save(); err != nil {
			return err
		}
		saved = h.configFileHash()
		return nil
	})
	if err == nil {
		h.savedConfigHash = saved
		return nil
	}
	h.adoptConfigFileLocked()
	return err
}

// persistUploadedAuth stores an uploaded credential file in a shared backend. Without
// that the upload exists on this replica only and is gone after a restart, so the
// caller must hear about it. Other stores keep persisting in the background.
func (h *Handler) persistUploadedAuth(ctx context.Context, path string) error {
	if !h.storeIsShared() {
		return nil
	}
	persister, ok := h.tokenStore.(interface {
		PersistAuthFiles(context.Context, string, ...string) error
	})
	if !ok {
		return nil
	}
	if err := persister.PersistAuthFiles(ctx, "upload", path); err != nil {
		return fmt.Errorf("the credential is not stored for the other replicas yet: %w", err)
	}
	return nil
}

func (h *Handler) configFileHash() string {
	data, err := config.ReadConfigFile(h.configFilePath)
	if err != nil {
		return ""
	}
	return config.ComputeSourceHash(data)
}

// adoptConfigFileLocked replaces h.cfg with the config on disk, dropping an edit
// that was refused. It expects the caller to hold h.mu.
func (h *Handler) adoptConfigFileLocked() {
	next, err := config.LoadConfig(h.configFilePath)
	if err != nil {
		log.WithError(err).Warn("failed to reload the config after a refused edit")
		return
	}
	if h.cfg != nil {
		// Runtime-only ownership state is never sourced from the file.
		next.Home = h.cfg.Home
		if h.cfg.RemoteManagement.SecretKey != next.RemoteManagement.SecretKey {
			h.authCache.invalidate()
		}
	}
	h.keepStoreAuthDirLocked(next)
	h.cfg = next
}

// keepStoreAuthDirLocked puts the auth directory in use into a config read from the file.
// A shared store keeps credentials in a directory of its own, whatever the file says. It
// expects the caller to hold h.mu.
func (h *Handler) keepStoreAuthDirLocked(next *config.Config) {
	if h.cfg != nil && h.storeIsShared() {
		next.AuthDir = h.cfg.AuthDir
	}
}

// configSaveStatus is 409 for an edit another replica got ahead of, 500 otherwise.
func configSaveStatus(err error) int {
	if errors.Is(err, coreauth.ErrStoreConflict) {
		return http.StatusConflict
	}
	return http.StatusInternalServerError
}

func answerConfigSaveError(c *gin.Context, err error) {
	if configSaveStatus(err) == http.StatusConflict {
		c.JSON(http.StatusConflict, gin.H{"error": "conflict", "message": "the config was changed by another replica, reload it and retry"})
		return
	}
	c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("failed to save config: %v", err)})
}

// forkHandlerState is the part of the Handler only this fork has.
type forkHandlerState struct {
	quotaChecker   *quotaUsageChecker
	quotaCheckerMu sync.Mutex
	// quotaCheckWake nudges the background quota usage checker after a config reload.
	quotaCheckWake chan struct{}
	// savedConfigHash is the source hash of the config file this handler last
	// stored, which h.cfg already reflects before the reload updates its own.
	savedConfigHash string
}

func newForkHandlerState() forkHandlerState {
	return forkHandlerState{quotaCheckWake: make(chan struct{}, 1)}
}

// forkConfigReplacedLocked follows a reload of h.cfg. It expects h.mu to be held.
func (h *Handler) forkConfigReplacedLocked() {
	h.savedConfigHash = ""
	h.wakeQuotaUsageChecker()
}
