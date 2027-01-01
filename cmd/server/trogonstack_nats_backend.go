package main

import (
	"context"
	"fmt"
	"path/filepath"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/store/natsstore"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// backendEnv carries what a backend needs to read its settings and place its spool.
type backendEnv struct {
	// lookup returns the first non-empty value among the given environment keys.
	lookup func(keys ...string) (string, bool)
	// workDir is the process working directory.
	workDir string
	// writableBase is the preferred base for local spools, empty when none is known.
	writableBase string
	// optionalConfig lets the server start before a usable config exists.
	optionalConfig bool
}

// spoolBase returns the configured local path, falling back to the writable base and then the working directory.
func (e backendEnv) spoolBase(configured string) string {
	if configured != "" {
		return configured
	}
	if e.writableBase != "" {
		return e.writableBase
	}
	return e.workDir
}

// openedBackend is a started remote-backed store together with the paths the server runs from.
type openedBackend struct {
	tokenStore coreauth.Store
	configPath string
	// cfg is the config the backend loaded.
	cfg *config.Config
	// authDir overrides the configured auth directory once the config is loaded.
	authDir string
	// ready logs that the backend is serving, called only after the config loaded.
	ready func()
}

// openBackendFunc starts a remote-backed store.
type openBackendFunc func() (*openedBackend, error)

// natsStartupTimeout outlasts a NATS cluster that starts along with the server.
const natsStartupTimeout = 2 * time.Minute

// warnIgnoredNatsBackend reports NATS settings that lose to another store, since a
// stray variable is easy to leave behind.
func warnIgnoredNatsBackend(lookup func(keys ...string) (string, bool), otherSelected bool) {
	if _, ok := lookup(natsstore.EnvURL); ok && otherSelected {
		log.Warn("nats store settings are present but ignored because another store is selected")
	}
}

// detectNatsBackend returns a function that starts the NATS store, or nil when the
// environment does not configure one.
func detectNatsBackend(env backendEnv) openBackendFunc {
	if _, ok := env.lookup(natsstore.EnvURL); !ok {
		return nil
	}
	lookup := func(key string) (string, bool) { return env.lookup(key) }
	localPath, _ := env.lookup("NATS_STORE_LOCAL_PATH", "nats_store_local_path")
	spool := filepath.Join(env.spoolBase(localPath), "natsstore")
	return func() (*openedBackend, error) {
		settings, err := natsstore.StoreSettingsFromEnv(lookup)
		if err != nil {
			return nil, fmt.Errorf("failed to read nats store settings: %w", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), natsStartupTimeout)
		defer cancel()
		nc, err := natsstore.Connect(ctx, natsstore.SettingsFromEnv(lookup).Resolve(), lookup, 0)
		if err != nil {
			return nil, fmt.Errorf("failed to connect nats token store: %w", err)
		}
		boot, err := natsstore.Bootstrap(ctx, nc, settings)
		if err != nil {
			nc.Close()
			return nil, fmt.Errorf("failed to bootstrap nats store buckets: %w", err)
		}
		inst, err := natsstore.NewStore(nc, boot, settings, spool)
		if err != nil {
			nc.Close()
			return nil, fmt.Errorf("failed to initialize nats token store: %w", err)
		}
		inst.SetOptionalConfig(env.optionalConfig)
		examplePath := filepath.Join(env.workDir, "config.example.yaml")
		if errBootstrap := inst.Bootstrap(ctx, examplePath); errBootstrap != nil {
			_ = inst.Close()
			return nil, fmt.Errorf("failed to bootstrap nats-backed config: %w", errBootstrap)
		}
		cfg, err := config.LoadConfigOptional(inst.ConfigPath(), env.optionalConfig)
		if err != nil {
			_ = inst.Close()
			return nil, fmt.Errorf("failed to load nats-backed config: %w", err)
		}
		if cfg == nil {
			cfg = &config.Config{}
		}
		// The watch outlives this function's startup deadline.
		inst.StartSync(context.Background())
		return &openedBackend{
			tokenStore: inst,
			configPath: inst.ConfigPath(),
			cfg:        cfg,
			authDir:    inst.AuthDir(),
			ready: func() {
				log.Infof("nats-backed token store enabled, bucket prefix: %s, workspace path: %s", settings.Prefix, inst.WorkDir())
			},
		}, nil
	}
}

// activate points the loaded config at the backend's auth directory and reports the backend as serving.
func (b *openedBackend) activate() *config.Config {
	b.cfg.AuthDir = b.authDir
	b.ready()
	return b.cfg
}

// close writes out what the store still holds and disconnects.
func (b *openedBackend) close() {
	if closer, ok := b.tokenStore.(interface{ Close() error }); ok {
		_ = closer.Close()
	}
}
