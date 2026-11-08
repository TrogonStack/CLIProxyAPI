package main

import (
	"context"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/store"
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

// storeBackend describes one remote token store. detect returns nil when the
// environment does not select the backend, otherwise a function that starts it.
type storeBackend struct {
	name   string
	detect func(env backendEnv) openBackendFunc
}

// storeBackends lists the backends in selection priority; the first one whose
// settings are present wins. Adding a backend means adding one entry.
var storeBackends = []storeBackend{
	{name: "postgres", detect: detectPostgresBackend},
	{name: "object", detect: detectObjectBackend},
	{name: "git", detect: detectGitBackend},
	{name: "nats", detect: detectNatsBackend},
}

// selectBackend returns the opener of the first backend selected by the
// environment, or nil. Later backends that are also configured are ignored
// with a warning, since a stray variable is easy to leave behind.
func selectBackend(env backendEnv) openBackendFunc {
	var (
		selected openBackendFunc
		chosen   string
	)
	for _, backend := range storeBackends {
		open := backend.detect(env)
		if open == nil {
			continue
		}
		if selected == nil {
			selected, chosen = open, backend.name
			continue
		}
		log.Warnf("%s store settings are present but ignored because the %s store is selected", backend.name, chosen)
	}
	return selected
}

func detectPostgresBackend(env backendEnv) openBackendFunc {
	dsn, ok := env.lookup("PGSTORE_DSN", "pgstore_dsn")
	if !ok {
		return nil
	}
	schema, _ := env.lookup("PGSTORE_SCHEMA", "pgstore_schema")
	localPath, _ := env.lookup("PGSTORE_LOCAL_PATH", "pgstore_local_path")
	spool := filepath.Join(env.spoolBase(localPath), "pgstore")
	return func() (*openedBackend, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		inst, err := store.NewPostgresStore(ctx, store.PostgresStoreConfig{
			DSN:            dsn,
			Schema:         schema,
			SpoolDir:       spool,
			OptionalConfig: env.optionalConfig,
		})
		cancel()
		if err != nil {
			return nil, fmt.Errorf("failed to initialize postgres token store: %w", err)
		}
		examplePath := filepath.Join(env.workDir, "config.example.yaml")
		cfg, err := inst.BootstrapConfig(context.Background(), examplePath)
		if err != nil {
			return nil, fmt.Errorf("failed to bootstrap postgres-backed config: %w", err)
		}
		return &openedBackend{
			tokenStore: inst,
			configPath: inst.ConfigPath(),
			cfg:        cfg,
			authDir:    inst.AuthDir(),
			ready: func() {
				log.Infof("postgres-backed token store enabled, workspace path: %s", inst.WorkDir())
			},
		}, nil
	}
}

func detectObjectBackend(env backendEnv) openBackendFunc {
	endpoint, ok := env.lookup("OBJECTSTORE_ENDPOINT", "objectstore_endpoint")
	if !ok {
		return nil
	}
	access, _ := env.lookup("OBJECTSTORE_ACCESS_KEY", "objectstore_access_key")
	secret, _ := env.lookup("OBJECTSTORE_SECRET_KEY", "objectstore_secret_key")
	bucket, _ := env.lookup("OBJECTSTORE_BUCKET", "objectstore_bucket")
	localPath, _ := env.lookup("OBJECTSTORE_LOCAL_PATH", "objectstore_local_path")
	allowUnconditionalRaw, _ := env.lookup("OBJECTSTORE_ALLOW_UNCONDITIONAL", "objectstore_allow_unconditional")
	return func() (*openedBackend, error) {
		root := filepath.Join(env.spoolBase(localPath), "objectstore")
		resolvedEndpoint := strings.TrimSpace(endpoint)
		useSSL := true
		if strings.Contains(resolvedEndpoint, "://") {
			parsed, errParse := url.Parse(resolvedEndpoint)
			if errParse != nil {
				return nil, fmt.Errorf("failed to parse object store endpoint %q: %w", endpoint, errParse)
			}
			switch strings.ToLower(parsed.Scheme) {
			case "http":
				useSSL = false
			case "https":
				useSSL = true
			default:
				return nil, fmt.Errorf("unsupported object store scheme %q (only http and https are allowed)", parsed.Scheme)
			}
			if parsed.Host == "" {
				return nil, fmt.Errorf("object store endpoint %q is missing host information", endpoint)
			}
			resolvedEndpoint = parsed.Host
			if parsed.Path != "" && parsed.Path != "/" {
				resolvedEndpoint = strings.TrimSuffix(parsed.Host+parsed.Path, "/")
			}
		}
		resolvedEndpoint = strings.TrimRight(resolvedEndpoint, "/")
		allowUnconditional, err := parseObjectStoreAllowUnconditional(allowUnconditionalRaw)
		if err != nil {
			return nil, fmt.Errorf("invalid OBJECTSTORE_ALLOW_UNCONDITIONAL value %q: %w", allowUnconditionalRaw, err)
		}
		if allowUnconditional {
			log.Warnf("object-backed token store unconditional mode enabled (OBJECTSTORE_ALLOW_UNCONDITIONAL=true); use only for single-instance deployments with no overlapping writers during rollouts and keep OBJECTSTORE_LOCAL_PATH on persistent storage across Pod/container replacements")
		}
		inst, err := store.NewObjectTokenStore(store.ObjectStoreConfig{
			Endpoint:           resolvedEndpoint,
			Bucket:             bucket,
			AccessKey:          access,
			SecretKey:          secret,
			LocalRoot:          root,
			UseSSL:             useSSL,
			PathStyle:          true,
			OptionalConfig:     env.optionalConfig,
			AllowUnconditional: allowUnconditional,
		})
		if err != nil {
			return nil, fmt.Errorf("failed to initialize object token store: %w", err)
		}
		examplePath := filepath.Join(env.workDir, "config.example.yaml")
		cfg, err := inst.BootstrapConfig(context.Background(), examplePath)
		if err != nil {
			return nil, fmt.Errorf("failed to bootstrap object-backed config: %w", err)
		}
		return &openedBackend{
			tokenStore: inst,
			configPath: inst.ConfigPath(),
			cfg:        cfg,
			authDir:    inst.AuthDir(),
			ready: func() {
				log.Infof("object-backed token store enabled, bucket: %s", bucket)
			},
		}, nil
	}
}

func detectGitBackend(env backendEnv) openBackendFunc {
	remoteURL, ok := env.lookup("GITSTORE_GIT_URL", "gitstore_git_url")
	if !ok {
		return nil
	}
	user, _ := env.lookup("GITSTORE_GIT_USERNAME", "gitstore_git_username")
	password, _ := env.lookup("GITSTORE_GIT_TOKEN", "gitstore_git_token")
	localPath, _ := env.lookup("GITSTORE_LOCAL_PATH", "gitstore_local_path")
	branch, _ := env.lookup("GITSTORE_GIT_BRANCH", "gitstore_git_branch")
	return func() (*openedBackend, error) {
		root := filepath.Join(env.spoolBase(localPath), "gitstore")
		inst := store.NewGitTokenStore(remoteURL, user, password, branch)
		inst.SetBaseDir(filepath.Join(root, "auths"))
		inst.SetOptionalConfig(env.optionalConfig)
		examplePath := filepath.Join(env.workDir, "config.example.yaml")
		cfg, err := inst.BootstrapConfig(context.Background(), examplePath)
		if err != nil {
			return nil, fmt.Errorf("failed to bootstrap git-backed config: %w", err)
		}
		return &openedBackend{
			tokenStore: inst,
			configPath: inst.ConfigPath(),
			cfg:        cfg,
			authDir:    inst.AuthDir(),
			ready: func() {
				log.Infof("git-backed token store enabled, repository path: %s", root)
			},
		}, nil
	}
}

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
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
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
