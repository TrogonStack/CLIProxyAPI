package natsstore

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// closeFlushTimeout bounds how long closing waits to store what an outage held back.
const closeFlushTimeout = 5 * time.Second

// configSyncAttempts bounds how often a bootstrap retries a config race.
const configSyncAttempts = 5

// Store is the NATS-backed token store. The buckets are the source of truth and
// the spool directory is a disposable mirror rebuilt on every start, so the
// config and credential files the rest of the process reads keep working.
type Store struct {
	nc         *nats.Conn
	replicaID  string
	auth       *AuthStore
	config     *ConfigStore
	journal    *RefreshJournal
	refresh    *RefreshQueue
	leases     *KV
	cooldown   *CooldownStore
	spoolRoot  string
	configPath string
	// optionalConfig lets the store start before a usable config exists.
	optionalConfig bool

	syncMu sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}

	// configMu keeps a watched config landing in the spool and the revision it
	// advances to together, so a persist never reads the file between them and
	// writes an older config over the newer one.
	configMu sync.Mutex

	mu sync.Mutex
	// configData is the config last written to or read from the spool, so the
	// watcher echoing that write back is not stored again.
	configData []byte
}

// NewStore wires a bootstrapped connection to a spool rooted at spoolDir. The
// store closes nc when it is closed.
func NewStore(nc *nats.Conn, boot *Bootstrapped, settings StoreSettings, spoolDir string) (*Store, error) {
	root, err := filepath.Abs(spoolDir)
	if err != nil {
		return nil, fmt.Errorf("nats store: resolve spool directory: %w", err)
	}
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return nil, fmt.Errorf("nats store: create config directory: %w", err)
	}
	replicaID, err := newReplicaID()
	if err != nil {
		return nil, err
	}
	origin := WithOrigin(replicaID)
	auth, err := NewAuthStore(NewKV(settings.BucketName(BucketAuth), boot.Bucket(settings, BucketAuth), origin), filepath.Join(root, "auths"))
	if err != nil {
		return nil, err
	}
	cfg := NewConfigStore(NewKV(settings.BucketName(BucketConfig), boot.Bucket(settings, BucketConfig), origin))
	return &Store{
		nc:         nc,
		replicaID:  replicaID,
		auth:       auth,
		config:     cfg,
		journal:    NewRefreshJournal(NewKV(settings.BucketName(BucketRefresh), boot.Bucket(settings, BucketRefresh), origin)),
		refresh:    boot.Refresh,
		leases:     NewKV(settings.BucketName(BucketLease), boot.Bucket(settings, BucketLease), origin),
		cooldown:   NewCooldownStore(NewKV(settings.BucketName(BucketCooldown), boot.Bucket(settings, BucketCooldown), origin)),
		spoolRoot:  root,
		configPath: filepath.Join(configDir, "config.yaml"),
	}, nil
}

// newReplicaID returns an identifier unique to this process. It is never
// reused across restarts, so values a previous run wrote are not mistaken for
// this run's own.
func newReplicaID() (string, error) {
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("nats store: generate replica id: %w", err)
	}
	return hex.EncodeToString(raw), nil
}

// ReplicaID identifies this process in the values it writes.
func (s *Store) ReplicaID() string { return s.replicaID }

// StartSync follows the buckets until the store is closed or ctx ends, mirroring
// changes other replicas make into the spool. It returns at once, runs in the
// background and does nothing when already started. Bootstrap first, so the
// watch only has to catch up on what changed since.
func (s *Store) StartSync(ctx context.Context) {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	if s.cancel != nil {
		return
	}
	ctx, s.cancel = context.WithCancel(ctx)
	done := make(chan struct{})
	s.done = done
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		s.auth.retryHeld(ctx)
	}()
	go func() {
		defer wg.Done()
		s.auth.kv.Follow(ctx, s.auth.applyEvent)
	}()
	go func() {
		defer wg.Done()
		s.config.kv.Follow(ctx, s.applyConfigEvent)
	}()
	go func() {
		wg.Wait()
		close(done)
	}()
}

func (s *Store) stopSync() {
	s.syncMu.Lock()
	cancel, done := s.cancel, s.done
	s.cancel, s.done = nil, nil
	s.syncMu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

// Close stops following the buckets and closes the NATS connection.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.journal.flush(closeFlushTimeout)
	s.stopSync()
	s.auth.flushHeld(closeFlushTimeout)
	if s.nc != nil {
		s.nc.Close()
	}
	return nil
}

// ConfigPath returns the config file inside the spool.
func (s *Store) ConfigPath() string { return s.configPath }

// AuthDir returns the directory credential files are mirrored into.
func (s *Store) AuthDir() string { return s.auth.AuthDir() }

// WorkDir returns the spool root.
func (s *Store) WorkDir() string { return s.spoolRoot }

// SetBaseDir satisfies the optional authenticator interface; the store owns its workspace.
func (s *Store) SetBaseDir(string) {}

// SetOptionalConfig lets the store start without a usable config, as cloud
// deployments do until one is uploaded. Call it before Bootstrap.
func (s *Store) SetOptionalConfig(optional bool) { s.optionalConfig = optional }

// Save stores a credential.
func (s *Store) Save(ctx context.Context, auth *cliproxyauth.Auth) (string, error) {
	return s.auth.Save(ctx, auth)
}

// List returns every stored credential.
func (s *Store) List(ctx context.Context) ([]*cliproxyauth.Auth, error) { return s.auth.List(ctx) }

// Delete removes a credential.
func (s *Store) Delete(ctx context.Context, id string) error { return s.auth.Delete(ctx, id) }

// Bootstrap rebuilds the spool from the buckets. A config missing from the
// bucket is seeded from the local file or the example template, and replicas
// starting together converge on whichever one created it first. Running it
// again changes nothing.
func (s *Store) Bootstrap(ctx context.Context, exampleConfigPath string) error {
	if err := s.syncConfig(ctx, exampleConfigPath); err != nil {
		return err
	}
	return s.syncAuth(ctx)
}

// syncConfig rebuilds the spool config from the bucket. The startup rewrites,
// a generated server ID and a hashed management secret, are stored before the
// spool sees them, so every replica runs with the same identity and a plaintext
// secret never reaches the bucket. A lost race starts over from the winner.
func (s *Store) syncConfig(ctx context.Context, exampleConfigPath string) error {
	for range configSyncAttempts {
		data, _, err := s.config.Read(ctx)
		missing := errors.Is(err, ErrNotFound)
		if missing {
			data, err = s.localConfigOrTemplate(exampleConfigPath)
		}
		if err != nil {
			return fmt.Errorf("nats store: load config: %w", err)
		}
		prepared, err := config.PrepareConfigBytesForUploadWithOptional(data, s.optionalConfig)
		if err != nil {
			return fmt.Errorf("nats store: prepare config: %w", err)
		}
		if prepared == nil && missing {
			return nil
		}
		if prepared != nil && (missing || !bytes.Equal(data, prepared)) {
			if _, err := s.config.Write(ctx, prepared); errors.Is(err, ErrConflict) {
				continue
			} else if err != nil {
				return fmt.Errorf("nats store: store config: %w", err)
			}
			data = []byte(normalizeLineEndings(string(prepared)))
		}
		return s.writeConfigFile(data)
	}
	return fmt.Errorf("nats store: config changed during %d synchronization attempts", configSyncAttempts)
}

// localConfigOrTemplate returns the config a missing bucket entry is seeded with.
func (s *Store) localConfigOrTemplate(exampleConfigPath string) ([]byte, error) {
	data, err := os.ReadFile(s.configPath)
	if !errors.Is(err, fs.ErrNotExist) || exampleConfigPath == "" {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return data, err
	}
	data, err = os.ReadFile(exampleConfigPath)
	if s.optionalConfig && errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return data, err
}

func (s *Store) writeConfigFile(data []byte) error {
	if err := writeFileAtomic(s.configPath, data); err != nil {
		return fmt.Errorf("nats store: write config to spool: %w", err)
	}
	s.rememberConfig(data)
	return nil
}

func (s *Store) rememberConfig(data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.configData = []byte(normalizeLineEndings(string(data)))
}

func (s *Store) syncAuth(ctx context.Context) error {
	entries, err := s.auth.Snapshot(ctx)
	if err != nil {
		return fmt.Errorf("nats store: load auth: %w", err)
	}
	if err := os.RemoveAll(s.auth.AuthDir()); err != nil {
		return fmt.Errorf("nats store: reset auth directory: %w", err)
	}
	if err := os.MkdirAll(s.auth.AuthDir(), 0o700); err != nil {
		return fmt.Errorf("nats store: recreate auth directory: %w", err)
	}
	for _, entry := range entries {
		path, err := s.auth.absoluteAuthPath(entry.ID)
		if err != nil {
			log.WithError(err).Warnf("nats store: skipping auth %s outside spool", entry.ID)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return fmt.Errorf("nats store: create auth subdirectory: %w", err)
		}
		if err := os.WriteFile(path, entry.Value, 0o600); err != nil {
			return fmt.Errorf("nats store: write auth file: %w", err)
		}
	}
	return nil
}

// PersistConfig stores the spool config file in the bucket. A missing or empty
// file is ignored, since it is more likely a write in progress than an intent
// to wipe the config every replica shares.
func (s *Store) PersistConfig(ctx context.Context) error {
	s.configMu.Lock()
	defer s.configMu.Unlock()
	data, err := os.ReadFile(s.configPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			log.Warn("nats store: config file is missing, not persisting")
			return nil
		}
		return fmt.Errorf("nats store: read config file: %w", err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		log.Warn("nats store: config file is empty, not persisting")
		return nil
	}
	// Store what the startup rewrites make of the file, so a hand edit cannot
	// share a plaintext secret or drop the server ID the replicas agreed on.
	data, err = config.PrepareConfigFileForUploadWithOptional(s.configPath, s.optionalConfig)
	if err != nil {
		return fmt.Errorf("nats store: prepare config: %w", err)
	}
	if data == nil {
		return nil
	}
	s.mu.Lock()
	unchanged := bytes.Equal(s.configData, []byte(normalizeLineEndings(string(data))))
	s.mu.Unlock()
	if unchanged {
		return nil
	}
	if _, err := s.config.Write(ctx, data); err != nil {
		return fmt.Errorf("nats store: persist config: %w", err)
	}
	s.rememberConfig(data)
	return nil
}

// EditConfig runs write, which changes the spool config file, and stores the
// result before returning. No watched change reaches the file in between, so
// write sees the config the edit is checked against. A lost compare-and-swap is
// reported as a ConflictError, for callers that must tell their user the edit
// did not land, and the spool then adopts the config that won, so the next edit
// builds on it. An error from write is returned as is and stores nothing.
func (s *Store) EditConfig(ctx context.Context, write func() error) error {
	s.configMu.Lock()
	defer s.configMu.Unlock()
	before, errBefore := os.ReadFile(s.configPath)
	if err := write(); err != nil {
		return err
	}
	stored := false
	defer func() {
		// An edit that was not stored must not stay in effect on this replica only.
		if !stored && errBefore == nil {
			if err := writeFileAtomic(s.configPath, before); err != nil {
				log.WithError(err).Warn("nats store: failed to undo a config edit that was not stored")
			}
		}
	}()
	data, err := os.ReadFile(s.configPath)
	if err != nil {
		return fmt.Errorf("nats store: read config file: %w", err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		stored = true
		return nil
	}
	// Store what the startup rewrites make of the file, so a hand edit cannot
	// share a plaintext secret or drop the server ID the replicas agreed on.
	data, err = config.PrepareConfigFileForUploadWithOptional(s.configPath, s.optionalConfig)
	if err != nil {
		return fmt.Errorf("nats store: prepare config: %w", err)
	}
	if data == nil {
		stored = true
		return nil
	}
	s.mu.Lock()
	unchanged := bytes.Equal(s.configData, []byte(normalizeLineEndings(string(data))))
	s.mu.Unlock()
	if unchanged {
		stored = true
		return nil
	}
	_, err = s.config.Write(ctx, data)
	if err == nil {
		stored = true
		s.rememberConfig(data)
		return nil
	}
	if !errors.Is(err, ErrConflict) {
		return fmt.Errorf("nats store: commit config: %w", err)
	}
	remote, _, errRead := s.config.Read(ctx)
	if errRead != nil {
		return fmt.Errorf("nats store: adopt the winning config: %w", errRead)
	}
	if errWrite := s.writeConfigFile(remote); errWrite != nil {
		return errWrite
	}
	stored = true
	return err
}

// PersistAuthFiles stores the given spool credential files in the bucket, and
// removes the credentials whose files are gone or empty. One that cannot be stored does
// not keep the others from being stored.
func (s *Store) PersistAuthFiles(ctx context.Context, _ string, paths ...string) error {
	var failed []error
	for _, raw := range paths {
		path := strings.TrimSpace(raw)
		if path == "" {
			continue
		}
		id, err := s.auth.relativeAuthID(path)
		if err != nil {
			log.WithError(err).Warnf("nats store: ignoring auth path %s", path)
			continue
		}
		data, err := os.ReadFile(filepath.Join(s.auth.AuthDir(), filepath.FromSlash(id)))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			failed = append(failed, fmt.Errorf("nats store: read auth file: %w", err))
			continue
		}
		if err != nil || len(data) == 0 {
			if err := s.auth.DeleteObserved(ctx, id); err != nil {
				failed = append(failed, err)
			}
			continue
		}
		if err := s.auth.PutFile(ctx, id, data); err != nil {
			failed = append(failed, err)
		}
	}
	return errors.Join(failed...)
}
