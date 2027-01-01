package natsstore

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/store/natsstore/natstest"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// testServerID keeps the test configs free of a generated identity.
const testServerID = "0190a3c4-5d6e-7f80-9123-456789abcdef"

// configText returns the config a store holds for port, startup rewrites included.
func configText(t *testing.T, port int) string {
	t.Helper()
	raw := fmt.Sprintf("port: %d\nserver:\n  server-id: %s\n", port, testServerID)
	data, err := config.PrepareConfigBytesForUploadWithOptional([]byte(raw), false)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// storeFixture is one NATS server that several stores, each with its own spool, share.
type storeFixture struct {
	t        *testing.T
	url      string
	settings StoreSettings
	example  string
}

func newStoreFixture(t *testing.T) *storeFixture {
	t.Helper()
	srv := natstest.Start(t)
	example := filepath.Join(t.TempDir(), "config.example.yaml")
	if err := os.WriteFile(example, []byte(configText(t, 8317)), 0o600); err != nil {
		t.Fatal(err)
	}
	return &storeFixture{t: t, url: srv.URL, settings: autoSettings("spooltest"), example: example}
}

// open connects a new replica with an empty spool.
func (f *storeFixture) open() *Store {
	f.t.Helper()
	nc, err := connect(f.t, map[string]string{EnvURL: f.url}, 5*time.Second)
	if err != nil {
		f.t.Fatal(err)
	}
	return f.wrap(nc)
}

func (f *storeFixture) wrap(nc *nats.Conn) *Store {
	f.t.Helper()
	boot, err := Bootstrap(testContext(f.t), nc, f.settings)
	if err != nil {
		f.t.Fatal(err)
	}
	store, err := NewStore(nc, boot, f.settings, f.t.TempDir())
	if err != nil {
		f.t.Fatal(err)
	}
	return store
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestStoreBootstrapSeedsConfigOnce(t *testing.T) {
	f := newStoreFixture(t)
	ctx := testContext(t)
	first, second := f.open(), f.open()

	if err := first.Bootstrap(ctx, f.example); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, first.ConfigPath()); got != configText(t, 8317) {
		t.Fatalf("seeded config = %q", got)
	}
	// A different template must not replace what is already stored.
	other := filepath.Join(t.TempDir(), "other.yaml")
	if err := os.WriteFile(other, []byte(configText(t, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := second.Bootstrap(ctx, other); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, second.ConfigPath()); got != configText(t, 8317) {
		t.Fatalf("second replica config = %q, want the stored one", got)
	}
	rev := first.config.Revision()
	if err := first.Bootstrap(ctx, f.example); err != nil {
		t.Fatal(err)
	}
	if first.config.Revision() != rev {
		t.Fatalf("repeat bootstrap rewrote the config: revision %d -> %d", rev, first.config.Revision())
	}
}

func TestStoreBootstrapConcurrentSeedsConverge(t *testing.T) {
	f := newStoreFixture(t)
	ctx := testContext(t)
	stores := []*Store{f.open(), f.open(), f.open(), f.open()}

	var wg sync.WaitGroup
	errs := make([]error, len(stores))
	for i, store := range stores {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = store.Bootstrap(ctx, f.example)
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("replica %d: %v", i, err)
		}
	}
	for i, store := range stores {
		if got := readFile(t, store.ConfigPath()); got != configText(t, 8317) {
			t.Fatalf("replica %d config = %q", i, got)
		}
	}
}

func TestStoreBootstrapRebuildsAuthSpool(t *testing.T) {
	f := newStoreFixture(t)
	ctx := testContext(t)
	writer, reader := f.open(), f.open()
	if err := writer.Bootstrap(ctx, f.example); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Save(ctx, testAuth("team/a.json", map[string]any{"type": "test", "access_token": "tok-a"})); err != nil {
		t.Fatal(err)
	}

	stale := filepath.Join(reader.AuthDir(), "stale.json")
	if err := os.WriteFile(stale, []byte(`{"type":"test"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := reader.Bootstrap(ctx, f.example); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stale spool file survived bootstrap: %v", err)
		}
		if got := readFile(t, filepath.Join(reader.AuthDir(), "team", "a.json")); got != readFile(t, filepath.Join(writer.AuthDir(), "team", "a.json")) {
			t.Fatalf("mirrored file = %q", got)
		}
		info, err := os.Stat(filepath.Join(reader.AuthDir(), "team", "a.json"))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("mirrored file mode = %v, %v", info, err)
		}
	}
	auths, err := reader.List(ctx)
	if err != nil || len(auths) != 1 || auths[0].ID != "team/a.json" {
		t.Fatalf("List = %v, %v", auths, err)
	}
}

func TestStorePersistAuthFiles(t *testing.T) {
	f := newStoreFixture(t)
	ctx := testContext(t)
	store, other := f.open(), f.open()
	if err := store.Bootstrap(ctx, f.example); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(store.AuthDir(), "uploaded.json")
	if err := os.WriteFile(path, []byte(`{"type":"test","access_token":"tok-1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.PersistAuthFiles(ctx, "", path); err != nil {
		t.Fatal(err)
	}
	entry, err := store.auth.kv.Get(ctx, "uploaded.json")
	if err != nil || string(entry.Value) != `{"type":"test","access_token":"tok-1"}` {
		t.Fatalf("stored = %+v, %v", entry, err)
	}
	// The watcher echoing the same file must not write a new revision.
	if err := store.PersistAuthFiles(ctx, "", path); err != nil {
		t.Fatal(err)
	}
	if again, _ := store.auth.kv.Get(ctx, "uploaded.json"); again.Revision != entry.Revision {
		t.Fatalf("echo wrote revision %d over %d", again.Revision, entry.Revision)
	}

	if err := os.WriteFile(path, []byte(`{"type":"test","access_token":"tok-2"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.PersistAuthFiles(ctx, "", path); err != nil {
		t.Fatal(err)
	}
	if changed, _ := store.auth.kv.Get(ctx, "uploaded.json"); string(changed.Value) != `{"type":"test","access_token":"tok-2"}` {
		t.Fatalf("edit not stored: %s", changed.Value)
	}

	// A replica holding an older revision must not overwrite the newer value.
	if err := other.Bootstrap(ctx, f.example); err != nil {
		t.Fatal(err)
	}
	if err := store.PersistAuthFiles(ctx, "", path); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(other.AuthDir(), "uploaded.json")
	if err := os.WriteFile(stale, []byte(`{"type":"test","access_token":"tok-stale"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.auth.Delete(ctx, "uploaded.json"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.auth.Save(cliproxyauth.WithAuthCreationIntent(ctx), testAuth("uploaded.json", map[string]any{"type": "test", "access_token": "tok-3"})); err != nil {
		t.Fatal(err)
	}
	if err := other.PersistAuthFiles(ctx, "", stale); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale persist = %v, want conflict", err)
	}
	if kept, _ := store.auth.kv.Get(ctx, "uploaded.json"); string(kept.Value) == `{"type":"test","access_token":"tok-stale"}` {
		t.Fatal("stale file replaced newer credentials")
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := store.PersistAuthFiles(ctx, "", path, filepath.Join(t.TempDir(), "outside.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.auth.kv.Get(ctx, "uploaded.json"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("removed file left its credential behind: %v", err)
	}
}

func TestStorePersistConfig(t *testing.T) {
	f := newStoreFixture(t)
	ctx := testContext(t)
	store, other := f.open(), f.open()
	if err := store.Bootstrap(ctx, f.example); err != nil {
		t.Fatal(err)
	}
	if err := other.Bootstrap(ctx, f.example); err != nil {
		t.Fatal(err)
	}
	rev := store.config.Revision()

	// The watcher echoing the bootstrap write stores nothing.
	if err := store.PersistConfig(ctx); err != nil || store.config.Revision() != rev {
		t.Fatalf("echo persist: %v, revision %d -> %d", err, rev, store.config.Revision())
	}
	if err := os.WriteFile(store.ConfigPath(), []byte(configText(t, 9000)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.PersistConfig(ctx); err != nil {
		t.Fatal(err)
	}
	data, _, err := f.open().config.Read(ctx)
	if err != nil || string(data) != configText(t, 9000) {
		t.Fatalf("stored config = %q, %v", data, err)
	}

	// A stale replica is told it lost.
	if err := os.WriteFile(other.ConfigPath(), []byte(configText(t, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := other.PersistConfig(ctx); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale persist = %v, want conflict", err)
	}

	// A missing or empty file never wipes the shared config.
	if err := os.WriteFile(store.ConfigPath(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.PersistConfig(ctx); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(store.ConfigPath()); err != nil {
		t.Fatal(err)
	}
	if err := store.PersistConfig(ctx); err != nil {
		t.Fatal(err)
	}
	if data, _, err := f.open().config.Read(ctx); err != nil || string(data) != configText(t, 9000) {
		t.Fatalf("config after empty and missing files = %q, %v", data, err)
	}
}

func TestStoreSeedHashesAPlaintextManagementSecret(t *testing.T) {
	f := newStoreFixture(t)
	ctx := testContext(t)
	store := f.open()
	template := filepath.Join(t.TempDir(), "template.yaml")
	body := "remote-management:\n  secret-key: plain-secret-value\n"
	if err := os.WriteFile(template, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.Bootstrap(ctx, template); err != nil {
		t.Fatal(err)
	}
	data, _, err := f.open().config.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "plain-secret-value") || !strings.Contains(string(data), "$2") {
		t.Fatal("the seeded config does not hold the management secret as a hash")
	}
}

func TestStoreReplicasAgreeOnOneServerID(t *testing.T) {
	f := newStoreFixture(t)
	ctx := testContext(t)
	if err := os.WriteFile(f.example, []byte("port: 8317\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const replicas = 4
	stores := make([]*Store, replicas)
	errs := make([]error, replicas)
	var wg sync.WaitGroup
	for i := range stores {
		stores[i] = f.open()
	}
	for i := range stores {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = stores[i].Bootstrap(ctx, f.example)
		}()
	}
	wg.Wait()
	ids := map[string]struct{}{}
	for i, store := range stores {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		cfg, err := config.LoadConfig(store.ConfigPath())
		if err != nil {
			t.Fatal(err)
		}
		if cfg.ServerID == "" {
			t.Fatal("a replica started without a server ID")
		}
		ids[cfg.ServerID] = struct{}{}
	}
	if len(ids) != 1 {
		t.Fatalf("replicas run under %d server IDs, want 1", len(ids))
	}
}

func TestStoreNeverSharesAPlaintextManagementSecret(t *testing.T) {
	f := newStoreFixture(t)
	ctx := testContext(t)
	const secret = "plain-secret-value"
	edited := configText(t, 9000) + "remote-management:\n  secret-key: " + secret + "\n"
	for name, persist := range map[string]func(*Store) error{
		"persist": func(s *Store) error { return s.PersistConfig(ctx) },
		"commit":  func(s *Store) error { return s.EditConfig(ctx, func() error { return nil }) },
	} {
		store := f.open()
		if err := store.Bootstrap(ctx, f.example); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(store.ConfigPath(), []byte(edited), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := persist(store); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		data, _, err := f.open().config.Read(ctx)
		if err != nil || strings.Contains(string(data), secret) || !strings.Contains(string(data), "9000") {
			t.Fatalf("%s: stored config leaks the secret or lost the edit (%v)", name, err)
		}
	}
}

func TestStoreOptionalConfigStartsWithoutOne(t *testing.T) {
	f := newStoreFixture(t)
	ctx := testContext(t)
	missing := filepath.Join(t.TempDir(), "missing.yaml")
	if err := f.open().Bootstrap(ctx, missing); err == nil {
		t.Fatal("started without a config template")
	}
	store := f.open()
	store.SetOptionalConfig(true)
	if err := store.Bootstrap(ctx, missing); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.config.Read(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an absent config was stored: %v", err)
	}
}

func TestStoreWritesCarryTheReplicaOrigin(t *testing.T) {
	f := newStoreFixture(t)
	ctx := testContext(t)
	first, second := f.open(), f.open()
	if first.ReplicaID() == "" || first.ReplicaID() == second.ReplicaID() {
		t.Fatalf("replica ids = %q and %q, want distinct and set", first.ReplicaID(), second.ReplicaID())
	}
	if err := first.Bootstrap(ctx, f.example); err != nil {
		t.Fatal(err)
	}
	auth := testAuth("origin.json", map[string]any{"type": "test", "access_token": "tok"})
	if _, err := first.Save(ctx, auth); err != nil {
		t.Fatal(err)
	}

	cfgEntry, err := first.config.kv.Get(ctx, configID)
	if err != nil || cfgEntry.Origin != first.ReplicaID() {
		t.Fatalf("config entry = %+v, %v", cfgEntry, err)
	}
	authEntry, err := first.auth.kv.Get(ctx, "origin.json")
	if err != nil || authEntry.Origin != first.ReplicaID() || authEntry.Base != 0 {
		t.Fatalf("auth entry = %+v, %v", authEntry, err)
	}
	// The payload is the file, untouched by the wrapping.
	if got := string(authEntry.Value); got != readFile(t, filepath.Join(first.AuthDir(), "origin.json")) {
		t.Fatalf("stored payload = %q", got)
	}
}

func TestStoreEditConfigReportsConflictAndAdoptsWinner(t *testing.T) {
	f := newStoreFixture(t)
	ctx := testContext(t)
	winner, loser := f.open(), f.open()
	for _, s := range []*Store{winner, loser} {
		if err := s.Bootstrap(ctx, f.example); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(winner.ConfigPath(), []byte(configText(t, 9000)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := winner.EditConfig(ctx, func() error { return nil }); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(loser.ConfigPath(), []byte(configText(t, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	err := loser.EditConfig(ctx, func() error { return nil })
	if !errors.Is(err, ErrConflict) || !errors.Is(err, coreauth.ErrStoreConflict) {
		t.Fatalf("stale commit = %v, want conflict", err)
	}
	if got := readFile(t, loser.ConfigPath()); string(got) != configText(t, 9000) {
		t.Fatalf("spool after conflict = %q, want the winning config", got)
	}

	// The next edit builds on the adopted config and lands.
	if err := os.WriteFile(loser.ConfigPath(), []byte(configText(t, 2)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := loser.EditConfig(ctx, func() error { return nil }); err != nil {
		t.Fatalf("retry after adopting = %v", err)
	}
	if data, _, err := f.open().config.Read(ctx); err != nil || string(data) != configText(t, 2) {
		t.Fatalf("stored config = %q, %v", data, err)
	}
}

func TestStoreUndoesAConfigEditThatWasNotStored(t *testing.T) {
	f := newStoreFixture(t)
	ctx := testContext(t)
	store := f.open()
	if err := store.Bootstrap(ctx, f.example); err != nil {
		t.Fatal(err)
	}
	before := readFile(t, store.ConfigPath())
	flaky := &flakyKeyValue{KeyValue: store.config.kv.kv}
	flaky.failures.Store(1)
	store.config.kv.kv = flaky
	edit := func() error { return os.WriteFile(store.ConfigPath(), []byte(configText(t, 9000)), 0o600) }
	if err := store.EditConfig(ctx, edit); err == nil || errors.Is(err, ErrConflict) {
		t.Fatalf("edit during an outage = %v, want a failure", err)
	}
	if got := readFile(t, store.ConfigPath()); got != before {
		t.Fatalf("the edit stayed in effect on this replica: %q", got)
	}
	if err := store.EditConfig(ctx, edit); err != nil {
		t.Fatal(err)
	}
	if data, _, err := f.open().config.Read(ctx); err != nil || string(data) != configText(t, 9000) {
		t.Fatalf("stored config = %q, %v", data, err)
	}
}
