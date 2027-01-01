package management

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// committingStore is a shared token store whose config commit result is scripted.
type committingStore struct {
	memoryAuthStore
	commitErr error
	// persistErr is what storing an uploaded credential answers.
	persistErr error
	commits    int
}

func (s *committingStore) EditConfig(_ context.Context, write func() error) error {
	if err := write(); err != nil {
		return err
	}
	s.commits++
	return s.commitErr
}

func newCommitHandler(t *testing.T, store coreauth.Store) (*Handler, *gin.Engine) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("config-version: 8\nserver: {port: 8317}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{cfg: cfg, configFilePath: path, tokenStore: store}
	router := gin.New()
	router.PUT("/debug", h.PutDebug)
	router.PUT("/config.yaml", h.PutConfigYAML)
	return h, router
}

func putJSON(router *gin.Engine, url, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, url, strings.NewReader(body)))
	return rec
}

func TestConfigWriteAnswers409OnSharedStoreConflict(t *testing.T) {
	conflict := fmt.Errorf("commit: %w", coreauth.ErrStoreConflict)
	store := &committingStore{commitErr: conflict}
	_, router := newCommitHandler(t, store)

	if rec := putJSON(router, "/debug", `{"value":true}`); rec.Code != http.StatusConflict {
		t.Fatalf("scalar edit status = %d, want 409, body=%s", rec.Code, rec.Body.String())
	}
	if rec := putJSON(router, "/config.yaml", "port: 8317\n"); rec.Code != http.StatusConflict {
		t.Fatalf("yaml put status = %d, want 409, body=%s", rec.Code, rec.Body.String())
	}
	if store.commits != 2 {
		t.Fatalf("commits = %d, want 2", store.commits)
	}
}

func TestConfigWriteSucceedsWhenSharedStoreCommits(t *testing.T) {
	store := &committingStore{}
	_, router := newCommitHandler(t, store)
	if rec := putJSON(router, "/debug", `{"value":true}`); rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body=%s", rec.Code, rec.Body.String())
	}
	if store.commits != 1 {
		t.Fatalf("commits = %d, want 1", store.commits)
	}
}

func TestConfigWriteReportsOtherCommitFailuresAs500(t *testing.T) {
	_, router := newCommitHandler(t, &committingStore{commitErr: errors.New("bucket unavailable")})
	if rec := putJSON(router, "/debug", `{"value":true}`); rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500, body=%s", rec.Code, rec.Body.String())
	}
}

func TestConfigWriteIgnoresStoresThatAreNotShared(t *testing.T) {
	_, router := newCommitHandler(t, &memoryAuthStore{})
	if rec := putJSON(router, "/debug", `{"value":true}`); rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body=%s", rec.Code, rec.Body.String())
	}
}

// An edit made before this replica reloaded a synced config must not undo it.
func TestConfigWriteDoesNotRevertASyncedConfig(t *testing.T) {
	h, router := newCommitHandler(t, &committingStore{})
	synced := "config-version: 8\nserver: {port: 9999}\n"
	if err := os.WriteFile(h.configFilePath, []byte(synced), 0o600); err != nil {
		t.Fatal(err)
	}
	if rec := putJSON(router, "/debug", `{"value":true}`); rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409, body=%s", rec.Code, rec.Body.String())
	}
	if data, err := os.ReadFile(h.configFilePath); err != nil || !strings.Contains(string(data), "9999") {
		t.Fatalf("the synced config was reverted: %q, %v", data, err)
	}
	// The refused edit is gone and the next one builds on the synced config.
	if h.cfg.Debug || h.cfg.Port != 9999 {
		t.Fatalf("in-memory config = debug %v, port %d", h.cfg.Debug, h.cfg.Port)
	}
	for range 2 {
		if rec := putJSON(router, "/debug", `{"value":true}`); rec.Code != http.StatusOK {
			t.Fatalf("retry status = %d, want 200, body=%s", rec.Code, rec.Body.String())
		}
	}
}

func TestPluginChangesReportASharedStoreConflict(t *testing.T) {
	store := &committingStore{commitErr: fmt.Errorf("commit: %w", coreauth.ErrStoreConflict)}
	h, router := newCommitHandler(t, store)
	pluginsDir := t.TempDir()
	body := "config-version: 8\nserver: {port: 8317}\nplugins: {dir: " + pluginsDir + ", configs: {demo: {enabled: true}}}\n"
	if err := os.WriteFile(h.configFilePath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadConfig(h.configFilePath)
	if err != nil {
		t.Fatal(err)
	}
	h.cfg = cfg
	router.PUT("/plugins/:id/enabled", h.PatchPluginEnabled)
	router.PUT("/plugins/:id/delete", h.DeletePlugin)
	if rec := putJSON(router, "/plugins/demo/enabled", `{"enabled":false}`); rec.Code != http.StatusConflict {
		t.Fatalf("enable status = %d, want 409, body=%s", rec.Code, rec.Body.String())
	}
	if rec := putJSON(router, "/plugins/demo/delete", ""); rec.Code != http.StatusConflict {
		t.Fatalf("delete status = %d, want 409, body=%s", rec.Code, rec.Body.String())
	}
	if store.commits != 2 {
		t.Fatalf("commits = %d, want 2", store.commits)
	}
}

func (s *committingStore) PersistAuthFiles(context.Context, string, ...string) error {
	return s.persistErr
}

func TestUploadReportsACredentialThatWasNotShared(t *testing.T) {
	store := &committingStore{persistErr: errors.New("bucket unavailable")}
	h, router := newCommitHandler(t, store)
	h.cfg.AuthDir = t.TempDir()
	h.authManager = coreauth.NewManager(nil, nil, nil)
	router.PUT("/auth-files", h.UploadAuthFile)
	body := `{"type":"xai","email":"someone@example.com","access_token":"at","refresh_token":"rt"}`
	if rec := putJSON(router, "/auth-files?name=someone.json", body); rec.Code < 500 {
		t.Fatalf("status = %d, want the failure reported, body=%s", rec.Code, rec.Body.String())
	}
	store.persistErr = nil
	if rec := putJSON(router, "/auth-files?name=someone.json", body); rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body=%s", rec.Code, rec.Body.String())
	}
}

// The file names a directory of its own, which a shared store does not use.
func TestConfigWritesKeepTheAuthDirOfASharedStore(t *testing.T) {
	const yaml = "config-version: 8\nserver: {port: 8318}\noauth: {auth-dir: /elsewhere}\n"
	for name, tc := range map[string]struct {
		store     coreauth.Store
		url, body string
		kept      bool
	}{
		"failed edit":       {&committingStore{commitErr: errors.New("bucket unavailable")}, "/debug", `{"value":true}`, true},
		"uploaded file":     {&committingStore{}, "/config.yaml", yaml, true},
		"uploaded v8 file":  {&committingStore{}, "/v8/config.yaml", yaml, true},
		"store of this one": {&memoryAuthStore{}, "/config.yaml", yaml, false},
	} {
		t.Run(name, func(t *testing.T) {
			h, router := newCommitHandler(t, tc.store)
			router.PUT("/v8/config.yaml", h.ConfigV8)
			h.cfg.AuthDir = "/spool/auths"
			rec := putJSON(router, tc.url, tc.body)
			if got := h.cfg.AuthDir; (got == "/spool/auths") != tc.kept {
				t.Fatalf("auth dir = %s after status %d %s, want the one of the store: %v", got, rec.Code, rec.Body.String(), tc.kept)
			}
			if tc.url != "/debug" && h.cfg.Port != 8318 {
				t.Fatalf("the config was not replaced: status %d %s", rec.Code, rec.Body.String())
			}
		})
	}
}

type countingUploadStore struct {
	committingStore
	persisted int
}

func (s *countingUploadStore) PersistAuthFiles(context.Context, string, ...string) error {
	s.persisted++
	return s.persistErr
}

func TestV8UploadIsPersistedOnce(t *testing.T) {
	store := &countingUploadStore{}
	h := &Handler{tokenStore: store, authManager: coreauth.NewManager(nil, nil, nil)}
	if err := h.reconcileV8UploadedAuths(context.Background(), filepath.Join(t.TempDir(), "a.json"), nil); err != nil || store.persisted != 1 {
		t.Fatalf("upload = %v after %d writes, want one", err, store.persisted)
	}
	store.persistErr = errors.New("bucket unavailable")
	if err := h.reconcileV8UploadedAuths(context.Background(), filepath.Join(t.TempDir(), "a.json"), nil); err == nil {
		t.Fatal("an upload that is not shared was not reported")
	}
}
