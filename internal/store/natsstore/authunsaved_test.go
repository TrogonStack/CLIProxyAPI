package natsstore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func tokens(id, generation string, extra ...string) *cliproxyauth.Auth {
	metadata := map[string]any{"type": "test", "access_token": "at-" + generation, "refresh_token": "rt-" + generation}
	for i := 0; i+1 < len(extra); i += 2 {
		metadata[extra[i]] = extra[i+1]
	}
	return testAuth(id, metadata)
}

func refreshed(ctx context.Context, from *cliproxyauth.Auth) context.Context {
	return cliproxyauth.WithRefreshedFrom(ctx, from)
}

// unreachable makes the next writes of a store fail as if the bucket were gone.
func unreachable(t *testing.T, kv *KV, writes int32) (*AuthStore, *flakyKeyValue) {
	t.Helper()
	flaky := &flakyKeyValue{KeyValue: kv.kv}
	flaky.failures.Store(0)
	store, err := NewAuthStore(NewKV(kv.bucket, flaky), filepath.Join(t.TempDir(), "auths"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Snapshot(testContext(t)); err != nil {
		t.Fatal(err)
	}
	flaky.failures.Store(writes)
	return store, flaky
}

func TestAuthStoreRefreshDoesNotReplaceAnUpload(t *testing.T) {
	for name, caughtUp := range map[string]bool{"conflict": false, "change already applied": true} {
		t.Run(name, func(t *testing.T) {
			stores, kv := newAuthStores(t, 2)
			a, b := stores[0], stores[1]
			ctx := testContext(t)
			const id = "uploaded.json"
			if _, err := a.Save(ctx, tokens(id, "1")); err != nil {
				t.Fatal(err)
			}
			if _, err := b.Snapshot(ctx); err != nil {
				t.Fatal(err)
			}
			// While b refreshes generation 1, the operator uploads another sign-in.
			if _, err := a.Save(cliproxyauth.WithCredentialReplacement(ctx), tokens(id, "upload")); err != nil {
				t.Fatal(err)
			}
			if caughtUp {
				entry, err := kv.Get(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				if err := b.applyChange(Change{Entry: entry}); err != nil {
					t.Fatal(err)
				}
			}
			result := tokens(id, "2")
			if _, err := b.Save(refreshed(ctx, tokens(id, "1")), result); err != nil {
				t.Fatal(err)
			}
			if got := storedMetadata(t, kv, id)["refresh_token"]; got != "rt-upload" {
				t.Fatalf("stored grant = %v, want the upload", got)
			}
			if got := result.Metadata["refresh_token"]; got != "rt-upload" {
				t.Fatalf("the replica goes on with %v, want the upload", got)
			}
			// A routine save still holding the given up tokens changes nothing either.
			if _, err := b.Save(ctx, tokens(id, "2", "note", "routine")); err != nil {
				t.Fatal(err)
			}
			if got := storedMetadata(t, kv, id)["refresh_token"]; got != "rt-upload" {
				t.Fatalf("stored grant after a routine save = %v, want the upload", got)
			}
		})
	}
}

func TestAuthStoreDeletionSurvivesARefreshInFlight(t *testing.T) {
	stores, kv := newAuthStores(t, 2)
	a, b := stores[0], stores[1]
	ctx := testContext(t)
	const id = "deleted.json"
	if _, err := a.Save(ctx, tokens(id, "1")); err != nil {
		t.Fatal(err)
	}
	if err := b.Delete(ctx, id); err != nil {
		t.Fatal(err)
	}
	// a has not heard of the deletion when its refresh finishes.
	if _, err := a.Save(refreshed(ctx, tokens(id, "1")), tokens(id, "2")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(a.AuthDir(), id)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the file of the deleted credential is still there (%v)", err)
	}
	// The file watcher may have read the file before it was removed.
	if err := a.PutFile(ctx, id, []byte(`{"type":"test","access_token":"at-2","refresh_token":"rt-2"}`)); !errors.Is(err, ErrConflict) {
		t.Fatalf("writing back the deleted credential = %v, want a conflict", err)
	}
	if _, err := kv.Get(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the credential came back: %v", err)
	}
	if err := a.PutFile(cliproxyauth.WithCredentialReplacement(ctx), id, []byte(`{"type":"test","access_token":"at-3"}`)); err != nil {
		t.Fatalf("a new upload was refused: %v", err)
	}
}

func TestAuthStoreListingDoesNotHideAChange(t *testing.T) {
	stores, kv := newAuthStores(t, 2)
	a, b := stores[0], stores[1]
	ctx := testContext(t)
	const id = "listed.json"
	if _, err := a.Save(ctx, tokens(id, "1")); err != nil {
		t.Fatal(err)
	}
	first, err := kv.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.applyChange(Change{Entry: first}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Save(refreshed(ctx, tokens(id, "1")), tokens(id, "2")); err != nil {
		t.Fatal(err)
	}
	if _, err := b.List(ctx); err != nil {
		t.Fatal(err)
	}
	second, err := kv.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.applyChange(Change{Entry: second}); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, filepath.Join(b.AuthDir(), id)); got != string(second.Value) {
		t.Fatalf("spool after a listing = %s, want the rotated credential", got)
	}
}

func TestAuthStoreKeepsCredentialsAnOutageHeldBack(t *testing.T) {
	stores, kv := newAuthStores(t, 1)
	ctx := testContext(t)
	const id = "outage.json"
	if _, err := stores[0].Save(ctx, tokens(id, "1", "note", "first")); err != nil {
		t.Fatal(err)
	}
	store, flaky := unreachable(t, kv, 1)
	if _, err := store.Save(refreshed(ctx, tokens(id, "1")), tokens(id, "2", "note", "first")); err == nil {
		t.Fatal("the failed save was not reported")
	}
	// Another replica changes something else in the meantime.
	if _, err := stores[0].Save(ctx, tokens(id, "1", "note", "second")); err != nil {
		t.Fatal(err)
	}
	flaky.failures.Store(1)
	if store.storeUnsaved(ctx) {
		t.Fatal("the credential counts as stored while the bucket is unreachable")
	}
	if !store.storeUnsaved(ctx) {
		t.Fatal("the credential is still held back")
	}
	if got := storedMetadata(t, kv, id); got["refresh_token"] != "rt-2" || got["note"] != "second" {
		t.Fatalf("stored = %v, want the rotated tokens and the other replica's change", got)
	}
}

func TestAuthStoreRefreshesAgainBeforeTheFirstResultIsStored(t *testing.T) {
	stores, kv := newAuthStores(t, 1)
	ctx := testContext(t)
	const id = "twice.json"
	if _, err := stores[0].Save(ctx, tokens(id, "1")); err != nil {
		t.Fatal(err)
	}
	store, _ := unreachable(t, kv, 1)
	if _, err := store.Save(refreshed(ctx, tokens(id, "1")), tokens(id, "2")); err == nil {
		t.Fatal("the failed save was not reported")
	}
	if _, err := store.Save(refreshed(ctx, tokens(id, "2")), tokens(id, "3")); err != nil {
		t.Fatal(err)
	}
	if got := storedMetadata(t, kv, id)["refresh_token"]; got != "rt-3" {
		t.Fatalf("stored grant = %v, want the latest", got)
	}
	if !store.storeUnsaved(ctx) || storedMetadata(t, kv, id)["refresh_token"] != "rt-3" {
		t.Fatal("the held back credential replaced a newer one")
	}
}

func TestAuthStoreHeldBackTokensGiveWayToAnUploadAndADeletion(t *testing.T) {
	ctx := testContext(t)
	for name, tc := range map[string]struct {
		meanwhile func(*AuthStore, string) error
		want      any
	}{
		"upload": {func(s *AuthStore, id string) error {
			_, err := s.Save(cliproxyauth.WithCredentialReplacement(ctx), tokens(id, "upload"))
			return err
		}, "rt-upload"},
		"deletion": {func(s *AuthStore, id string) error { return s.Delete(ctx, id) }, nil},
	} {
		t.Run(name, func(t *testing.T) {
			stores, kv := newAuthStores(t, 1)
			const id = "held.json"
			if _, err := stores[0].Save(ctx, tokens(id, "1")); err != nil {
				t.Fatal(err)
			}
			store, _ := unreachable(t, kv, 1)
			if _, err := store.Save(refreshed(ctx, tokens(id, "1")), tokens(id, "2")); err == nil {
				t.Fatal("the failed save was not reported")
			}
			if err := tc.meanwhile(stores[0], id); err != nil {
				t.Fatal(err)
			}
			if !store.storeUnsaved(ctx) {
				t.Fatal("the credential is still held back")
			}
			if tc.want == nil {
				if _, err := kv.Get(ctx, id); !errors.Is(err, ErrNotFound) {
					t.Fatalf("the deleted credential came back: %v", err)
				}
				return
			}
			if got := storedMetadata(t, kv, id)["refresh_token"]; got != tc.want {
				t.Fatalf("stored grant = %v, want %v", got, tc.want)
			}
		})
	}
}
