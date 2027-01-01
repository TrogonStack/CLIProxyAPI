package natsstore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/store/natsstore/natstest"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func mustSave(t *testing.T, store *AuthStore, auth *cliproxyauth.Auth, replacement bool) {
	t.Helper()
	ctx := testContext(t)
	if replacement {
		ctx = cliproxyauth.WithCredentialReplacement(ctx)
	}
	if _, err := store.Save(ctx, auth); err != nil {
		t.Fatal(err)
	}
}

func TestHeldSignInSurvivesARefreshOfTheOldTokens(t *testing.T) {
	stores, kv := newAuthStores(t, 1)
	ctx := testContext(t)
	const id = "signin.json"
	mustSave(t, stores[0], tokens(id, "1"), false)
	store, _ := unreachable(t, kv, 2)
	if _, err := store.Save(cliproxyauth.WithCredentialReplacement(ctx), tokens(id, "signin")); err == nil {
		t.Fatal("the failed save was not reported")
	}
	// A refresh of the old tokens was running and ends while the sign-in is held.
	result := tokens(id, "2")
	if _, err := store.Save(refreshed(ctx, tokens(id, "1")), result); err == nil {
		t.Fatal("the sign-in is not stored yet, which was not reported")
	}
	if got := result.Metadata["refresh_token"]; got != "rt-signin" {
		t.Fatalf("the replica goes on with %v, want the sign-in", got)
	}
	if !store.storeAllHeld(ctx) {
		t.Fatal("the sign-in is still held back")
	}
	if got := storedMetadata(t, kv, id)["refresh_token"]; got != "rt-signin" {
		t.Fatalf("stored grant = %v, want the sign-in", got)
	}
}

// A codex refresh does not say which tokens it started from.
func TestHeldRefreshSurvivesAnUnrelatedWrite(t *testing.T) {
	stores, kv := newAuthStores(t, 1)
	ctx := testContext(t)
	const id = "unrelated.json"
	mustSave(t, stores[0], tokens(id, "1"), false)
	store, _ := unreachable(t, kv, 1)
	if _, err := store.Save(ctx, tokens(id, "2")); err == nil {
		t.Fatal("the failed save was not reported")
	}
	mustSave(t, stores[0], tokens(id, "1", "note", "other"), false)
	if !store.storeAllHeld(ctx) {
		t.Fatal("the credential is still held back")
	}
	if got := storedMetadata(t, kv, id); got["refresh_token"] != "rt-2" || got["note"] != "other" {
		t.Fatalf("stored = %v, want the rotated tokens and the note", got)
	}
}

func TestHeldChangeKeepsNestedGrantsRotatedElsewhere(t *testing.T) {
	stores, kv := newAuthStores(t, 1)
	ctx := testContext(t)
	const id = "nested.json"
	nested := func(generation string) *cliproxyauth.Auth {
		auth := tokens(id, "1", "email", "a@example.com")
		auth.Metadata["siwc"] = map[string]any{"access_token": "sa-" + generation, "refresh_token": "sr-" + generation}
		return auth
	}
	mustSave(t, stores[0], nested("1"), false)
	store, _ := unreachable(t, kv, 1)
	disabled := nested("1")
	disabled.Disabled = true
	if _, err := store.Save(ctx, disabled); err == nil {
		t.Fatal("the failed save was not reported")
	}
	mustSave(t, stores[0], nested("2"), false)
	if !store.storeAllHeld(ctx) {
		t.Fatal("the credential is still held back")
	}
	got := storedMetadata(t, kv, id)
	if siwc, _ := got["siwc"].(map[string]any); siwc["refresh_token"] != "sr-2" {
		t.Fatalf("nested grant = %v, want the rotated one", got["siwc"])
	}
	if got["disabled"] != true {
		t.Fatal("disabling the credential during the outage was lost")
	}
}

func TestPutFileAcceptsNewCredentialsUnderADeletedName(t *testing.T) {
	stores, kv := newAuthStores(t, 1)
	ctx := testContext(t)
	const id = "again.json"
	mustSave(t, stores[0], tokens(id, "1"), false)
	if err := stores[0].Delete(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := stores[0].PutFile(ctx, id, []byte(`{"type":"test","disabled":false,"access_token":"at-1","refresh_token":"rt-1"}`)); !errors.Is(err, ErrConflict) {
		t.Fatalf("writing back the deleted credential = %v, want a conflict", err)
	}
	if err := stores[0].PutFile(ctx, id, []byte(`{"type":"test","access_token":"at-new","refresh_token":"rt-new"}`)); err != nil {
		t.Fatalf("a new credential was refused: %v", err)
	}
	if got := storedMetadata(t, kv, id)["refresh_token"]; got != "rt-new" {
		t.Fatalf("stored grant = %v", got)
	}
}

func TestHeldUploadGivesWayToALaterOne(t *testing.T) {
	ctx := testContext(t)
	for name, deleted := range map[string]bool{"uploaded": false, "deleted": true} {
		t.Run(name, func(t *testing.T) {
			stores, kv := newAuthStores(t, 1)
			const id = "upload.json"
			mustSave(t, stores[0], tokens(id, "1"), false)
			store, _ := unreachable(t, kv, 1)
			if _, err := store.Save(cliproxyauth.WithCredentialReplacement(ctx), tokens(id, "early")); err == nil {
				t.Fatal("the failed save was not reported")
			}
			if deleted {
				if err := stores[0].Delete(ctx, id); err != nil {
					t.Fatal(err)
				}
			} else {
				mustSave(t, stores[0], tokens(id, "late"), true)
			}
			if !store.storeAllHeld(ctx) {
				t.Fatal("the upload is still held back")
			}
			if deleted {
				if _, err := kv.Get(ctx, id); !errors.Is(err, ErrNotFound) {
					t.Fatalf("the deleted credential came back: %v", err)
				}
				return
			}
			if got := storedMetadata(t, kv, id)["refresh_token"]; got != "rt-late" {
				t.Fatalf("stored grant = %v, want the later upload", got)
			}
		})
	}
}

func TestDroppedRefreshTakesTheUploadedAccountAsAWhole(t *testing.T) {
	stores, kv := newAuthStores(t, 2)
	ctx := testContext(t)
	const id = "account.json"
	mustSave(t, stores[0], tokens(id, "1", "email", "old@example.com", "project_id", "old"), false)
	if _, err := stores[1].Snapshot(ctx); err != nil {
		t.Fatal(err)
	}
	mustSave(t, stores[0], tokens(id, "upload", "email", "new@example.com"), true)
	result := tokens(id, "2", "email", "old@example.com", "project_id", "old")
	if _, err := stores[1].Save(refreshed(ctx, tokens(id, "1")), result); err != nil {
		t.Fatal(err)
	}
	for where, got := range map[string]map[string]any{"stored": storedMetadata(t, kv, id), "in memory": result.Metadata} {
		if got["refresh_token"] != "rt-upload" || got["email"] != "new@example.com" || got["project_id"] != nil {
			t.Fatalf("%s = %v, want the uploaded account alone", where, got)
		}
	}
}

func TestBusyCredentialDoesNotHoldUpTheOthers(t *testing.T) {
	stores, kv := newAuthStores(t, 2)
	a, b := stores[0], stores[1]
	mustSave(t, a, tokens("busy.json", "1"), false)
	entry, err := kv.Get(testContext(t), "busy.json")
	if err != nil {
		t.Fatal(err)
	}
	busy := b.entry("busy.json")
	busy.mu.Lock()
	done := make(chan error, 1)
	go func() {
		b.applyEvent(Event{Change: &Change{Entry: entry}})
		_, err := b.Save(testContext(t), tokens("other.json", "1"))
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Error("one busy credential holds up everything")
	}
	busy.mu.Unlock()
	waitFor(t, "the held up change", func() bool { return !fileMissing(filepath.Join(b.AuthDir(), "busy.json")) })
}

func TestFileEditedDuringAnOutageIsStored(t *testing.T) {
	stores, kv := newAuthStores(t, 1)
	ctx := testContext(t)
	const id = "edited.json"
	mustSave(t, stores[0], tokens(id, "1"), false)
	store, _ := unreachable(t, kv, 2)
	if _, err := store.Save(refreshed(ctx, tokens(id, "1")), tokens(id, "2")); err == nil {
		t.Fatal("the failed save was not reported")
	}
	edit := []byte(`{"type":"test","access_token":"at-hand","refresh_token":"rt-hand"}`)
	path := filepath.Join(store.AuthDir(), id)
	if err := os.WriteFile(path, edit, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.PutFile(ctx, id, edit); err == nil {
		t.Fatal("the failed write was not reported")
	}
	if !store.storeAllHeld(ctx) {
		t.Fatal("the edit is still held back")
	}
	if got := storedMetadata(t, kv, id)["refresh_token"]; got != "rt-hand" {
		t.Fatalf("stored grant = %v, want the edit", got)
	}
	if got := readFile(t, path); got != string(edit) {
		t.Fatalf("file = %s, want the edit", got)
	}
}

func TestConfigEditThatLandedUnnoticedIsAdopted(t *testing.T) {
	f := newStoreFixture(t)
	ctx := testContext(t)
	store := f.open()
	if err := store.Bootstrap(ctx, f.example); err != nil {
		t.Fatal(err)
	}
	flaky := &flakyKeyValue{KeyValue: store.config.kv.kv, land: true}
	flaky.failures.Store(1)
	store.config.kv.kv = flaky
	if err := store.EditConfig(ctx, func() error {
		return os.WriteFile(store.ConfigPath(), []byte(configText(t, 9000)), 0o600)
	}); err == nil {
		t.Fatal("the lost confirmation was not reported")
	}
	store.StartSync(ctx)
	waitFor(t, "the stored config to reach the file", func() bool { return fileEquals(store.ConfigPath(), configText(t, 9000)) })
}

// Following receipts can lead to a grant another replica is exchanging at this moment.
func TestReadingAGrantInExchangeWaitsForItsReceipt(t *testing.T) {
	_, _, journals := openRefreshJournals(t, 2)
	a, b := journals[0], journals[1]
	b.pendingGrace = time.Minute
	ctx := testContext(t)
	key := grantKey("c")
	if claimed, err := a.RefreshClaim(ctx, key); err != nil || !claimed {
		t.Fatalf("claim = %v, %v", claimed, err)
	}
	completed := make(chan error, 1)
	go func() {
		time.Sleep(500 * time.Millisecond)
		completed <- a.RefreshComplete(ctx, key, []byte(`{"value":{}}`))
	}()
	if receipt, err := b.RefreshRead(ctx, key); err != nil || string(receipt) != `{"value":{}}` {
		t.Fatalf("receipt during the exchange = %q, %v; want it to be awaited", receipt, err)
	}
	if err := <-completed; err != nil {
		t.Fatal(err)
	}

	key = grantKey("d")
	if claimed, err := a.RefreshClaim(ctx, key); err != nil || !claimed {
		t.Fatalf("claim = %v, %v", claimed, err)
	}
	b.inProgressWait = 0
	if _, err := b.RefreshRead(ctx, key); !codex.IsRefreshPreSendError(err) {
		t.Fatalf("read of a slow exchange = %v, want a retryable failure", err)
	}
	b.pendingGrace = 0
	if receipt, err := b.RefreshRead(ctx, key); err != nil || string(receipt) != codex.PendingRefreshReceipt {
		t.Fatalf("read of an abandoned exchange = %q, %v", receipt, err)
	}
}

func TestOneRefusedFileDoesNotKeepTheOthersFromBeingStored(t *testing.T) {
	f := newStoreFixture(t)
	ctx := testContext(t)
	store := f.open()
	if err := store.Bootstrap(ctx, f.example); err != nil {
		t.Fatal(err)
	}
	mustSave(t, store.auth, tokens("stale.json", "1"), false)
	mustSave(t, store.auth, tokens("stale.json", "2"), false)
	stale, fresh := filepath.Join(store.AuthDir(), "stale.json"), filepath.Join(store.AuthDir(), "fresh.json")
	if err := os.WriteFile(stale, []byte(`{"type":"test","access_token":"at-1","refresh_token":"rt-1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fresh, []byte(`{"type":"test","access_token":"at-9"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.PersistAuthFiles(ctx, "", stale, fresh); !errors.Is(err, ErrConflict) {
		t.Fatalf("persist = %v, want the stale file to be reported", err)
	}
	if _, err := store.auth.kv.Get(ctx, "fresh.json"); err != nil {
		t.Fatalf("the other file was not stored: %v", err)
	}
}

func TestFailedDeleteKeepsTheCredential(t *testing.T) {
	stores, kv := newAuthStores(t, 1)
	ctx := testContext(t)
	const id = "kept.json"
	mustSave(t, stores[0], tokens(id, "1"), false)
	store, _ := unreachable(t, kv, 1)
	// The management API removes the file before it tells the store.
	path := filepath.Join(store.AuthDir(), id)
	if err := store.Delete(ctx, id); err == nil {
		t.Fatal("the failed delete was not reported")
	}
	if fileMissing(path) {
		t.Fatal("the credential is gone on this replica only")
	}
	// The watcher reports the file it saw missing before it was put back.
	if err := store.PersistFile(ctx, id); err != nil {
		t.Fatal(err)
	}
	if got := storedMetadata(t, kv, id)["refresh_token"]; got != "rt-1" {
		t.Fatalf("stored grant = %v", got)
	}
	if err := store.Delete(ctx, id); err != nil || !fileMissing(path) {
		t.Fatalf("delete after the outage = %v", err)
	}
}

// Names that cannot be resolved and servers that do not answer must not hold up callers.
func TestReconnectingDoesNotHoldUpCallers(t *testing.T) {
	srv := natstest.Start(t)
	nc, err := connect(t, map[string]string{EnvURL: srv.URL}, 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if nc.Opts.Timeout > dialTimeout || !nc.Opts.SkipHostLookup {
		t.Fatalf("an attempt may take %v, lookups unbounded %v", nc.Opts.Timeout, !nc.Opts.SkipHostLookup)
	}
}

// Reads fail too while get is set, and with land the next create is stored unnoticed.
type brokenKeyValue struct {
	jetstream.KeyValue
	get, land bool
}

func (b *brokenKeyValue) Get(ctx context.Context, key string) (jetstream.KeyValueEntry, error) {
	if b.get {
		return nil, context.DeadlineExceeded
	}
	return b.KeyValue.Get(ctx, key)
}

func (b *brokenKeyValue) Create(ctx context.Context, key string, value []byte, opts ...jetstream.KVCreateOpt) (uint64, error) {
	revision, err := b.KeyValue.Create(ctx, key, value, opts...)
	if b.land {
		b.land = false
		return 0, context.DeadlineExceeded
	}
	return revision, err
}

func TestAnEarlierFileNeverReplacesARotation(t *testing.T) {
	// The bucket stays away for the file as well, or is back by then.
	for name, writes := range map[string]int32{"still away": 2, "back": 1} {
		t.Run(name, func(t *testing.T) {
			stores, kv := newAuthStores(t, 1)
			ctx := testContext(t)
			const id = "late.json"
			mustSave(t, stores[0], tokens(id, "1"), false)
			entry, err := kv.Get(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			store, _ := unreachable(t, kv, writes)
			if _, err := store.Save(refreshed(ctx, tokens(id, "1")), tokens(id, "2")); err == nil {
				t.Fatal("the failed save was not reported")
			}
			if err := store.PutFile(ctx, id, entry.Value); !errors.Is(err, ErrConflict) {
				t.Fatalf("earlier file = %v, want a conflict", err)
			}
			waitFor(t, "the rotation to be stored", func() bool { return store.storeAllHeld(ctx) })
			if got := storedMetadata(t, kv, id)["refresh_token"]; got != "rt-2" {
				t.Fatalf("stored grant = %v, want the rotated one", got)
			}
		})
	}
}

func TestPersistingReadsTheFileAsItIsNow(t *testing.T) {
	stores, kv := newAuthStores(t, 2)
	a, b := stores[0], stores[1]
	ctx := testContext(t)
	const id = "now.json"
	mustSave(t, a, tokens(id, "1"), false)
	if _, err := b.Snapshot(ctx); err != nil {
		t.Fatal(err)
	}
	off := tokens(id, "1")
	off.Disabled = true
	mustSave(t, b, off, false)
	entry, err := kv.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	// The change arrives after the watcher noticed the earlier file.
	e := a.entry(id)
	e.mu.Lock()
	persisted := make(chan error, 1)
	go func() { persisted <- a.PersistFile(ctx, id) }()
	time.Sleep(50 * time.Millisecond)
	if err := writeSpoolFile(filepath.Join(a.AuthDir(), id), entry.Value); err != nil {
		t.Fatal(err)
	}
	e.noteStored(entry.Revision, entry.Value)
	e.mu.Unlock()
	if err := <-persisted; err != nil {
		t.Fatal(err)
	}
	if got := storedMetadata(t, kv, id)["disabled"]; got != true {
		t.Fatal("the other replica's change was undone")
	}
	// A file being written is empty for a moment.
	if err := os.WriteFile(filepath.Join(a.AuthDir(), id), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.PersistFile(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := kv.Get(ctx, id); err != nil {
		t.Fatalf("an empty file deleted the credential: %v", err)
	}
}

func TestFailedDeleteKeepsAHeldRotation(t *testing.T) {
	stores, kv := newAuthStores(t, 1)
	ctx := testContext(t)
	const id = "both.json"
	mustSave(t, stores[0], tokens(id, "1"), false)
	store, _ := unreachable(t, kv, 2)
	if _, err := store.Save(refreshed(ctx, tokens(id, "1")), tokens(id, "2")); err == nil {
		t.Fatal("the failed save was not reported")
	}
	if err := store.Delete(ctx, id); err == nil {
		t.Fatal("the failed delete was not reported")
	}
	if !store.storeAllHeld(ctx) {
		t.Fatal("the credential is still held back")
	}
	if got := storedMetadata(t, kv, id)["refresh_token"]; got != "rt-2" {
		t.Fatalf("stored grant = %v, want the rotated one", got)
	}
}

func TestSecondRotationFollowsOneThatLandedUnnoticed(t *testing.T) {
	stores, kv := newAuthStores(t, 1)
	ctx := testContext(t)
	const id = "second.json"
	mustSave(t, stores[0], tokens(id, "1"), false)
	store, flaky := unreachable(t, kv, 1)
	flaky.land = true
	if _, err := store.Save(refreshed(ctx, tokens(id, "1")), tokens(id, "2")); err == nil {
		t.Fatal("the lost confirmation was not reported")
	}
	reachable := store.kv
	store.kv = NewKV(kv.bucket, &brokenKeyValue{KeyValue: kv.kv, get: true})
	if _, err := store.Save(refreshed(ctx, tokens(id, "2")), tokens(id, "3")); err == nil {
		t.Fatal("the failed save was not reported")
	}
	store.kv = reachable
	if !store.storeAllHeld(ctx) {
		t.Fatal("the credential is still held back")
	}
	if got := storedMetadata(t, kv, id)["refresh_token"]; got != "rt-3" {
		t.Fatalf("stored grant = %v, want the last one", got)
	}
}

func TestHeldUploadOfAnotherAccountWinsOverARefreshOfTheOldOne(t *testing.T) {
	stores, kv := newAuthStores(t, 1)
	ctx := testContext(t)
	const id = "other.json"
	mustSave(t, stores[0], tokens(id, "1", "email", "old@example.com"), false)
	store, _ := unreachable(t, kv, 1)
	if _, err := store.Save(cliproxyauth.WithCredentialReplacement(ctx), tokens(id, "upload", "email", "new@example.com")); err == nil {
		t.Fatal("the failed save was not reported")
	}
	mustSave(t, stores[0], tokens(id, "2", "email", "old@example.com"), false)
	if !store.storeAllHeld(ctx) {
		t.Fatal("the upload is still held back")
	}
	if got := storedMetadata(t, kv, id); got["refresh_token"] != "rt-upload" || got["email"] != "new@example.com" {
		t.Fatalf("stored = %v, want the uploaded account", got)
	}
}

func TestHeldCreateDoesNotUndoADeletion(t *testing.T) {
	ctx := testContext(t)
	const id = "created.json"
	t.Run("deleted after it landed", func(t *testing.T) {
		stores, kv := newAuthStores(t, 1)
		store, err := NewAuthStore(NewKV(kv.bucket, &brokenKeyValue{KeyValue: kv.kv, land: true}), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.Save(cliproxyauth.WithAuthCreationIntent(ctx), tokens(id, "1")); err == nil {
			t.Fatal("the lost confirmation was not reported")
		}
		if err := stores[0].Delete(ctx, id); err != nil {
			t.Fatal(err)
		}
		if !store.storeAllHeld(ctx) {
			t.Fatal("the credential is still held back")
		}
		if _, err := kv.Get(ctx, id); !errors.Is(err, ErrNotFound) {
			t.Fatalf("the deleted credential came back: %v", err)
		}
	})
	t.Run("created again after a deletion", func(t *testing.T) {
		stores, kv := newAuthStores(t, 1)
		store := stores[0]
		mustSave(t, store, tokens(id, "1"), false)
		if err := store.Delete(ctx, id); err != nil {
			t.Fatal(err)
		}
		reachable := store.kv
		store.kv = NewKV(kv.bucket, &brokenKeyValue{KeyValue: kv.kv, get: true})
		if err := store.PutFile(cliproxyauth.WithCredentialReplacement(ctx), id, []byte(`{"type":"test","access_token":"at-2"}`)); err == nil {
			t.Fatal("the failed write was not reported")
		}
		store.kv = reachable
		if !store.storeAllHeld(ctx) {
			t.Fatal("the credential is still held back")
		}
		if _, err := kv.Get(ctx, id); err != nil {
			t.Fatalf("the new credential was dropped: %v", err)
		}
	})
}

func TestTokensKeptInStorageAreRecognizedAsReplaced(t *testing.T) {
	for name, caughtUp := range map[string]bool{"conflict": false, "change already applied": true} {
		t.Run(name, func(t *testing.T) {
			stores, kv := newAuthStores(t, 2)
			a, b := stores[0], stores[1]
			ctx := testContext(t)
			const id = "storage.json"
			auth := testAuth(id, map[string]any{"email": "x@example.com"})
			auth.Provider, auth.Storage = "claude", &claude.ClaudeTokenStorage{AccessToken: "at-1", RefreshToken: "rt-1"}
			if _, err := a.Save(cliproxyauth.WithAuthCreationIntent(ctx), auth); err != nil {
				t.Fatal(err)
			}
			if _, err := b.Snapshot(ctx); err != nil {
				t.Fatal(err)
			}
			mustSave(t, b, tokens(id, "2", "type", "claude", "email", "x@example.com"), false)
			if caughtUp {
				entry, err := kv.Get(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				if err := a.applyChange(Change{Entry: entry}); err != nil {
					t.Fatal(err)
				}
			}
			mustSave(t, a, auth, false)
			if got := storedMetadata(t, kv, id)["refresh_token"]; got != "rt-2" {
				t.Fatalf("stored grant = %v, want the rotated one", got)
			}
		})
	}
}

// A refresh runs for seconds on a copy of the credential that can be outdated by its end.
func TestRefreshKeepsWhatOthersChangedMeanwhile(t *testing.T) {
	for name, caughtUp := range map[string]bool{"conflict": false, "change already applied": true} {
		t.Run(name, func(t *testing.T) {
			stores, kv := newAuthStores(t, 2)
			a, b := stores[0], stores[1]
			ctx := testContext(t)
			const id = "edited.json"
			mustSave(t, a, tokens(id, "1", "note", "first"), false)
			if _, err := b.Snapshot(ctx); err != nil {
				t.Fatal(err)
			}
			off := tokens(id, "1", "note", "second")
			off.Disabled = true
			mustSave(t, b, off, false)
			if caughtUp {
				entry, err := kv.Get(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				if err := a.applyChange(Change{Entry: entry}); err != nil {
					t.Fatal(err)
				}
			}
			result := tokens(id, "2", "note", "first")
			if _, err := a.Save(refreshed(ctx, tokens(id, "1", "note", "first")), result); err != nil {
				t.Fatal(err)
			}
			got := storedMetadata(t, kv, id)
			if got["refresh_token"] != "rt-2" || got["disabled"] != true || got["note"] != "second" {
				t.Fatalf("stored = %v, want the new tokens with the other replica's edits", got)
			}
			if !result.Disabled || result.Status != cliproxyauth.StatusDisabled {
				t.Fatal("this replica goes on using a disabled credential")
			}
		})
	}
}

func TestUnconfirmedClaimFoundByReadingCountsAsUnused(t *testing.T) {
	settings, boot, _ := openRefreshJournals(t, 1)
	journal, _ := flakyJournal(settings, boot, false)
	journal.pendingGrace = time.Minute
	ctx := testContext(t)
	key := grantKey("f")
	claim, err := newPendingClaim()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := journal.kv.CreateOnce(ctx, key, claim); err != nil {
		t.Fatal(err)
	}
	journal.unconfirmed[key] = map[string]struct{}{string(claim): {}}
	if receipt, err := journal.RefreshRead(ctx, key); receipt != nil || err != nil {
		t.Fatalf("receipt of a claim nobody used = %q, %v; want none", receipt, err)
	}
}

// The client would send a request made without a connection once it is back.
func TestNothingIsSentAfterItWasGivenUp(t *testing.T) {
	_, kv := newAuthStores(t, 1)
	ctx := testContext(t)
	var connected atomic.Bool
	guarded := NewKV(kv.bucket, kv.kv)
	guarded.connected = connected.Load
	short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if _, err := guarded.CreateOnce(short, "a", []byte("1")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("write without a connection = %v", err)
	}
	if _, err := kv.Get(ctx, "a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the write was sent anyway: %v", err)
	}
	time.AfterFunc(100*time.Millisecond, func() { connected.Store(true) })
	if _, err := guarded.CreateOnce(ctx, "a", []byte("1")); err != nil {
		t.Fatalf("write across a short interruption: %v", err)
	}
}

// Codex rotates the grant nested under siwc on its own, so two replicas can each hold
// the only copy of one of the two.
func TestHeldRotationKeepsAnotherGrantRotatedElsewhere(t *testing.T) {
	codexAuth := func(id, outer, nested string) *cliproxyauth.Auth {
		auth := tokens(id, outer, "email", "a@example.com")
		auth.Metadata["siwc"] = map[string]any{"access_token": "sa-" + nested, "refresh_token": "sr-" + nested}
		return auth
	}
	for name, tc := range map[string]struct{ mine, theirs, want [2]string }{
		"outer here, nested there": {[2]string{"2", "1"}, [2]string{"1", "2"}, [2]string{"2", "2"}},
		"nested here, outer there": {[2]string{"1", "2"}, [2]string{"2", "1"}, [2]string{"2", "2"}},
		"both here, outer there":   {[2]string{"2", "2"}, [2]string{"3", "1"}, [2]string{"3", "2"}},
		"same grant on both":       {[2]string{"2", "1"}, [2]string{"3", "1"}, [2]string{"3", "1"}},
	} {
		t.Run(name, func(t *testing.T) {
			stores, kv := newAuthStores(t, 1)
			ctx := testContext(t)
			const id = "partitions.json"
			mustSave(t, stores[0], codexAuth(id, "1", "1"), false)
			store, _ := unreachable(t, kv, 1)
			mine := codexAuth(id, tc.mine[0], tc.mine[1])
			mine.Disabled = true
			if _, err := store.Save(ctx, mine); err == nil {
				t.Fatal("the failed save was not reported")
			}
			mustSave(t, stores[0], codexAuth(id, tc.theirs[0], tc.theirs[1]), false)
			if !store.storeAllHeld(ctx) {
				t.Fatal("the credential is still held back")
			}
			got := storedMetadata(t, kv, id)
			siwc, _ := got["siwc"].(map[string]any)
			if got["refresh_token"] != "rt-"+tc.want[0] || siwc["refresh_token"] != "sr-"+tc.want[1] {
				t.Fatalf("stored = %v, want grants %v", got, tc.want)
			}
			if got["disabled"] != true {
				t.Fatal("disabling the credential was lost")
			}
		})
	}
}

func TestRefreshDoesNotRestoreARemovedField(t *testing.T) {
	for name, caughtUp := range map[string]bool{"conflict": false, "change already applied": true} {
		t.Run(name, func(t *testing.T) {
			stores, kv := newAuthStores(t, 2)
			a, b := stores[0], stores[1]
			ctx := testContext(t)
			const id = "removed.json"
			mustSave(t, a, tokens(id, "1", "proxy_url", "http://old.example"), false)
			if _, err := b.Snapshot(ctx); err != nil {
				t.Fatal(err)
			}
			mustSave(t, b, tokens(id, "1"), false)
			if caughtUp {
				entry, err := kv.Get(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				if err := a.applyChange(Change{Entry: entry}); err != nil {
					t.Fatal(err)
				}
			}
			// The plan was never stored, so its absence there does not mean it was removed.
			from := tokens(id, "1", "proxy_url", "http://old.example", "plan", "pro")
			result := tokens(id, "2", "proxy_url", "http://old.example", "plan", "pro")
			if _, err := a.Save(refreshed(ctx, from), result); err != nil {
				t.Fatal(err)
			}
			got := storedMetadata(t, kv, id)
			if _, restored := got["proxy_url"]; restored || got["refresh_token"] != "rt-2" || got["plan"] != "pro" {
				t.Fatalf("stored = %v, want the new tokens without the removed field", got)
			}
		})
	}
}

// racingKeyValue lets another writer get ahead of every update while it is on.
type racingKeyValue struct {
	jetstream.KeyValue
	ahead func()
}

func (r *racingKeyValue) Update(ctx context.Context, key string, value []byte, revision uint64) (uint64, error) {
	if r.ahead != nil {
		r.ahead()
	}
	return r.KeyValue.Update(ctx, key, value, revision)
}

func TestRefreshHeldAfterLostRacesKeepsTheLastEdit(t *testing.T) {
	stores, kv := newAuthStores(t, 1)
	ctx := testContext(t)
	const id = "raced.json"
	mustSave(t, stores[0], tokens(id, "1", "note", "0"), false)
	racing := &racingKeyValue{KeyValue: kv.kv}
	store, err := NewAuthStore(NewKV(kv.bucket, racing), filepath.Join(t.TempDir(), "auths"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Snapshot(ctx); err != nil {
		t.Fatal(err)
	}
	edits := 0
	racing.ahead = func() {
		edits++
		mustSave(t, stores[0], tokens(id, "1", "note", strconv.Itoa(edits)), false)
	}
	if _, err := store.Save(refreshed(ctx, tokens(id, "1", "note", "0")), tokens(id, "2", "note", "0")); !errors.Is(err, ErrConflict) {
		t.Fatalf("save = %v, want a conflict", err)
	}
	racing.ahead = nil
	waitFor(t, "the rotation to be stored", func() bool { return store.storeAllHeld(ctx) })
	if got := storedMetadata(t, kv, id); got["refresh_token"] != "rt-2" || got["note"] != strconv.Itoa(edits) {
		t.Fatalf("stored = %v, want the rotated grant and edit %d", got, edits)
	}
}

func TestSpoolFileThatCouldNotBeReplacedIsRepaired(t *testing.T) {
	for name, edit := range map[string]string{"untouched": "", "edited since": `{"type":"test","note":"mine"}`} {
		t.Run(name, func(t *testing.T) {
			stores, kv := newAuthStores(t, 1)
			ctx := testContext(t)
			const id = "file.json"
			mustSave(t, stores[0], tokens(id, "1"), false)
			store, _ := unreachable(t, kv, 1)
			if _, err := store.Save(ctx, tokens(id, "2")); err == nil {
				t.Fatal("the failed save was not reported")
			}
			mustSave(t, stores[0], tokens(id, "3"), false)
			path := filepath.Join(store.AuthDir(), id)
			if err := os.Mkdir(path+".tmp", 0o700); err != nil {
				t.Fatal(err)
			}
			store.storeAllHeld(ctx)
			if err := os.Remove(path + ".tmp"); err != nil {
				t.Fatal(err)
			}
			entry, err := kv.Get(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			want := string(entry.Value)
			if edit != "" {
				want = edit
				if err := os.WriteFile(path, []byte(edit), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			store.storeAllHeld(ctx)
			if !fileEquals(path, want) {
				t.Fatalf("the spool file is not %s", want)
			}
		})
	}
}

func TestChangesToABusyCredentialKeepTheirOrder(t *testing.T) {
	stores, _ := newAuthStores(t, 1)
	store := stores[0]
	for round := range 30 {
		id := fmt.Sprintf("busy-%d.json", round)
		e := store.entry(id)
		e.mu.Lock()
		e.noteStored(1, []byte(`{"refresh_token":"rt-1"}`))
		e.hold([]byte(`{"refresh_token":"rt-2"}`))
		recreated := `{"refresh_token":"rt-new"}`
		store.applyEvent(Event{Change: &Change{Entry: Entry{ID: id, Revision: 2}, Deleted: true}})
		store.applyEvent(Event{Change: &Change{Entry: Entry{ID: id, Revision: 3, Value: []byte(recreated)}}})
		e.mu.Unlock()
		path := filepath.Join(store.AuthDir(), id)
		waitFor(t, "the recreated credential", func() bool { return fileEquals(path, recreated) })
	}
}
