package natsstore

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/store/natsstore/natstest"
)

// A replicated bucket reports a lost write with another code than a single one. Every
// guard in this package rests on recognizing it.
func TestReplicatedBucketsReportConflicts(t *testing.T) {
	srv := natstest.StartCluster(t)
	nc, err := connect(t, map[string]string{EnvURL: srv.URL}, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	settings := autoSettings("cluster")
	settings.Replicas = 3
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	boot, err := Bootstrap(ctx, nc, settings)
	if err != nil {
		t.Fatal(err)
	}
	// Starting again finds everything in place.
	if boot, err = Bootstrap(ctx, nc, settings); err != nil {
		t.Fatal(err)
	}

	kv := NewKV(settings.BucketName(BucketAuth), boot.Bucket(settings, BucketAuth))
	rev, err := kv.Create(ctx, "key", []byte(`{"v":1}`))
	if err != nil {
		t.Fatal(err)
	}
	for name, write := range map[string]func() error{
		"create":      func() error { _, err := kv.Create(ctx, "key", []byte(`{}`)); return err },
		"create once": func() error { _, err := kv.CreateOnce(ctx, "key", []byte(`{}`)); return err },
		"update":      func() error { _, err := kv.Update(ctx, "key", []byte(`{}`), rev+100); return err },
		"delete":      func() error { return kv.Delete(ctx, "key", rev+100) },
	} {
		if err := write(); !errors.Is(err, ErrConflict) {
			t.Errorf("%s over another write = %v, want a conflict", name, err)
		}
	}

	// Writes racing at the same moment are refused before they reach the stream, with
	// a code of their own, so one after another proves nothing.
	for round := range 40 {
		id := fmt.Sprintf("race-%d", round)
		base, err := kv.Create(ctx, id, []byte(`{"v":0}`))
		if err != nil {
			t.Fatal(err)
		}
		const writers = 8
		results := make(chan error, 2*writers)
		start := make(chan struct{})
		for range writers {
			go func() { <-start; _, err := kv.Update(ctx, id, []byte(`{"v":1}`), base); results <- err }()
			go func() { <-start; _, err := kv.CreateOnce(ctx, id+"-new", []byte(`{"v":1}`)); results <- err }()
		}
		close(start)
		won := 0
		for range 2 * writers {
			if err := <-results; err == nil {
				won++
			} else if !errors.Is(err, ErrConflict) {
				t.Fatalf("a write that lost a race = %v, want a conflict", err)
			}
		}
		if won != 2 {
			t.Fatalf("%d writes won, want one per key", won)
		}
	}

	bucket := NewKV(settings.BucketName(BucketRefresh), boot.Bucket(settings, BucketRefresh))
	a, b := NewRefreshJournal(bucket), NewRefreshJournal(bucket)
	b.pendingGrace = 0
	if claimed, err := a.RefreshClaim(ctx, grantKey("a")); err != nil || !claimed {
		t.Fatalf("claim = %v, %v", claimed, err)
	}
	if claimed, err := b.RefreshClaim(ctx, grantKey("a")); err != nil || claimed {
		t.Fatalf("second claim = %v, %v; want it refused", claimed, err)
	}

	queue := boot.Refresh
	for i, want := range []bool{true, false} {
		if queued, err := queue.Publish(ctx, RefreshRequest{CredentialID: "a.json", Version: uint64(i + 1)}); err != nil || queued != want {
			t.Fatalf("request %d queued = %v, %v; want %v", i+1, queued, err, want)
		}
	}

	var stores []*AuthStore
	for range 2 {
		store, err := NewAuthStore(kv, filepath.Join(t.TempDir(), "auths"))
		if err != nil {
			t.Fatal(err)
		}
		stores = append(stores, store)
	}
	if _, err := stores[0].Save(ctx, tokens("race.json", "1")); err != nil {
		t.Fatal(err)
	}
	if _, err := stores[1].Save(ctx, tokens("race.json", "2")); err != nil {
		t.Fatalf("a save that lost a race was not repeated: %v", err)
	}
}
