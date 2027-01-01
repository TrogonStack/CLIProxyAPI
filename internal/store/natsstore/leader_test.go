package natsstore

import (
	"context"
	"errors"
	"testing"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/store/natsstore/natstest"
)

func TestReadsGoToTheLeader(t *testing.T) {
	srv := natstest.Start(t)
	nc, err := nats.Connect(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	ctx := testContext(t)
	for _, mode := range []CreateMode{CreateAuto, CreateNever} {
		settings := autoSettings("leader")
		settings.Create = mode
		boot, err := Bootstrap(ctx, nc, settings)
		if err != nil {
			t.Fatal(err)
		}
		direct, err := nc.SubscribeSync("$JS.API.DIRECT.GET.>")
		if err != nil {
			t.Fatal(err)
		}
		for _, purpose := range []string{BucketAuth, BucketRefresh, BucketConfig} {
			kv := NewKV(settings.BucketName(purpose), boot.Bucket(settings, purpose))
			if _, err := kv.Get(ctx, "missing"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("%s: missing key = %v", purpose, err)
			}
			id := "key-" + string(mode)
			revision, err := kv.Create(ctx, id, []byte(`{"v":1}`))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := kv.Create(ctx, id, []byte(`{"v":2}`)); !errors.Is(err, ErrConflict) {
				t.Fatalf("%s: second create = %v, want a conflict", purpose, err)
			}
			entry, err := kv.Get(ctx, id)
			if err != nil || entry.Revision != revision || string(entry.Value) != `{"v":1}` || entry.Modified.IsZero() {
				t.Fatalf("%s: read %+v, %v", purpose, entry, err)
			}
			if err := kv.Delete(ctx, id, revision); err != nil {
				t.Fatal(err)
			}
			if _, err := kv.Get(ctx, id); !errors.Is(err, ErrNotFound) {
				t.Fatalf("%s: deleted key = %v", purpose, err)
			}
			if at, err := kv.deletedAt(ctx, id); err != nil || at <= revision {
				t.Fatalf("%s: deleted at %d, %v; want after %d", purpose, at, err, revision)
			}
			if _, err := kv.Create(ctx, id, []byte(`{"v":3}`)); err != nil {
				t.Fatalf("%s: create over a deleted key = %v", purpose, err)
			}
			if at, err := kv.deletedAt(ctx, id); err != nil || at != 0 {
				t.Fatalf("%s: a live key was deleted at %d, %v", purpose, at, err)
			}
			if entries, err := kv.List(ctx); err != nil || len(entries) == 0 {
				t.Fatalf("%s: list = %d entries, %v", purpose, len(entries), err)
			}
		}
		if err := nc.Flush(); err != nil {
			t.Fatal(err)
		}
		if n, _, _ := direct.Pending(); n != 0 {
			t.Errorf("%s: %d reads could be answered by a server that is behind", mode, n)
		}
		_ = direct.Unsubscribe()
	}
}

// laggingKeyValue answers reads like a server that has not seen any write yet.
type laggingKeyValue struct{ jetstream.KeyValue }

func (laggingKeyValue) Get(context.Context, string) (jetstream.KeyValueEntry, error) {
	return nil, jetstream.ErrKeyNotFound
}

func TestOutcomesAreRecordedWithoutReadingTheClaim(t *testing.T) {
	settings, boot, journals := openRefreshJournals(t, 1)
	lagging := NewRefreshJournal(NewKV(settings.BucketName(BucketRefresh), laggingKeyValue{boot.Bucket(settings, BucketRefresh)}))
	ctx := testContext(t)
	for _, key := range []string{grantKey("a"), grantKey("b")} {
		if claimed, err := lagging.RefreshClaim(ctx, key); err != nil || !claimed {
			t.Fatalf("claim = %v, %v", claimed, err)
		}
	}
	if err := lagging.RefreshComplete(ctx, grantKey("a"), []byte(`{"receipt":1}`)); err != nil {
		t.Fatal(err)
	}
	if err := lagging.RefreshRelease(ctx, grantKey("b")); err != nil {
		t.Fatal(err)
	}
	if got, err := journals[0].RefreshRead(ctx, grantKey("a")); err != nil || string(got) != `{"receipt":1}` {
		t.Fatalf("receipt = %s, %v", got, err)
	}
	if claimed, err := journals[0].RefreshClaim(ctx, grantKey("b")); err != nil || !claimed {
		t.Fatalf("claim of a released grant = %v, %v", claimed, err)
	}
}

func TestRefusedCreateSaysTheKeyExists(t *testing.T) {
	for _, code := range []jetstream.ErrorCode{jetstream.JSErrCodeStreamWrongLastSequence, jetstream.JSErrCodeStreamWrongLastSequenceConstant} {
		if err := keyExists(&jetstream.APIError{ErrorCode: code}); !errors.Is(err, jetstream.ErrKeyExists) || !isRevisionConflict(err) {
			t.Errorf("code %d = %v, want a key that exists", code, err)
		}
	}
}

func TestSettlingAnOldClaimKeepsTheNewOne(t *testing.T) {
	journal := NewRefreshJournal(nil)
	journal.won("grant", []byte("old"), 1)
	old, _ := journal.heldClaim("grant")
	journal.won("grant", []byte("new"), 3)
	journal.settled("grant", old)
	if claim, ok := journal.heldClaim("grant"); !ok || claim.revision != 3 {
		t.Fatalf("held claim = %+v, %v, want the new one", claim, ok)
	}
}
