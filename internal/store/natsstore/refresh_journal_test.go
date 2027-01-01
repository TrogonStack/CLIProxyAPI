package natsstore

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/store/natsstore/natstest"
)

func openRefreshJournals(t *testing.T, replicas int) (StoreSettings, *Bootstrapped, []*RefreshJournal) {
	t.Helper()
	srv := natstest.Start(t)
	settings := autoSettings("journal")
	var journals []*RefreshJournal
	var boot *Bootstrapped
	for range replicas {
		nc, err := connect(t, map[string]string{EnvURL: srv.URL}, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		boot, err = Bootstrap(testContext(t), nc, settings)
		if err != nil {
			t.Fatal(err)
		}
		journal := NewRefreshJournal(NewKV(settings.BucketName(BucketRefresh), boot.Bucket(settings, BucketRefresh)))
		// Most tests look at a claim whose exchange is long over.
		journal.pendingGrace = 0
		journals = append(journals, journal)
	}
	return settings, boot, journals
}

func grantKey(seed string) string { return strings.Repeat(seed, 64)[:64] }

func TestRefreshJournalClaimReceiptChain(t *testing.T) {
	_, _, journals := openRefreshJournals(t, 1)
	journal := journals[0]
	ctx := testContext(t)
	first, second := grantKey("a"), grantKey("b")

	if receipt, err := journal.RefreshRead(ctx, first); err != nil || receipt != nil {
		t.Fatalf("read of an unclaimed grant = %q, %v; want nil", receipt, err)
	}
	if err := journal.RefreshComplete(ctx, first, []byte(`{"value":{}}`)); err == nil {
		t.Fatal("completing an unclaimed grant succeeded")
	}
	if claimed, err := journal.RefreshClaim(ctx, first); err != nil || !claimed {
		t.Fatalf("first claim = %v, %v", claimed, err)
	}
	if receipt, err := journal.RefreshRead(ctx, first); err != nil || string(receipt) != codex.PendingRefreshReceipt {
		t.Fatalf("read of a pending claim = %q, %v", receipt, err)
	}
	// An incomplete claim is never reclaimed, however often it is retried.
	for range 3 {
		if claimed, err := journal.RefreshClaim(ctx, first); err != nil || claimed {
			t.Fatalf("reclaim of a pending claim = %v, %v; want false", claimed, err)
		}
	}

	rotated := []byte(`{"value":{"access_token":"x","refresh_token":"next"}}`)
	if err := journal.RefreshComplete(ctx, first, rotated); err != nil {
		t.Fatal(err)
	}
	if err := journal.RefreshComplete(ctx, first, []byte(`{"rejected":"invalid_grant"}`)); err == nil {
		t.Fatal("a receipt was overwritten")
	}
	if receipt, err := journal.RefreshRead(ctx, first); err != nil || string(receipt) != string(rotated) {
		t.Fatalf("read of a completed claim = %q, %v", receipt, err)
	}
	if claimed, err := journal.RefreshClaim(ctx, first); err != nil || claimed {
		t.Fatalf("reclaim of a completed claim = %v, %v; want false", claimed, err)
	}

	// The next grant in the chain is an independent claim.
	if claimed, err := journal.RefreshClaim(ctx, second); err != nil || !claimed {
		t.Fatalf("claim of the rotated grant = %v, %v", claimed, err)
	}
}

func TestRefreshJournalRejectsMalformedKeys(t *testing.T) {
	_, _, journals := openRefreshJournals(t, 1)
	ctx := testContext(t)
	for _, key := range []string{"", "abc", strings.Repeat("A", 64), strings.Repeat("g", 64), strings.Repeat("a", 65)} {
		if _, err := journals[0].RefreshClaim(ctx, key); err == nil {
			t.Errorf("claim accepted key %q", key)
		}
		if _, err := journals[0].RefreshRead(ctx, key); err == nil {
			t.Errorf("read accepted key %q", key)
		}
		if err := journals[0].RefreshComplete(ctx, key, []byte("{}")); err == nil {
			t.Errorf("complete accepted key %q", key)
		}
	}
}

func TestRefreshJournalConcurrentClaimersHaveOneWinner(t *testing.T) {
	_, _, journals := openRefreshJournals(t, 4)
	ctx := testContext(t)
	key := grantKey("c")

	var winners atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, journal := range journals {
		for range 3 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				claimed, err := journal.RefreshClaim(ctx, key)
				if err != nil {
					t.Errorf("claim: %v", err)
					return
				}
				if claimed {
					winners.Add(1)
				}
			}()
		}
	}
	close(start)
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatalf("claim winners = %d, want 1", winners.Load())
	}
	// Every replica sees the same pending claim.
	for _, journal := range journals {
		if receipt, err := journal.RefreshRead(ctx, key); err != nil || string(receipt) != codex.PendingRefreshReceipt {
			t.Fatalf("read = %q, %v", receipt, err)
		}
	}
}

func TestRefreshJournalBucketIsDurableWithoutExpiry(t *testing.T) {
	settings, boot, _ := openRefreshJournals(t, 1)
	status, err := boot.Bucket(settings, BucketRefresh).Status(testContext(t))
	if err != nil {
		t.Fatal(err)
	}
	cfg := status.(*jetstream.KeyValueBucketStatus).StreamInfo().Config
	if cfg.Storage != jetstream.FileStorage || cfg.MaxAge != 0 || cfg.SubjectDeleteMarkerTTL != 0 || cfg.Replicas != settings.Replicas {
		t.Fatalf("journal bucket = storage %v, max age %v, marker ttl %v, replicas %d", cfg.Storage, cfg.MaxAge, cfg.SubjectDeleteMarkerTTL, cfg.Replicas)
	}
}

func TestRefreshJournalDeletedClaimIsNotReclaimed(t *testing.T) {
	settings, boot, journals := openRefreshJournals(t, 1)
	ctx := testContext(t)
	key := grantKey("d")
	if claimed, err := journals[0].RefreshClaim(ctx, key); err != nil || !claimed {
		t.Fatalf("claim = %v, %v", claimed, err)
	}
	// Anything allowed to publish on the bucket can write a delete marker;
	// the journal never does.
	encoded, err := EncodeKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := boot.Bucket(settings, BucketRefresh).Delete(ctx, encoded); err != nil {
		t.Fatal(err)
	}
	if claimed, err := journals[0].RefreshClaim(ctx, key); err != nil || claimed {
		t.Fatalf("reclaim over a delete marker = %v, %v; want false", claimed, err)
	}
	if err := journals[0].RefreshComplete(ctx, key, []byte(`{"value":{}}`)); err == nil {
		t.Fatal("a receipt was written over a delete marker")
	}
}

func TestRefreshJournalReleasedClaimCanBeClaimedOnceAgain(t *testing.T) {
	_, _, journals := openRefreshJournals(t, 2)
	a, b := journals[0], journals[1]
	ctx := testContext(t)
	key := grantKey("c")

	if err := a.RefreshRelease(ctx, key); err != nil {
		t.Fatalf("releasing an unclaimed grant: %v", err)
	}
	for range 2 {
		if claimed, err := a.RefreshClaim(ctx, key); err != nil || !claimed {
			t.Fatalf("claim = %v, %v", claimed, err)
		}
		if claimed, err := b.RefreshClaim(ctx, key); err != nil || claimed {
			t.Fatalf("second replica claimed a held grant: %v, %v", claimed, err)
		}
		if err := a.RefreshRelease(ctx, key); err != nil {
			t.Fatal(err)
		}
		if receipt, err := b.RefreshRead(ctx, key); err != nil || receipt != nil {
			t.Fatalf("read of a released claim = %q, %v; want nil", receipt, err)
		}
	}
	var wins atomic.Int32
	var winner atomic.Pointer[RefreshJournal]
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if claimed, err := journals[i%2].RefreshClaim(ctx, key); err == nil && claimed {
				wins.Add(1)
				winner.Store(journals[i%2])
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d claims won a released grant, want 1", wins.Load())
	}
	if err := winner.Load().RefreshComplete(ctx, key, []byte(`{"value":{}}`)); err != nil {
		t.Fatal(err)
	}
	if err := winner.Load().RefreshRelease(ctx, key); err != nil {
		t.Fatalf("release after completion: %v", err)
	}
	if receipt, err := b.RefreshRead(ctx, key); err != nil || string(receipt) != `{"value":{}}` {
		t.Fatalf("receipt after a release = %q, %v", receipt, err)
	}
}

// flakyKeyValue fails the next writes as an unavailable bucket would, either
// before they land or with only their confirmation lost.
type flakyKeyValue struct {
	jetstream.KeyValue
	failures atomic.Int32
	land     bool
}

func (f *flakyKeyValue) Update(ctx context.Context, key string, value []byte, revision uint64) (uint64, error) {
	if f.failures.Add(-1) < 0 {
		return f.KeyValue.Update(ctx, key, value, revision)
	}
	if f.land {
		if _, err := f.KeyValue.Update(ctx, key, value, revision); err != nil {
			return 0, err
		}
	}
	return 0, context.DeadlineExceeded
}

func (f *flakyKeyValue) Delete(ctx context.Context, key string, opts ...jetstream.KVDeleteOpt) error {
	if f.failures.Add(-1) < 0 {
		return f.KeyValue.Delete(ctx, key, opts...)
	}
	return context.DeadlineExceeded
}

func TestRefreshJournalOutageLeavesTheGrantUsable(t *testing.T) {
	for name, land := range map[string]bool{"write lost": false, "confirmation lost": true} {
		t.Run(name, func(t *testing.T) {
			settings, boot, journals := openRefreshJournals(t, 1)
			flaky := &flakyKeyValue{KeyValue: boot.Bucket(settings, BucketRefresh), land: land}
			journal, other := NewRefreshJournal(NewKV(settings.BucketName(BucketRefresh), flaky)), journals[0]
			journal.pendingGrace = 0
			ctx := testContext(t)
			key := grantKey("d")

			flaky.failures.Store(1)
			claimed, err := journal.RefreshClaim(ctx, key)
			if claimed || !codex.IsRefreshPreSendError(err) || codex.IsRefreshOutcomeUnknown(err) {
				t.Fatalf("claim during an outage = %v, %v; want a retryable failure", claimed, err)
			}
			if claimed, err := journal.RefreshClaim(ctx, key); err != nil || !claimed {
				t.Fatalf("claim after the outage = %v, %v", claimed, err)
			}
			for who, j := range map[string]*RefreshJournal{"claimant": journal, "other replica": other} {
				if claimed, err := j.RefreshClaim(ctx, key); err != nil || claimed {
					t.Fatalf("%s claimed a held grant: %v, %v", who, claimed, err)
				}
			}

			// The exchange happened, so its receipt must survive an outage too.
			receipt := []byte(`{"value":{"access_token":"kept"}}`)
			flaky.failures.Store(2)
			if err := journal.RefreshComplete(ctx, key, receipt); err != nil {
				t.Fatalf("complete across an outage: %v", err)
			}
			if got, err := other.RefreshRead(ctx, key); err != nil || string(got) != string(receipt) {
				t.Fatalf("receipt = %q, %v", got, err)
			}
		})
	}
}

// flakyJournal returns a journal over the shared bucket whose writes can fail.
func flakyJournal(settings StoreSettings, boot *Bootstrapped, land bool) (*RefreshJournal, *flakyKeyValue) {
	flaky := &flakyKeyValue{KeyValue: boot.Bucket(settings, BucketRefresh), land: land}
	journal := NewRefreshJournal(NewKV(settings.BucketName(BucketRefresh), flaky))
	journal.pendingGrace = 0
	return journal, flaky
}

func TestRefreshJournalReleasesAnUnusedClaimForTheOtherReplicas(t *testing.T) {
	settings, boot, journals := openRefreshJournals(t, 1)
	journal, flaky := flakyJournal(settings, boot, true)
	ctx := testContext(t)
	key := grantKey("e")
	flaky.failures.Store(1)
	if _, err := journal.RefreshClaim(ctx, key); !codex.IsRefreshPreSendError(err) {
		t.Fatalf("claim = %v, want a retryable failure", err)
	}
	// The claimant never comes back; another replica must still get the grant.
	waitFor(t, "the unused claim to be released", func() bool {
		claimed, err := journals[0].RefreshClaim(ctx, key)
		return err == nil && claimed
	})
}

// A release retried after it landed must leave the claim another replica made
// in the meantime alone, or a third one would send the grant alongside it.
func TestRefreshJournalReleaseLeavesALaterClaimAlone(t *testing.T) {
	settings, boot, journals := openRefreshJournals(t, 1)
	journal, flaky := flakyJournal(settings, boot, true)
	other := journals[0]
	ctx := testContext(t)
	key := grantKey("f")
	if claimed, err := journal.RefreshClaim(ctx, key); err != nil || !claimed {
		t.Fatalf("claim = %v, %v", claimed, err)
	}
	flaky.failures.Store(1)
	released := make(chan error, 1)
	go func() { released <- journal.RefreshRelease(ctx, key) }()
	waitFor(t, "the other replica to claim the released grant", func() bool {
		claimed, err := other.RefreshClaim(ctx, key)
		return err == nil && claimed
	})
	if err := <-released; err != nil {
		t.Fatal(err)
	}
	if claimed, err := journal.RefreshClaim(ctx, key); err != nil || claimed {
		t.Fatalf("a held grant was claimed again: %v, %v", claimed, err)
	}
	if err := other.RefreshComplete(ctx, key, []byte(`{"value":{}}`)); err != nil {
		t.Fatalf("the later claim was lost: %v", err)
	}
}

func TestRefreshJournalTreatsARecentClaimAsInProgress(t *testing.T) {
	_, _, journals := openRefreshJournals(t, 2)
	a, b := journals[0], journals[1]
	b.pendingGrace, b.inProgressWait = time.Minute, 0
	ctx := testContext(t)
	key := grantKey("a")
	if claimed, err := a.RefreshClaim(ctx, key); err != nil || !claimed {
		t.Fatalf("claim = %v, %v", claimed, err)
	}
	if claimed, err := b.RefreshClaim(ctx, key); claimed || !codex.IsRefreshPreSendError(err) {
		t.Fatalf("claim during the exchange = %v, %v; want a retryable failure", claimed, err)
	}
	b.pendingGrace = 0
	if claimed, err := b.RefreshClaim(ctx, key); claimed || err != nil {
		t.Fatalf("claim of an abandoned exchange = %v, %v; want it treated as consumed", claimed, err)
	}
}

func TestRefreshJournalWaitsForTheReplicaExchangingTheGrant(t *testing.T) {
	_, _, journals := openRefreshJournals(t, 2)
	a, b := journals[0], journals[1]
	b.pendingGrace = time.Minute
	ctx := testContext(t)
	key := grantKey("b")
	if claimed, err := a.RefreshClaim(ctx, key); err != nil || !claimed {
		t.Fatalf("claim = %v, %v", claimed, err)
	}
	completed := make(chan error, 1)
	go func() {
		time.Sleep(500 * time.Millisecond)
		completed <- a.RefreshComplete(ctx, key, []byte(`{"value":{}}`))
	}()
	// A request that needs the tokens now gets them instead of an error.
	if claimed, err := b.RefreshClaim(ctx, key); claimed || err != nil {
		t.Fatalf("claim during the exchange = %v, %v; want the receipt to be awaited", claimed, err)
	}
	if err := <-completed; err != nil {
		t.Fatal(err)
	}
	if receipt, err := b.RefreshRead(ctx, key); err != nil || string(receipt) != `{"value":{}}` {
		t.Fatalf("receipt = %q, %v", receipt, err)
	}
}

// The caller holds the only copy of the new tokens, so an outage longer than it can
// wait must not turn into an error that makes it drop them.
func TestRefreshJournalRecordsTheReceiptAfterALongOutage(t *testing.T) {
	settings, boot, journals := openRefreshJournals(t, 1)
	journal, flaky := flakyJournal(settings, boot, false)
	journal.recordWait = 50 * time.Millisecond
	ctx := testContext(t)
	key := grantKey("c")
	if claimed, err := journal.RefreshClaim(ctx, key); err != nil || !claimed {
		t.Fatalf("claim = %v, %v", claimed, err)
	}
	flaky.failures.Store(4)
	if err := journal.RefreshComplete(ctx, key, []byte(`{"value":{}}`)); err != nil {
		t.Fatalf("complete during an outage = %v, want the tokens kept", err)
	}
	journal.flush(10 * time.Second)
	if receipt, err := journals[0].RefreshRead(ctx, key); err != nil || string(receipt) != `{"value":{}}` {
		t.Fatalf("receipt after the outage = %q, %v", receipt, err)
	}
}
