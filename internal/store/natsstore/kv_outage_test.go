package natsstore

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nats-io/nats.go/jetstream"
)

// silentKeyValue never answers a read while it is silent.
type silentKeyValue struct {
	jetstream.KeyValue
	silent atomic.Bool
	delay  atomic.Int64
}

func (s *silentKeyValue) Get(ctx context.Context, _ string) (jetstream.KeyValueEntry, error) {
	if s.silent.Load() {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(time.Duration(s.delay.Load())):
		return nil, jetstream.ErrKeyNotFound
	}
}

// Requests behind one lock reach the bucket one after another. Each must not wait for
// the same outage all over again.
func TestQueuedRequestsWaitForAnOutageOnce(t *testing.T) {
	for name, connected := range map[string]bool{"no connection": false, "no answer": true} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				bucket := &silentKeyValue{}
				bucket.silent.Store(true)
				kv := NewKV("b", bucket)
				var up atomic.Bool
				up.Store(connected)
				kv.connected = up.Load

				started := time.Now()
				for range 8 {
					if _, err := kv.Get(t.Context(), "a"); !errors.Is(err, context.DeadlineExceeded) {
						t.Fatalf("read during the outage = %v", err)
					}
				}
				if took := time.Since(started); took > 2*kvOperationTimeout {
					t.Fatalf("8 requests in a row took %v", took)
				}

				bucket.silent.Store(false)
				up.Store(true)
				if _, err := kv.Get(t.Context(), "a"); !errors.Is(err, ErrNotFound) {
					t.Fatalf("read after the outage = %v", err)
				}
				// An answer restores the full patience.
				bucket.delay.Store(int64(kvOperationTimeout - time.Second))
				if _, err := kv.Get(t.Context(), "a"); !errors.Is(err, ErrNotFound) {
					t.Fatalf("slow read after the outage = %v", err)
				}
			})
		})
	}
}

// A bucket that got slow for good must become usable again.
func TestSlowBucketIsNotGivenUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		bucket := &silentKeyValue{}
		bucket.silent.Store(true)
		kv := NewKV("b", bucket)
		if _, err := kv.Get(t.Context(), "a"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
		bucket.silent.Store(false)
		bucket.delay.Store(int64(2 * time.Second))
		for started := time.Now(); ; time.Sleep(time.Second) {
			_, err := kv.Get(t.Context(), "a")
			if errors.Is(err, ErrNotFound) {
				return
			}
			if time.Since(started) > time.Minute {
				t.Fatalf("still not read: %v", err)
			}
		}
	})
}

// A caller that left must be told apart from an outage.
func TestCanceledRequestIsNotReportedAsAnOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		kv := NewKV("b", &silentKeyValue{})
		kv.connected = func() bool { return false }
		canceled, cancel := context.WithCancel(t.Context())
		cancel()
		for _, outage := range []string{"unknown", "known"} {
			if _, err := kv.Get(canceled, "a"); !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled read with the outage %s = %v", outage, err)
			}
			if _, err := kv.Get(t.Context(), "a"); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("read during the outage = %v", err)
			}
		}
	})
}
