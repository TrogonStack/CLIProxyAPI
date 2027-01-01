package natsstore

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

var (
	// ErrNotFound is returned when a key has no live value.
	ErrNotFound = errors.New("key not found")
	// ErrConflict is matched by a ConflictError.
	ErrConflict = errors.New("revision conflict")
)

// ConflictError reports that a write lost a compare-and-swap, because the key
// was created, changed or deleted since the revision the caller read.
type ConflictError struct {
	Bucket string
	ID     string
}

func (e *ConflictError) Error() string {
	return fmt.Sprintf("revision conflict on %s in bucket %s", e.ID, e.Bucket)
}

// Is makes errors.Is match ErrConflict and the SDK-level auth.ErrStoreConflict.
func (e *ConflictError) Is(target error) bool {
	return target == ErrConflict || target == coreauth.ErrStoreConflict
}

// Entry is one live value with the revision a later write must present.
type Entry struct {
	ID       string
	Value    []byte
	Revision uint64
	// Modified is when the revision was written.
	Modified time.Time
	// Origin is the replica that wrote the revision, empty for a value written
	// before envelopes existed.
	Origin string
	// Base is the revision the write replaced, zero for a create or a legacy value.
	Base uint64
}

// kvOperationTimeout bounds one request to the bucket. A request lost while the
// connection drops is never answered, so waiting longer only delays the retry.
const kvOperationTimeout = 5 * time.Second

// After a request went unanswered that long, the next ones do not wait for the same outage
// again, since callers often queue behind one lock. They give up after kvQuietTimeout, or
// at once without a connection. Another full wait is due after kvQuietPeriod, so a bucket
// that only got slow is not given up.
const (
	kvQuietTimeout = 500 * time.Millisecond
	kvQuietPeriod  = 10 * time.Second
)

// KV wraps a bucket so callers work with identifiers and revisions and never
// with encoded keys. Every write is a compare-and-swap; there is no blind put.
type KV struct {
	bucket string
	kv     jetstream.KeyValue
	origin string
	// connected tells whether requests reach a server now, nil when that is not known.
	connected func() bool
	// quietUntil is when the next request gets the full timeout again, in Unix
	// nanoseconds, zero while the bucket answers.
	quietUntil atomic.Int64
	// onWatch observes each watch Follow opens, for tests that drop it.
	onWatch func(jetstream.KeyWatcher)
}

// KVOption customizes a KV.
type KVOption func(*KV)

// WithOrigin makes the KV wrap every value it writes with the replica that
// wrote it. Without it values are stored raw, as the earlier backend did.
// Reads accept both formats either way.
func WithOrigin(origin string) KVOption { return func(k *KV) { k.origin = origin } }

// WithConnection makes every request wait for a connection first. The client would keep a
// request made without one and send it on reconnecting, long after its caller gave up.
func WithConnection(nc *nats.Conn) KVOption { return func(k *KV) { k.connected = nc.IsConnected } }

// connectionCheck is the pause between looks at a lost connection.
const connectionCheck = 50 * time.Millisecond

// request prepares one request to the bucket. The caller reports its result to done.
func (k *KV) request(caller context.Context) (ctx context.Context, done func(error), err error) {
	timeout := kvOperationTimeout
	if k.isQuiet() {
		timeout = kvQuietTimeout
	}
	ctx, cancel := context.WithTimeout(caller, timeout)
	done = func(err error) {
		defer cancel()
		switch {
		case err == nil, errors.Is(err, ErrNotFound), errors.Is(err, ErrConflict):
			k.quietUntil.Store(0)
		case timeout == kvOperationTimeout && ctx.Err() != nil && caller.Err() == nil:
			k.quiet()
		}
	}
	if err := k.awaitConnection(ctx); err != nil {
		done(err)
		return nil, nil, err
	}
	return ctx, done, nil
}

func (k *KV) quiet() { k.quietUntil.Store(time.Now().Add(kvQuietPeriod).UnixNano()) }

func (k *KV) isQuiet() bool { return time.Now().UnixNano() < k.quietUntil.Load() }

func (k *KV) awaitConnection(ctx context.Context) error {
	for k.connected != nil && !k.connected() {
		if ctx.Err() == nil && k.isQuiet() {
			// Without a connection there is nothing to find out by waiting again.
			k.quiet()
			return fmt.Errorf("bucket %s cannot be reached: %w", k.bucket, context.DeadlineExceeded)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("bucket %s cannot be reached: %w", k.bucket, ctx.Err())
		case <-time.After(connectionCheck):
		}
	}
	return nil
}

// NewKV wraps the bucket handle.
func NewKV(bucket string, kv jetstream.KeyValue, opts ...KVOption) *KV {
	k := &KV{bucket: bucket, kv: kv}
	for _, opt := range opts {
		opt(k)
	}
	return k
}

// Origin returns the replica identifier written with values, empty when values are stored raw.
func (k *KV) Origin() string { return k.origin }

// wrap prepares a value for storage.
func (k *KV) wrap(value []byte, base uint64) ([]byte, error) {
	if k.origin == "" {
		return value, nil
	}
	return encodeEnvelope(k.origin, base, value)
}

// Get returns the live value for the identifier, or ErrNotFound.
func (k *KV) Get(ctx context.Context, id string) (_ Entry, err error) {
	ctx, done, err := k.request(ctx)
	if err != nil {
		return Entry{}, err
	}
	defer func() { done(err) }()
	key, err := EncodeKey(id)
	if err != nil {
		return Entry{}, err
	}
	entry, err := k.kv.Get(ctx, key)
	if err != nil {
		if errors.Is(err, jetstream.ErrKeyNotFound) {
			return Entry{}, ErrNotFound
		}
		return Entry{}, fmt.Errorf("failed to read %s from %s: %w", id, k.bucket, err)
	}
	return entryOf(id, entry), nil
}

// Create writes a value only if the key has no live value.
func (k *KV) Create(ctx context.Context, id string, value []byte) (_ uint64, err error) {
	ctx, done, err := k.request(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { done(err) }()
	key, err := EncodeKey(id)
	if err != nil {
		return 0, err
	}
	stored, err := k.wrap(value, 0)
	if err != nil {
		return 0, fmt.Errorf("failed to encode %s for %s: %w", id, k.bucket, err)
	}
	rev, err := k.kv.Create(ctx, key, stored)
	if err != nil {
		return 0, k.writeError("create", id, err)
	}
	return rev, nil
}

// CreateWithTTL writes a value only if the key has no live value, and the
// server removes it after ttl. The expiry is fixed at creation: an Update drops
// it, so a key that must expire again is deleted and created anew. It needs a
// bucket with a marker TTL.
func (k *KV) CreateWithTTL(ctx context.Context, id string, value []byte, ttl time.Duration) (_ uint64, err error) {
	ctx, done, err := k.request(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { done(err) }()
	key, err := EncodeKey(id)
	if err != nil {
		return 0, err
	}
	stored, err := k.wrap(value, 0)
	if err != nil {
		return 0, fmt.Errorf("failed to encode %s for %s: %w", id, k.bucket, err)
	}
	rev, err := k.kv.Create(ctx, key, stored, jetstream.KeyTTL(ttl))
	if err != nil {
		return 0, k.writeError("create", id, err)
	}
	return rev, nil
}

// CreateOnce writes a value only if the key was never written. Unlike Create it
// treats a delete marker as a write, so deleting a key does not reopen it.
func (k *KV) CreateOnce(ctx context.Context, id string, value []byte) (uint64, error) {
	// An expected revision of zero asks the server for a subject with no
	// message at all, markers included, where Create retries over a marker.
	return k.Update(ctx, id, value, 0)
}

// Update writes a value only if the key is still at the expected revision.
func (k *KV) Update(ctx context.Context, id string, value []byte, expected uint64) (_ uint64, err error) {
	ctx, done, err := k.request(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { done(err) }()
	key, err := EncodeKey(id)
	if err != nil {
		return 0, err
	}
	stored, err := k.wrap(value, expected)
	if err != nil {
		return 0, fmt.Errorf("failed to encode %s for %s: %w", id, k.bucket, err)
	}
	rev, err := k.kv.Update(ctx, key, stored, expected)
	if err != nil {
		return 0, k.writeError("update", id, err)
	}
	return rev, nil
}

// Delete removes the key only if it is still at the expected revision.
func (k *KV) Delete(ctx context.Context, id string, expected uint64) (err error) {
	ctx, done, err := k.request(ctx)
	if err != nil {
		return err
	}
	defer func() { done(err) }()
	key, err := EncodeKey(id)
	if err != nil {
		return err
	}
	if err := k.kv.Delete(ctx, key, jetstream.LastRevision(expected)); err != nil {
		return k.writeError("delete", id, err)
	}
	return nil
}

// deletedAt returns the revision of the delete marker a missing key has, or zero.
func (k *KV) deletedAt(ctx context.Context, id string) (_ uint64, err error) {
	ctx, done, err := k.request(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { done(err) }()
	key, err := EncodeKey(id)
	if err != nil {
		return 0, err
	}
	if leader, ok := k.kv.(*leaderKV); ok {
		entry, err := leader.last(ctx, key)
		if errors.Is(err, jetstream.ErrKeyNotFound) || err == nil && entry.op == jetstream.KeyValuePut {
			return 0, nil
		}
		if err != nil {
			return 0, fmt.Errorf("failed to read %s from %s: %w", id, k.bucket, err)
		}
		return entry.Revision(), nil
	}
	history, err := k.kv.History(ctx, key)
	if errors.Is(err, jetstream.ErrKeyNotFound) || err == nil && len(history) == 0 {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("failed to read the history of %s in %s: %w", id, k.bucket, err)
	}
	last := history[len(history)-1]
	if last.Operation() == jetstream.KeyValuePut {
		return 0, nil
	}
	return last.Revision(), nil
}

// List returns every live entry in key order. Keys deleted while listing are skipped.
func (k *KV) List(ctx context.Context) ([]Entry, error) {
	keys, err := k.kv.ListKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list keys of %s: %w", k.bucket, err)
	}
	defer func() { _ = keys.Stop() }()

	var entries []Entry
	for key := range keys.Keys() {
		id, err := DecodeKey(key)
		if err != nil {
			// Not written by this backend; leave it alone.
			continue
		}
		entry, err := k.kv.Get(ctx, key)
		if err != nil {
			if errors.Is(err, jetstream.ErrKeyNotFound) {
				continue
			}
			return nil, fmt.Errorf("failed to read %s from %s: %w", id, k.bucket, err)
		}
		entries = append(entries, entryOf(id, entry))
	}
	return entries, nil
}

// isRevisionConflict reports a write that lost to another one. Replicated buckets
// answer with a different code than single ones, and the client maps the codes to
// different errors depending on the operation.
func isRevisionConflict(err error) bool {
	if errors.Is(err, jetstream.ErrKeyExists) || errors.Is(err, jetstream.ErrKeyRevisionMismatch) {
		return true
	}
	var apiErr *jetstream.APIError
	return errors.As(err, &apiErr) &&
		(apiErr.ErrorCode == jetstream.JSErrCodeStreamWrongLastSequence || apiErr.ErrorCode == jetstream.JSErrCodeStreamWrongLastSequenceConstant)
}

func (k *KV) writeError(op, id string, err error) error {
	if isRevisionConflict(err) {
		return &ConflictError{Bucket: k.bucket, ID: id}
	}
	return fmt.Errorf("failed to %s %s in %s: %w", op, id, k.bucket, err)
}

func entryOf(id string, entry jetstream.KeyValueEntry) Entry {
	value, origin, base := decodeEnvelope(entry.Value())
	return Entry{ID: id, Value: value, Revision: entry.Revision(), Modified: entry.Created(), Origin: origin, Base: base}
}
