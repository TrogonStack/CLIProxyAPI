package natsstore

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/nats-io/nats.go/jetstream"
)

// leaderKV reads from the leader of the bucket's stream. The client lets any server of
// the cluster answer, and one that is behind still has the value before the last write
// or none at all. Taken for the truth, that undoes a token rotation.
type leaderKV struct {
	jetstream.KeyValue
	stream jetstream.Stream
}

func readFromLeader(ctx context.Context, js jetstream.JetStream, kv jetstream.KeyValue) (jetstream.KeyValue, error) {
	stream, err := js.Stream(ctx, kvStreamName(kv.Bucket()))
	if err != nil {
		return nil, fmt.Errorf("failed to read stream of bucket %s: %w", kv.Bucket(), err)
	}
	// The client picks who answers by this copy of the configuration, which belongs to
	// this handle alone. The bucket itself is not changed.
	stream.CachedInfo().Config.AllowDirect = false
	return &leaderKV{KeyValue: kv, stream: stream}, nil
}

// last returns the latest entry of a key, which can be a delete marker.
func (l *leaderKV) last(ctx context.Context, key string) (*leaderEntry, error) {
	msg, err := l.stream.GetLastMsgForSubject(ctx, "$KV."+l.Bucket()+"."+key)
	if errors.Is(err, jetstream.ErrMsgNotFound) {
		return nil, jetstream.ErrKeyNotFound
	}
	if err != nil {
		return nil, err
	}
	entry := &leaderEntry{bucket: l.Bucket(), key: key, msg: msg, op: jetstream.KeyValuePut}
	switch msg.Header.Get("KV-Operation") {
	case "DEL":
		entry.op = jetstream.KeyValueDelete
	case "PURGE":
		entry.op = jetstream.KeyValuePurge
	case "":
		// The server leaves a marker of its own where a message expired.
		if msg.Header.Get(jetstream.MarkerReasonHeader) != "" {
			entry.op = jetstream.KeyValuePurge
		}
	}
	return entry, nil
}

func (l *leaderKV) Get(ctx context.Context, key string) (jetstream.KeyValueEntry, error) {
	entry, err := l.last(ctx, key)
	if err != nil {
		return nil, err
	}
	if entry.op != jetstream.KeyValuePut {
		return nil, jetstream.ErrKeyNotFound
	}
	return entry, nil
}

// Create writes over a delete marker like the client does, but looks for it on the leader.
func (l *leaderKV) Create(ctx context.Context, key string, value []byte, opts ...jetstream.KVCreateOpt) (uint64, error) {
	if len(opts) > 0 {
		return l.KeyValue.Create(ctx, key, value, opts...)
	}
	revision, err := l.Update(ctx, key, value, 0)
	if !isRevisionConflict(err) {
		return revision, err
	}
	err = keyExists(err)
	entry, errLast := l.last(ctx, key)
	if errLast != nil || entry.op == jetstream.KeyValuePut {
		return 0, err
	}
	if revision, err = l.Update(ctx, key, value, entry.Revision()); isRevisionConflict(err) {
		err = keyExists(err)
	}
	return revision, err
}

// keyExists reports a refused create as the client does, whichever code the server used.
func keyExists(err error) error {
	if errors.Is(err, jetstream.ErrKeyExists) {
		return err
	}
	return fmt.Errorf("%w: %w", jetstream.ErrKeyExists, err)
}

type leaderEntry struct {
	bucket, key string
	msg         *jetstream.RawStreamMsg
	op          jetstream.KeyValueOp
}

func (e *leaderEntry) Bucket() string                  { return e.bucket }
func (e *leaderEntry) Key() string                     { return e.key }
func (e *leaderEntry) Value() []byte                   { return e.msg.Data }
func (e *leaderEntry) Revision() uint64                { return e.msg.Sequence }
func (e *leaderEntry) Created() time.Time              { return e.msg.Time }
func (e *leaderEntry) Delta() uint64                   { return 0 }
func (e *leaderEntry) Operation() jetstream.KeyValueOp { return e.op }
