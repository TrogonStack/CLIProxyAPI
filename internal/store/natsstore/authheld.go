package natsstore

import (
	"bytes"
	"context"
	"errors"
	"os"
	"time"

	log "github.com/sirupsen/logrus"
)

// heldRetryInterval is how often credentials an outage held back are tried again.
const heldRetryInterval = 2 * time.Second

// retryHeld stores held credentials until ctx ends.
func (s *AuthStore) retryHeld(ctx context.Context) {
	ticker := time.NewTicker(heldRetryInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.storeAllHeld(ctx)
		}
	}
}

// flushHeld makes a last attempt to store held credentials.
func (s *AuthStore) flushHeld(timeout time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	for ctx.Err() == nil && !s.storeAllHeld(ctx) {
		select {
		case <-ctx.Done():
		case <-time.After(refreshJournalRetryMin):
		}
	}
}

// storeAllHeld tries every held credential once and reports whether none is left.
func (s *AuthStore) storeAllHeld(ctx context.Context) bool {
	for _, id := range s.knownIDs() {
		var err error
		s.withEntry(id, func(e *authEntry) { err = s.storeHeld(ctx, id, e) })
		if err != nil {
			// The bucket is most likely still out of reach, so the others can wait too.
			log.WithError(err).Debugf("nats store: auth %s is still not stored", id)
			return false
		}
	}
	return true
}

// storeHeld stores the held credential, if there is one. What other replicas stored in
// the meantime is merged, a deletion wins, and so do other credentials: this replica was
// cut off and acted on older knowledge. It expects e.mu to be held.
func (s *AuthStore) storeHeld(ctx context.Context, id string, e *authEntry) error {
	if e.held == nil {
		return nil
	}
	path, err := s.absoluteAuthPath(id)
	if err != nil {
		e.held = nil
		return nil
	}
	for attempt := range maxSaveAttempts {
		held := *e.held
		current, err := s.kv.Get(ctx, id)
		missing := errors.Is(err, ErrNotFound)
		if err != nil && !missing {
			return err
		}
		gone := missing && held.baseRevision != 0
		if missing && !gone {
			// Creating it may have worked without this replica learning about it, so
			// somebody can have deleted it since.
			deleted, err := s.kv.deletedAt(ctx, id)
			if err != nil {
				return err
			}
			gone = deleted > e.floor
		}
		if gone {
			log.Warnf("nats store: auth %s was deleted while it could not be stored, dropping the update", id)
			e.noteDeleted()
			return removeSpoolFile(path)
		}
		data := held.data
		if current.Revision != held.baseRevision {
			merged, ok := held.merge(current.Value)
			if !ok {
				if !sameJSON(held.data, current.Value) {
					log.Warnf("nats store: auth %s was replaced while it could not be stored, keeping the stored credentials", id)
				}
				e.noteStored(current.Revision, current.Value)
				return replaceSpoolFile(path, held.data, current.Value)
			}
			data = merged
		}
		rev := current.Revision
		if missing || !sameJSON(current.Value, data) {
			rev, err = s.write(ctx, id, data, current.Revision)
			if errors.Is(err, ErrConflict) {
				afterConflict(ctx, attempt)
				continue
			}
			if err != nil {
				return err
			}
		}
		e.noteStored(rev, data)
		log.Infof("nats store: auth %s is stored after an interruption", id)
		return replaceSpoolFile(path, held.data, data)
	}
	return &ConflictError{Bucket: s.kv.bucket, ID: id}
}

// replaceSpoolFile writes data over a spool file that still holds expected. A file that
// changed since is an edit the watcher is about to hand over.
func replaceSpoolFile(path string, expected, data []byte) error {
	current, err := os.ReadFile(path)
	if err == nil && !bytes.Equal(current, expected) {
		return nil
	}
	return writeSpoolFile(path, data)
}
