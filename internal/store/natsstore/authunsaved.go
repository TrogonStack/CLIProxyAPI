package natsstore

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// unsavedRetryInterval is how often credentials an outage held back are tried again.
const unsavedRetryInterval = 2 * time.Second

// unsavedAuth is a rendered credential that could not be stored.
type unsavedAuth struct {
	data []byte
	// revision is the stored revision the credential was rendered over.
	revision uint64
	// replacement marks an upload or a sign-in, which wins over what is stored.
	replacement bool
}

// keepUnsaved remembers a credential whose save failed. The manager does not save it
// again by itself, and the spool is rebuilt on the next start. It expects s.mu to be held.
func (s *AuthStore) keepUnsaved(id string, data []byte, replacement bool) {
	s.unsaved[id] = unsavedAuth{data: data, revision: s.revisions[id], replacement: replacement}
}

// retryUnsaved stores held back credentials until ctx ends.
func (s *AuthStore) retryUnsaved(ctx context.Context) {
	ticker := time.NewTicker(unsavedRetryInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.storeUnsaved(ctx)
		}
	}
}

// flushUnsaved makes a last attempt to store held back credentials.
func (s *AuthStore) flushUnsaved(timeout time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	for ctx.Err() == nil && !s.storeUnsaved(ctx) {
		select {
		case <-ctx.Done():
		case <-time.After(refreshJournalRetryMin):
		}
	}
}

// storeUnsaved tries every held back credential once and reports whether none is left.
func (s *AuthStore) storeUnsaved(ctx context.Context) bool {
	s.mu.Lock()
	ids := make([]string, 0, len(s.unsaved))
	for id := range s.unsaved {
		ids = append(ids, id)
	}
	s.mu.Unlock()
	for _, id := range ids {
		if err := s.storeUnsavedOne(ctx, id); err != nil {
			// The bucket is most likely still unreachable, so the others can wait too.
			log.WithError(err).Debugf("nats store: auth %s is still not stored", id)
			return false
		}
	}
	return true
}

func (s *AuthStore) storeUnsavedOne(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	held, ok := s.unsaved[id]
	if !ok {
		return nil
	}
	path, err := s.absoluteAuthPath(id)
	if err != nil {
		delete(s.unsaved, id)
		return nil
	}
	current, err := s.kv.Get(ctx, id)
	if errors.Is(err, ErrNotFound) {
		if held.revision != 0 && !held.replacement {
			// It was deleted in the meantime, which wins over a routine save.
			delete(s.unsaved, id)
			delete(s.revisions, id)
			s.deleted[id] = struct{}{}
			return s.dropSpoolFile(path)
		}
		rev, err := s.kv.Create(ctx, id, held.data)
		if err != nil {
			return err
		}
		s.stored(id, rev, held.data)
		return writeSpoolFile(path, held.data)
	}
	if err != nil {
		return err
	}
	data := held.data
	if current.Revision != held.revision && !held.replacement {
		if data = s.mergeUnsaved(id, held.data, current.Value); data == nil {
			log.Warnf("nats store: auth %s was replaced while it could not be stored, keeping the stored credentials", id)
			s.stored(id, current.Revision, current.Value)
			return writeSpoolFile(path, current.Value)
		}
	}
	if !sameJSON(current.Value, data) {
		rev, err := s.kv.Update(ctx, id, data, current.Revision)
		if err != nil {
			return err
		}
		current.Revision = rev
	}
	s.stored(id, current.Revision, data)
	log.Infof("nats store: auth %s is stored after an interruption", id)
	return writeSpoolFile(path, data)
}

// mergeUnsaved puts the held back tokens into the value another replica stored in the
// meantime. It returns nil when that value holds other credentials than the ones the
// held back tokens were refreshed from. It expects s.mu to be held.
func (s *AuthStore) mergeUnsaved(id string, held, stored []byte) []byte {
	var mine, theirs map[string]any
	if json.Unmarshal(held, &mine) != nil || json.Unmarshal(stored, &theirs) != nil {
		return nil
	}
	from, to := tokenDigest(theirs), tokenDigest(mine)
	if from != to {
		if history := s.tokens[id]; history == nil || !history.builtOn(to, from) {
			return nil
		}
	}
	auth := &cliproxyauth.Auth{Metadata: theirs}
	if adoptTokens(auth, held) != nil {
		return nil
	}
	merged, err := json.Marshal(auth.Metadata)
	if err != nil {
		return nil
	}
	return merged
}
