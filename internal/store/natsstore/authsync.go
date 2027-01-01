package natsstore

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	log "github.com/sirupsen/logrus"
)

// applyEvent mirrors a watched bucket event into the spool, where the file
// watcher and synthesizer pick it up like any other edit.
func (s *AuthStore) applyEvent(ev Event) {
	if ev.Synced {
		s.prune(ev.Initial, ev.InitialMax)
		return
	}
	if ev.Change == nil {
		return
	}
	change := *ev.Change
	s.whenFree(change.ID, func() {
		if err := s.applyChange(change); err != nil {
			log.WithError(err).Warnf("nats store: failed to apply auth %s to the spool", change.ID)
		}
	})
}

// changeQueue keeps the order of the changes to one credential while it is busy. A
// deletion ends what came before it, so it must not trade places with a recreation.
type changeQueue struct {
	mu      sync.Mutex
	waiting []func()
	running bool
}

// whenFree runs do at once, or in the background while the credential is busy, so one
// slow save does not hold up the changes to all others.
func (s *AuthStore) whenFree(id string, do func()) {
	e := s.entry(id)
	q := &e.changes
	q.mu.Lock()
	if !q.running && e.mu.TryLock() {
		e.mu.Unlock()
		q.mu.Unlock()
		do()
		return
	}
	defer q.mu.Unlock()
	q.waiting = append(q.waiting, do)
	if !q.running {
		q.running = true
		go q.run()
	}
}

func (q *changeQueue) run() {
	for {
		q.mu.Lock()
		if len(q.waiting) == 0 {
			q.running = false
			q.mu.Unlock()
			return
		}
		do := q.waiting[0]
		q.waiting = q.waiting[1:]
		q.mu.Unlock()
		do()
	}
}

// applyChange writes or removes one credential file. A change at or below the
// highest revision already seen is dropped, which orders replays and discards
// the bucket echoing this store's own writes.
func (s *AuthStore) applyChange(change Change) error {
	path, err := s.absoluteAuthPath(change.ID)
	if err != nil {
		return err
	}
	e := s.entry(change.ID)
	e.mu.Lock()
	defer e.mu.Unlock()
	// Storing a held credential takes what others stored in the meantime into account.
	// A deletion ends it.
	if change.Revision <= e.floor || e.held != nil && !change.Deleted {
		return nil
	}
	if change.Deleted {
		e.floor = change.Revision
		e.noteDeleted()
		return removeSpoolFile(path)
	}
	// The spool already holds what this replica wrote, and may hold a newer
	// local edit that rewriting it would lose.
	own := change.Origin != "" && change.Origin == s.kv.Origin()
	if !own {
		if err := writeSpoolFile(path, change.Value); err != nil {
			return err
		}
	}
	e.noteStored(change.Revision, change.Value)
	return nil
}

// prune forgets credentials the bucket no longer holds. A delete that happened
// while the watch was down leaves no event behind once its marker is gone, so
// the replay is compared with what this store last saw. A credential written
// after the replay was taken is newer than every replayed revision and stays.
func (s *AuthStore) prune(initial map[string]struct{}, initialMax uint64) {
	for _, id := range s.knownIDs() {
		if _, ok := initial[id]; !ok {
			s.whenFree(id, func() { s.pruneOne(id, initialMax) })
		}
	}
}

func (s *AuthStore) pruneOne(id string, initialMax uint64) {
	path, err := s.absoluteAuthPath(id)
	if err != nil {
		return
	}
	s.withEntry(id, func(e *authEntry) {
		if e.revision == 0 || e.revision > initialMax || e.held != nil {
			return
		}
		e.noteDeleted()
		if err := removeSpoolFile(path); err != nil {
			log.WithError(err).Warnf("nats store: failed to remove auth %s from the spool", id)
		}
	})
}

// writeSpoolFile replaces a spool file unless it already holds the bytes, so a
// repeated value produces no file event for the watcher to react to.
func writeSpoolFile(path string, data []byte) error {
	if current, err := os.ReadFile(path); err == nil && bytes.Equal(current, data) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return writeFileAtomic(path, data)
}

func removeSpoolFile(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
