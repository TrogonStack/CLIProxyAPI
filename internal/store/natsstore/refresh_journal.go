package natsstore

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
	log "github.com/sirupsen/logrus"
)

// RefreshJournal keeps refresh grant claims and receipts in the refresh bucket.
// A claim is an atomic Create, so exactly one replica wins a grant, and the
// receipt replaces the pending marker with a revision compare-and-swap. Nothing
// here deletes, purges or expires an entry: an incomplete claim is never
// reclaimed, so a crash between claim and receipt reads back as pending and the
// grant is not replayed, exactly as with the file journal. Only the claimant
// can give a claim back, by releasing a grant it knows was not consumed.
type RefreshJournal struct {
	kv *KV

	mu sync.Mutex
	// unconfirmed holds, per grant, the claims this process wrote without
	// learning whether they landed. Their callers sent nothing, so a claim
	// found to have landed is still free to use.
	unconfirmed map[string]map[string]struct{}
	// held is the claim this process won per grant. Only that exact claim is
	// completed or released, never one another replica made since.
	held map[string]heldClaim
	// pendingGrace is how long a claim without a receipt counts as an exchange
	// still running somewhere, after which its outcome is taken as lost.
	pendingGrace time.Duration
	// inProgressWait is how long a caller waits for a replica that is exchanging
	// the same grant, so that it can use the result instead of failing.
	inProgressWait time.Duration
	// recordWait is how long a caller waits for the outcome of its exchange to be
	// recorded before recording goes on without it.
	recordWait time.Duration

	// recording counts outcomes and unused claims still being settled in the background.
	recording sync.WaitGroup
}

// releasedRefreshClaim marks a claim whose grant was not consumed. It is stored
// over the claim instead of deleting it, since a deleted entry counts as a claim.
const releasedRefreshClaim = `{"stage":"released"}`

var _ codex.RefreshJournal = (*RefreshJournal)(nil)

// NewRefreshJournal wraps the refresh bucket. The bucket must have no TTL, as
// BucketSpec describes; The startup probe checks that.
func NewRefreshJournal(kv *KV) *RefreshJournal {
	return &RefreshJournal{
		kv:           kv,
		unconfirmed:  make(map[string]map[string]struct{}),
		held:         make(map[string]heldClaim),
		pendingGrace: refreshPendingGrace,

		inProgressWait: refreshInProgressWait,
		recordWait:     refreshRecordWait,
	}
}

const (
	// refreshJournalRetryMin and refreshJournalRetryMax bound the pause between
	// attempts to record the outcome of an exchange that already happened.
	refreshJournalRetryMin = 100 * time.Millisecond
	refreshJournalRetryMax = 2 * time.Second
	// refreshPendingGrace outlasts a provider call and the retries that record
	// its outcome.
	refreshPendingGrace    = 2 * time.Minute
	refreshInProgressWait  = 20 * time.Second
	refreshInProgressCheck = 200 * time.Millisecond
	refreshRecordWait      = 10 * time.Second
	// refreshClaimCleanup bounds how long a claim nobody uses is chased after a
	// write that was not confirmed, and refreshClaimLanding how long such a
	// write may still be on its way.
	refreshClaimCleanup = 10 * time.Minute
	refreshClaimLanding = 30 * time.Second
)

// errRefreshInProgress reports a grant another replica is exchanging right now.
// The caller sent nothing and finds the outcome when it tries again.
var errRefreshInProgress = errors.New("another replica is refreshing this credential")

// pendingClaim is a claim without a receipt. The id tells one attempt from another.
type pendingClaim struct {
	Stage string `json:"stage"`
	Claim string `json:"claim,omitempty"`
}

func newPendingClaim() ([]byte, error) {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return nil, fmt.Errorf("failed to generate a refresh claim id: %w", err)
	}
	return json.Marshal(pendingClaim{Stage: "pending", Claim: hex.EncodeToString(id)})
}

func isPendingClaim(value []byte) bool {
	var claim pendingClaim
	return json.Unmarshal(value, &claim) == nil && claim.Stage == "pending"
}

// notClaimed reports a claim whose write could not be confirmed. The caller
// sends nothing, so the grant is untouched and the refresh can be tried again.
// If the claim did land it is released, or the other replicas would take it for
// an exchange whose outcome was lost.
func (j *RefreshJournal) notClaimed(key string, claim []byte, err error) error {
	j.mu.Lock()
	if j.unconfirmed[key] == nil {
		j.unconfirmed[key] = make(map[string]struct{})
	}
	j.unconfirmed[key][string(claim)] = struct{}{}
	j.mu.Unlock()
	j.recording.Add(1)
	go func() {
		defer j.recording.Done()
		j.releaseUnused(key, claim)
	}()
	return &codex.RefreshPreSendError{Stage: "claim", Cause: err}
}

func (j *RefreshJournal) isUnconfirmed(key string, claim []byte) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	_, ok := j.unconfirmed[key][string(claim)]
	return ok
}

// won records the claim this process holds from now on.
func (j *RefreshJournal) won(key string, claim []byte, revision uint64) {
	j.mu.Lock()
	defer j.mu.Unlock()
	delete(j.unconfirmed, key)
	j.held[key] = heldClaim{value: claim, revision: revision}
}

// heldClaim is a claim with the revision it was stored at.
type heldClaim struct {
	value    []byte
	revision uint64
}

func (j *RefreshJournal) heldClaim(key string) (heldClaim, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	claim, ok := j.held[key]
	return claim, ok
}

// settled forgets a claim, unless the grant was claimed anew since.
func (j *RefreshJournal) settled(key string, claim heldClaim) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.held[key].revision == claim.revision {
		delete(j.held, key)
	}
}

// releaseUnused gives back a claim whose caller sent nothing, once the bucket
// can be reached and only if the claim is the one stored.
func (j *RefreshJournal) releaseUnused(key string, claim []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), refreshClaimCleanup)
	defer cancel()
	// Counted from the first answer: the write may land once the bucket is back.
	var answered time.Time
	_ = untilRecorded(ctx, func() (bool, error) {
		attempt, cancelAttempt := context.WithTimeout(ctx, refreshClaimLanding)
		defer cancelAttempt()
		entry, err := j.kv.Get(attempt, key)
		if errors.Is(err, ErrNotFound) {
			if answered.IsZero() {
				answered = time.Now()
			}
			return time.Since(answered) < refreshClaimLanding, err
		}
		if err != nil {
			return true, err
		}
		if !bytes.Equal(entry.Value, claim) {
			return false, nil
		}
		_, err = j.kv.Update(attempt, key, []byte(releasedRefreshClaim), entry.Revision)
		return true, err
	})
}

// record stores the outcome of an exchange. It reports an outcome that cannot be
// stored, but not one that is merely late: that one is stored in the background.
func (j *RefreshJournal) record(ctx context.Context, key string, claim heldClaim, attempt func(context.Context) (retry bool, err error)) error {
	late := false
	run := func(ctx context.Context) error {
		return untilRecorded(ctx, func() (bool, error) {
			retry, err := attempt(ctx)
			late = retry
			return retry, err
		})
	}
	waitCtx, cancel := context.WithTimeout(ctx, j.recordWait)
	err := run(waitCtx)
	cancel()
	if err == nil || !late {
		j.settled(key, claim)
		return err
	}
	log.WithError(err).Warn("nats store: a refresh outcome is not recorded yet, recording it in the background")
	j.recording.Add(1)
	go func() {
		defer j.recording.Done()
		defer j.settled(key, claim)
		if err := run(context.Background()); err != nil {
			log.WithError(err).Error("nats store: a refresh outcome could not be recorded")
		}
	}()
	return nil
}

// flush waits for outcomes still being recorded, for at most timeout.
func (j *RefreshJournal) flush(timeout time.Duration) {
	done := make(chan struct{})
	go func() { j.recording.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(timeout):
	}
}

// untilRecorded repeats record while the bucket is unavailable, until ctx ends.
// The exchange already happened, so giving up early would lose its outcome.
func untilRecorded(ctx context.Context, record func() (retry bool, err error)) error {
	pause := refreshJournalRetryMin
	for {
		retry, err := record()
		if err == nil || !retry || errors.Is(err, nats.ErrConnectionClosed) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(pause):
		}
		pause = min(pause*2, refreshJournalRetryMax)
	}
}

// validRefreshKey accepts only the sha256 hex digest codex.refreshGrantKey
// produces, so a malformed key cannot name another entry.
func validRefreshKey(key string) error {
	if len(key) != 64 {
		return fmt.Errorf("invalid refresh journal key")
	}
	for _, char := range key {
		if !(char >= '0' && char <= '9' || char >= 'a' && char <= 'f') {
			return fmt.Errorf("invalid refresh journal key")
		}
	}
	return nil
}

// RefreshClaim records the grant as consumed. It reports false when another
// claim, completed or not, already exists. A delete marker counts as a claim,
// so a key someone deleted cannot be claimed again; the grant then reads back
// as an unresolved outcome rather than as unclaimed. A claim made moments ago is
// an exchange still running elsewhere, and a claim that could not be confirmed
// is not used: both are failures to retry, since this caller sent nothing.
func (j *RefreshJournal) RefreshClaim(ctx context.Context, key string) (bool, error) {
	if err := validRefreshKey(key); err != nil {
		return false, err
	}
	claim, err := newPendingClaim()
	if err != nil {
		return false, &codex.RefreshPreSendError{Stage: "claim", Cause: err}
	}
	revision, err := j.kv.CreateOnce(ctx, key, claim)
	if err == nil {
		j.won(key, claim, revision)
		return true, nil
	}
	if !errors.Is(err, ErrConflict) {
		return false, j.notClaimed(key, claim, err)
	}
	for {
		entry, err := j.awaitOutcome(ctx, key)
		if errors.Is(err, ErrNotFound) {
			return false, nil
		}
		if err != nil {
			return false, &codex.RefreshPreSendError{Stage: "claim", Cause: err}
		}
		if !bytes.Equal(entry.Value, []byte(releasedRefreshClaim)) && !j.isUnconfirmed(key, entry.Value) {
			return false, nil
		}
		revision, err := j.kv.Update(ctx, key, claim, entry.Revision)
		if err == nil {
			j.won(key, claim, revision)
			return true, nil
		}
		// A conflict means the entry just changed, possibly to released by this
		// replica's own cleanup, so it is looked at again.
		if !errors.Is(err, ErrConflict) {
			return false, j.notClaimed(key, claim, err)
		}
	}
}

// awaitOutcome reads the entry of a grant. While another replica is exchanging it, the
// call waits for the outcome, and fails with errRefreshInProgress when that takes too
// long. A claim older than the grace period is returned as it is: its outcome is lost.
func (j *RefreshJournal) awaitOutcome(ctx context.Context, key string) (Entry, error) {
	waitUntil := time.Now().Add(j.inProgressWait)
	for {
		entry, err := j.kv.Get(ctx, key)
		if err != nil || !isPendingClaim(entry.Value) || j.isUnconfirmed(key, entry.Value) || time.Since(entry.Modified) >= j.pendingGrace {
			return entry, err
		}
		if !time.Now().Before(waitUntil) {
			return Entry{}, errRefreshInProgress
		}
		select {
		case <-ctx.Done():
			return Entry{}, errRefreshInProgress
		case <-time.After(refreshInProgressCheck):
		}
	}
}

// RefreshRead returns the receipt, the pending marker for a claim whose outcome was
// lost, or nil when the grant was never claimed or its claim was released. A caller
// following receipts can arrive at a grant that is being exchanged right now, which it
// must not take for a lost one, so that exchange is waited for.
func (j *RefreshJournal) RefreshRead(ctx context.Context, key string) ([]byte, error) {
	if err := validRefreshKey(key); err != nil {
		return nil, err
	}
	entry, err := j.awaitOutcome(ctx, key)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		// Reading sends nothing, so the caller can simply try again.
		return nil, &codex.RefreshPreSendError{Stage: "receipt-read", Cause: err}
	}
	// The caller of an unconfirmed claim sent nothing, so its grant is as good as unclaimed.
	if bytes.Equal(entry.Value, []byte(releasedRefreshClaim)) || j.isUnconfirmed(key, entry.Value) {
		return nil, nil
	}
	if isPendingClaim(entry.Value) {
		return []byte(codex.PendingRefreshReceipt), nil
	}
	return entry.Value, nil
}

// RefreshComplete saves the receipt over the pending claim. It fails when the
// claim is missing or already completed, and never overwrites a receipt. While
// the bucket is unavailable it keeps trying, after a while in the background: the
// caller holds the only copy of the new tokens and must not be made to drop them.
func (j *RefreshJournal) RefreshComplete(ctx context.Context, key string, receipt []byte) error {
	if err := validRefreshKey(key); err != nil {
		return err
	}
	claim, ok := j.heldClaim(key)
	if !ok {
		return fmt.Errorf("refresh receipt claim missing")
	}
	return j.record(ctx, key, claim, func(ctx context.Context) (bool, error) {
		// Only this process writes over its claim, so a write at that revision needs no
		// read first. One is made to find out why it was refused.
		_, err := j.kv.Update(ctx, key, receipt, claim.revision)
		if !errors.Is(err, ErrConflict) {
			return true, err
		}
		entry, err := j.kv.Get(ctx, key)
		if errors.Is(err, ErrNotFound) {
			return false, fmt.Errorf("refresh receipt claim missing")
		}
		if err != nil {
			return true, err
		}
		if bytes.Equal(entry.Value, receipt) {
			// An earlier attempt landed without its confirmation arriving.
			return false, nil
		}
		if !bytes.Equal(entry.Value, claim.value) {
			return false, fmt.Errorf("refresh receipt already completed")
		}
		return true, &ConflictError{Bucket: j.kv.bucket, ID: key}
	})
}

// RefreshRelease gives back the claim this process holds on a grant that was not
// consumed, so the grant can be claimed again. It does nothing without a claim.
// While the bucket is unavailable it keeps trying, after a while in the background.
func (j *RefreshJournal) RefreshRelease(ctx context.Context, key string) error {
	if err := validRefreshKey(key); err != nil {
		return err
	}
	claim, ok := j.heldClaim(key)
	if !ok {
		return nil
	}
	return j.record(ctx, key, claim, func(ctx context.Context) (bool, error) {
		_, err := j.kv.Update(ctx, key, []byte(releasedRefreshClaim), claim.revision)
		if !errors.Is(err, ErrConflict) {
			return true, err
		}
		entry, err := j.kv.Get(ctx, key)
		if errors.Is(err, ErrNotFound) {
			return false, nil
		}
		if err != nil {
			return true, err
		}
		if !bytes.Equal(entry.Value, claim.value) {
			// An earlier attempt landed, and the grant may be claimed again already.
			return false, nil
		}
		return true, &ConflictError{Bucket: j.kv.bucket, ID: key}
	})
}

// The store is the refresh journal of the credentials it holds, so the codex
// refresh and the conductor find it without knowing about NATS.

// RefreshClaim records the grant as consumed, see RefreshJournal.
func (s *Store) RefreshClaim(ctx context.Context, key string) (bool, error) {
	return s.journal.RefreshClaim(ctx, key)
}

// RefreshRead returns the receipt of a claimed grant, see RefreshJournal.
func (s *Store) RefreshRead(ctx context.Context, key string) ([]byte, error) {
	return s.journal.RefreshRead(ctx, key)
}

// RefreshComplete saves the receipt of a claimed grant, see RefreshJournal.
func (s *Store) RefreshComplete(ctx context.Context, key string, receipt []byte) error {
	return s.journal.RefreshComplete(ctx, key, receipt)
}

// RefreshRelease gives back a claim whose grant was not consumed, see RefreshJournal.
func (s *Store) RefreshRelease(ctx context.Context, key string) error {
	return s.journal.RefreshRelease(ctx, key)
}

// SharesRefreshJournal reports that every replica of the bucket claims in one
// journal, so the conductor guards every single-use provider with it.
func (s *Store) SharesRefreshJournal() bool { return true }
