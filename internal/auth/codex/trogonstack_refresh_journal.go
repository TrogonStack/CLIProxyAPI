package codex

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/MoeForge/moego/ojson"
)

// RefreshJournalFromContext returns the journal a caller bound with
// WithRefreshJournal. Providers without a journal of their own refresh with no
// claim unless one is bound, so a store opts them in rather than changing them.
func RefreshJournalFromContext(ctx context.Context) (RefreshJournal, bool) {
	journal, ok := ctx.Value(refreshJournalContextKey{}).(RefreshJournal)
	return journal, ok && journal != nil
}

// completeClaimedRefresh runs the exchange of a grant claimed under key and
// saves its outcome, or gives the claim back when the grant was not consumed.
func completeClaimedRefresh[T any](ctx context.Context, journal RefreshJournal, key string, run func() (T, error)) (T, error) {
	var zero T
	value, errRun := run()
	completeCtx, cancelComplete := context.WithTimeout(context.WithoutCancel(ctx), codexRefreshTimeout)
	defer cancelComplete()
	if errRun != nil && (IsRefreshPreSendError(errRun) || isRefreshDeclined(errRun)) {
		if errRelease := journal.RefreshRelease(completeCtx, key); errRelease != nil {
			return zero, errors.Join(errRun, &RefreshOutcomeUnknownError{Stage: "claim-release", Cause: errRelease})
		}
		return zero, errRun
	}
	doc := ojson.NewDoc(nil)
	var errSet error
	if errRun == nil {
		errSet = doc.Set("value", value)
	} else {
		var outcome *RefreshOutcomeUnknownError
		if errors.As(errRun, &outcome) {
			errSet = doc.Set("stage", outcome.Stage)
		} else {
			errSet = doc.Set("rejected", refreshRejectionCode(errRun))
		}
	}
	if errSet != nil {
		return zero, &RefreshOutcomeUnknownError{Stage: "receipt-encode", Cause: errSet}
	}
	// Use an independent acquisition context for the receipt, just as for the
	// exchange itself. Caller cancellation must not discard a successful rotation.
	if errComplete := journal.RefreshComplete(completeCtx, key, doc.Bytes()); errComplete != nil {
		return zero, errors.Join(errRun, &RefreshOutcomeUnknownError{Stage: "receipt-write", Cause: errComplete})
	}
	return value, errRun
}

// RefreshBaseline is the access token a caller of JournalRefresh wants replaced.
type RefreshBaseline struct {
	AccessToken string
	Expiry      time.Time
}

type refreshBaselineContextKey struct{}

// WithRefreshBaseline tells JournalRefresh which tokens the caller holds, so it
// can tell a caller that missed a refresh from one asking for the next.
func WithRefreshBaseline(ctx context.Context, baseline RefreshBaseline) context.Context {
	return context.WithValue(ctx, refreshBaselineContextKey{}, baseline)
}

// JournalRefresh runs one refresh of grant under the journal for any provider.
// The claim is recorded before run sends anything and the receipt is saved after
// it, so a response lost in between leaves a pending claim that no replica
// replays; late callers are served from the receipt chain. clientID keeps the
// grant digests of different providers apart. Its receipts need the same shape
// codex writes: value.access_token, value.expired as RFC 3339 and
// value.refresh_token for rotation, which decode turns back into T.
//
// A receipt that brings no new grant proves the provider does not rotate it.
// The grant is then refreshed again under a claim named by the access token
// being replaced, so replicas still send it once per refresh.
func JournalRefresh[T any](ctx context.Context, journal RefreshJournal, clientID, grant string, run func() (T, error), decode func(ojson.Result) (T, error)) (T, error) {
	var zero, latest T
	var latestExpires string
	baseline, _ := ctx.Value(refreshBaselineContextKey{}).(RefreshBaseline)
	current, key := grant, refreshGrantKey(clientID, grant)
	mayClaim, haveLatest := true, false
	seen := make(map[string]bool)
	for range 1024 {
		seen[key] = true
		if mayClaim {
			claimed, errClaim := journal.RefreshClaim(ctx, key)
			if errClaim != nil {
				if IsRefreshPreSendError(errClaim) {
					return zero, errClaim
				}
				return zero, &RefreshOutcomeUnknownError{Stage: "claim", Cause: errClaim}
			}
			if claimed {
				return completeClaimedRefresh(ctx, journal, key, run)
			}
		}
		receipt, errRead := journal.RefreshRead(ctx, key)
		if errRead != nil {
			// Reading sends nothing, so the caller can simply try again.
			return zero, &RefreshPreSendError{Stage: "receipt-read", Cause: errRead}
		}
		if len(receipt) == 0 {
			if haveLatest {
				return usableRefreshReceipt(latest, latestExpires)
			}
			return zero, &RefreshPreSendError{Stage: "claim-released"}
		}
		if !ojson.ValidBytes(receipt) {
			return zero, &RefreshOutcomeUnknownError{Stage: "pending"}
		}
		doc := ojson.ParseBytes(receipt)
		if stage := doc.Get("stage").String(); stage != "" {
			return zero, &RefreshOutcomeUnknownError{Stage: stage}
		}
		if code := doc.Get("rejected").String(); code != "" {
			return zero, fmt.Errorf("token refresh rejected: %s", code)
		}
		value, errDecode := decode(doc.Get("value"))
		if errDecode != nil {
			return zero, &RefreshOutcomeUnknownError{Stage: "receipt-decode", Cause: errDecode}
		}
		latest, latestExpires, haveLatest = value, doc.Get("value.expired").String(), true

		if next := doc.Get("value.refresh_token").String(); next != "" && next != current {
			current, key, mayClaim = next, refreshGrantKey(clientID, next), false
			continue
		}
		replaced := doc.Get("value.access_token").String()
		expiry, _ := time.Parse(time.RFC3339, latestExpires)
		if baseline.AccessToken != "" && baseline.AccessToken != replaced && !baseline.Expiry.IsZero() && !baseline.Expiry.Before(expiry) {
			// The caller is past this receipt; go straight to its own refresh.
			replaced = baseline.AccessToken
		}
		key = refreshGrantKey(clientID, current+"\x00"+replaced)
		if seen[key] {
			// The provider issued the same access token again, so only the
			// expiry tells this refresh from the one before it.
			if expiry.After(time.Now()) && baseline.AccessToken != replaced {
				return latest, nil
			}
			if key = refreshGrantKey(clientID, current+"\x00"+replaced+"\x00"+latestExpires); seen[key] {
				return zero, &RefreshOutcomeUnknownError{Stage: "receipt-cycle"}
			}
		}
		// Only the grant the caller holds can be sent, and only when the tokens
		// of this receipt are the ones being replaced or are no longer usable.
		mayClaim = current == grant && (baseline.AccessToken == replaced || !expiry.After(time.Now()))
	}
	return zero, &RefreshOutcomeUnknownError{Stage: "receipt-chain-limit"}
}

// RefreshStatusError is a token endpoint answer other than success. It reads as
// its cause and carries the status, which tells a declined refresh from a lost one.
type RefreshStatusError struct {
	Status int
	Cause  error
}

func (e *RefreshStatusError) Error() string { return e.Cause.Error() }

func (e *RefreshStatusError) Unwrap() error { return e.Cause }

func (e *RefreshStatusError) StatusCode() int { return e.Status }

// refreshDeclinedError marks a refresh the provider answered without issuing
// tokens. It reads as its cause.
type refreshDeclinedError struct{ cause error }

func (e *refreshDeclinedError) Error() string { return e.cause.Error() }

func (e *refreshDeclinedError) Unwrap() error { return e.cause }

func isRefreshDeclined(err error) bool {
	var declined *refreshDeclinedError
	return errors.As(err, &declined)
}

// QualifyRefreshOutcome says what a failed refresh means for its claim. A known
// rejection of the grant is final. A provider that was never reached, or that
// answered with an error status, issued no tokens, so nothing can be lost by
// sending the grant again and the claim is given back. Anything else, a
// connection lost after sending or an unreadable success, may have consumed the
// grant and becomes an unknown outcome at stage instead of being replayed.
func QualifyRefreshOutcome(stage string, err error) error {
	if err == nil || IsRefreshOutcomeUnknown(err) || IsRefreshPreSendError(err) || isNonRetryableRefreshErr(err) {
		return err
	}
	if isTypedPreConnectRefreshError(err) {
		return &RefreshPreSendError{Stage: "connect", Cause: err}
	}
	var answered interface{ StatusCode() int }
	if errors.As(err, &answered) && answered.StatusCode() >= http.StatusMultipleChoices {
		return &refreshDeclinedError{cause: err}
	}
	return &RefreshOutcomeUnknownError{Stage: stage, Cause: err}
}

// NewMemoryRefreshJournal returns a journal that lives only in this process, for
// direct SDK callers and tests; it protects against replay within the process
// and never across replicas.
func NewMemoryRefreshJournal() RefreshJournal { return &memoryRefreshJournal{} }
