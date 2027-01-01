package auth

import (
	"context"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
)

// policyExecutor is only inspected for its policy, so no method is ever called.
type policyExecutor struct {
	ProviderExecutor
}

type noneExecutor struct{ policyExecutor }

func (noneExecutor) GrantPolicy() GrantPolicy { return RefreshNone }

// plainStore is a store with no journal at all.
type plainStore struct{ Store }

// codexJournalStore is a store that only ever journaled Codex.
type codexJournalStore struct {
	plainStore
	codex.RefreshJournal
}

// sharedJournalStore is a store whose journal every replica shares.
type sharedJournalStore struct {
	plainStore
	codex.RefreshJournal
}

func (sharedJournalStore) SharesRefreshJournal() bool { return true }

func TestRefreshJournalForFollowsPolicyAndStore(t *testing.T) {
	journal := codex.NewMemoryRefreshJournal()
	cases := []struct {
		name     string
		store    Store
		provider string
		exec     ProviderExecutor
		want     bool
	}{
		{"shared codex", sharedJournalStore{RefreshJournal: journal}, "codex", policyExecutor{}, true},
		{"shared claude", sharedJournalStore{RefreshJournal: journal}, "claude", policyExecutor{}, true},
		{"shared kimi", sharedJournalStore{RefreshJournal: journal}, "kimi", policyExecutor{}, true},
		{"shared xai", sharedJournalStore{RefreshJournal: journal}, "xai", policyExecutor{}, true},
		{"shared unknown provider fails safe", sharedJournalStore{RefreshJournal: journal}, "newcomer", nil, true},
		{"shared reusable grant", sharedJournalStore{RefreshJournal: journal}, "antigravity", noneExecutor{}, false},
		{"shared reusable codex", sharedJournalStore{RefreshJournal: journal}, "codex", noneExecutor{}, false},
		{"unshared codex", codexJournalStore{RefreshJournal: journal}, "codex", policyExecutor{}, true},
		{"unshared claude keeps no journal", codexJournalStore{RefreshJournal: journal}, "claude", policyExecutor{}, false},
		{"no journal in the store", plainStore{}, "codex", policyExecutor{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := refreshJournalFor(tc.store, &Auth{Provider: tc.provider}, tc.exec)
			if err != nil {
				t.Fatalf("refreshJournalFor() error = %v", err)
			}
			if (got != nil) != tc.want {
				t.Fatalf("journal bound = %v, want %v", got != nil, tc.want)
			}
		})
	}
}

func TestGrantPolicyOfDefaultsToSingleUse(t *testing.T) {
	if got := GrantPolicyOf(policyExecutor{}); got != RefreshSingleUse {
		t.Fatalf("policy = %v, want single use", got)
	}
	if got := GrantPolicyOf(noneExecutor{}); got != RefreshNone {
		t.Fatalf("policy = %v, want none", got)
	}
}

func TestBindRefreshJournalGuardsRefreshesOutsideTheManager(t *testing.T) {
	manager := NewManager(sharedJournalStore{RefreshJournal: codex.NewMemoryRefreshJournal()}, nil, nil)
	manager.RegisterExecutor(&countingRefreshExecutor{id: "single-use"})
	auth := &Auth{ID: "a", Provider: "single-use", Metadata: map[string]any{"access_token": "held"}}
	ctx, err := manager.BindRefreshJournal(context.Background(), auth)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := codex.RefreshJournalFromContext(ctx); !ok {
		t.Fatal("the refresh carries no journal")
	}
	plain, err := (*Manager)(nil).BindRefreshJournal(context.Background(), auth)
	if err != nil || plain != context.Background() {
		t.Fatalf("without a manager = %v, %v; want the context unchanged", plain, err)
	}
}

// Stopping between the provider's answer and the save would lose the new grant.
func TestStoppingWaitsForSharedRefreshesStartedByRequests(t *testing.T) {
	store := sharedJournalStore{RefreshJournal: codex.NewMemoryRefreshJournal()}
	manager := NewManager(store, nil, nil)
	auth := &Auth{ID: "a", Provider: "single-use", Metadata: map[string]any{"access_token": "held"}}
	_, release, held, err := manager.guardSharedRefresh(context.Background(), store, auth, &countingRefreshExecutor{id: "single-use"}, false, "held")
	if err != nil || held {
		t.Fatalf("guard = held %v, %v", held, err)
	}
	expired, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := manager.StopAutoRefreshContext(expired); err == nil {
		t.Fatal("stopping did not wait for the refresh")
	}
	release()
	if err := manager.StopAutoRefreshContext(context.Background()); err != nil {
		t.Fatalf("stopping after the refresh: %v", err)
	}
}
