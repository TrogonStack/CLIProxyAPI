package codex

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/MoeForge/moego/ojson"
)

type reuseToken struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	Expired      string `json:"expired"`
}

func (r reuseToken) baseline() RefreshBaseline {
	expiry, _ := time.Parse(time.RFC3339, r.Expired)
	return RefreshBaseline{AccessToken: r.AccessToken, Expiry: expiry}
}

func decodeReuseToken(v ojson.Result) (reuseToken, error) {
	return reuseToken{AccessToken: v.Get("access_token").String(), RefreshToken: v.Get("refresh_token").String(), Expired: v.Get("expired").String()}, nil
}

// reuseProvider issues numbered access tokens and keeps the grant it was sent.
type reuseProvider struct {
	journal RefreshJournal
	sent    int
	life    time.Duration
	rotate  bool
	// sameAccess makes the provider extend one access token instead of issuing new ones.
	sameAccess bool
}

func (p *reuseProvider) refresh(t *testing.T, grant string, held RefreshBaseline) (reuseToken, error) {
	t.Helper()
	ctx := WithRefreshBaseline(context.Background(), held)
	return JournalRefresh(ctx, p.journal, "reuse", grant, func() (reuseToken, error) {
		p.sent++
		next := grant
		if p.rotate {
			next = fmt.Sprintf("%s-%d", grant, p.sent)
		}
		access := fmt.Sprintf("at-%d", p.sent)
		if p.sameAccess {
			access = "at-0"
		}
		return reuseToken{AccessToken: access, RefreshToken: next, Expired: time.Now().Add(p.life + time.Duration(p.sent)*time.Minute).Format(time.RFC3339)}, nil
	}, decodeReuseToken)
}

func TestJournalRefreshReusesAGrantThatIsNotRotated(t *testing.T) {
	provider := &reuseProvider{journal: NewMemoryRefreshJournal(), life: time.Hour}
	original := RefreshBaseline{AccessToken: "at-0", Expiry: time.Now().Add(-time.Minute)}
	held, history := original, []RefreshBaseline{original}
	for want := 1; want <= 4; want++ {
		got, err := provider.refresh(t, "kept", held)
		if err != nil || got.AccessToken != fmt.Sprintf("at-%d", want) || provider.sent != want {
			t.Fatalf("refresh %d = %+v, %v after %d requests", want, got, err, provider.sent)
		}
		held = got.baseline()
		// A replica still holding any older tokens gets the latest ones and sends nothing.
		for _, old := range history {
			late, err := provider.refresh(t, "kept", old)
			if err != nil || late.AccessToken != got.AccessToken || provider.sent != want {
				t.Fatalf("late caller holding %s = %+v, %v after %d requests", old.AccessToken, late, err, provider.sent)
			}
		}
		history = append(history, held)
	}
}

func TestJournalRefreshRecoversWhenEveryReceiptExpired(t *testing.T) {
	provider := &reuseProvider{journal: NewMemoryRefreshJournal(), life: -time.Hour}
	held := RefreshBaseline{AccessToken: "at-0", Expiry: time.Now().Add(-2 * time.Hour)}
	if _, err := provider.refresh(t, "kept", held); err != nil {
		t.Fatal(err)
	}
	provider.life = time.Hour
	for name, baseline := range map[string]RefreshBaseline{"late caller": held, "unknown tokens": {}} {
		got, err := provider.refresh(t, "kept", baseline)
		if err != nil || got.AccessToken != "at-2" || provider.sent != 2 {
			t.Fatalf("%s = %+v, %v after %d requests", name, got, err, provider.sent)
		}
	}
}

// The process that refreshed died before saving the credential, and nobody asked
// again until the new access token had expired. The new grant was never sent.
func TestLateCallerRecoversTheUnspentGrantOfAnExpiredReceipt(t *testing.T) {
	journal := NewMemoryRefreshJournal()
	held := RefreshBaseline{AccessToken: "at-0", Expiry: time.Now().Add(-2 * time.Hour)}
	provider := &reuseProvider{journal: journal, life: -time.Hour, rotate: true}
	if _, err := provider.refresh(t, "spent", held); err != nil {
		t.Fatal(err)
	}
	late, err := provider.refresh(t, "spent", held)
	if err != nil || late.RefreshToken != "spent-1" || provider.sent != 1 {
		t.Fatalf("late caller = %+v, %v after %d requests, want the new grant and no second request", late, err, provider.sent)
	}
	provider.life = time.Hour
	next, err := provider.refresh(t, late.RefreshToken, late.baseline())
	if err != nil || next.AccessToken != "at-2" || provider.sent != 2 {
		t.Fatalf("refresh with the recovered grant = %+v, %v after %d requests", next, err, provider.sent)
	}

	// Codex walks the same chain with its own code.
	run := func() (reuseToken, error) {
		return reuseToken{AccessToken: "codex-1", RefreshToken: "codex-next", Expired: time.Now().Add(-time.Minute).Format(time.RFC3339)}, nil
	}
	if _, err := journalRefresh(context.Background(), journal, "codex", "codex-spent", run, decodeReuseToken); err != nil {
		t.Fatal(err)
	}
	never := func() (reuseToken, error) { t.Error("the spent grant was sent again"); return reuseToken{}, nil }
	if got, err := journalRefresh(context.Background(), journal, "codex", "codex-spent", never, decodeReuseToken); err != nil || got.RefreshToken != "codex-next" {
		t.Fatalf("late codex caller = %+v, %v", got, err)
	}
}

func TestQualifyRefreshOutcome(t *testing.T) {
	plain := errors.New("connection reset by peer")
	if err := QualifyRefreshOutcome("response", plain); !IsRefreshOutcomeUnknown(err) {
		t.Fatalf("lost response = %v, want an unknown outcome", err)
	}
	declined := &RefreshStatusError{Status: 503, Cause: errors.New("unavailable")}
	if err := QualifyRefreshOutcome("response", declined); IsRefreshOutcomeUnknown(err) || !isRefreshDeclined(err) || err.Error() != "unavailable" {
		t.Fatalf("declined refresh = %v", err)
	}
	if err := QualifyRefreshOutcome("response", &RefreshStatusError{Status: 400, Cause: errors.New("invalid_grant")}); isRefreshDeclined(err) {
		t.Fatalf("a rejected grant must stay final, got %v", err)
	}
}

func TestJournalRefreshSurvivesAReissuedAccessToken(t *testing.T) {
	provider := &reuseProvider{journal: NewMemoryRefreshJournal(), life: time.Hour, sameAccess: true}
	held := RefreshBaseline{AccessToken: "at-0", Expiry: time.Now().Add(-time.Minute)}
	for want := 1; want <= 4; want++ {
		got, err := provider.refresh(t, "kept", held)
		if err != nil || got.AccessToken != "at-0" || provider.sent != want {
			t.Fatalf("refresh %d = %+v, %v after %d requests", want, got, err, provider.sent)
		}
		held = got.baseline()
	}
}
