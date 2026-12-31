package kimi

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
)

func TestRefreshToken_JournalSendsOnceAndNeverReplaysALostResponse(t *testing.T) {
	resetKimiRefreshGroupForTest()
	t.Cleanup(resetKimiRefreshGroupForTest)

	var calls atomic.Int32
	var lose, decline atomic.Bool
	transport := kimiRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		if lose.Load() {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(iotest.ErrReader(io.ErrUnexpectedEOF)), Header: make(http.Header), Request: req}, nil
		}
		if decline.Load() {
			return &http.Response{StatusCode: http.StatusBadGateway, Body: io.NopCloser(strings.NewReader("{}")), Header: make(http.Header), Request: req}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(`{"access_token":"new-access","refresh_token":"new-refresh","token_type":"Bearer","expires_in":3600,"scope":"kimi"}`)),
			Header:     make(http.Header),
			Request:    req,
		}, nil
	})
	ctx := codex.WithRefreshJournal(context.Background(), codex.NewMemoryRefreshJournal())
	client := &DeviceFlowClient{httpClient: &http.Client{Transport: transport}}

	first, err := client.RefreshToken(ctx, "old-refresh")
	if err != nil || first.AccessToken != "new-access" || first.RefreshToken != "new-refresh" {
		t.Fatalf("first refresh = %+v, %v", first, err)
	}
	// The receipt is rebuilt for a replica that lost the claim, expiry and scope included.
	late, err := (&DeviceFlowClient{httpClient: &http.Client{Transport: transport}}).RefreshToken(ctx, "old-refresh")
	if err != nil || late.AccessToken != "new-access" || late.RefreshToken != "new-refresh" || late.ExpiresAt != first.ExpiresAt || late.Scope != "kimi" {
		t.Fatalf("late refresh = %+v, %v", late, err)
	}
	if calls.Load() != 1 {
		t.Fatalf("requests = %d, want 1", calls.Load())
	}

	lose.Store(true)
	before := calls.Load()
	for range 2 {
		if _, err := client.RefreshToken(ctx, "lost-refresh"); !codex.IsRefreshOutcomeUnknown(err) {
			t.Fatalf("lost grant = %v, want refresh_outcome_unknown", err)
		}
	}
	if got := calls.Load() - before; got != 1 {
		t.Fatalf("requests for the lost grant = %d, want 1", got)
	}

	// An error status issued no tokens, so the grant is sent again.
	lose.Store(false)
	decline.Store(true)
	if _, err := client.RefreshToken(ctx, "kept-refresh"); err == nil || codex.IsRefreshOutcomeUnknown(err) {
		t.Fatalf("declined grant = %v, want a retryable failure", err)
	}
	decline.Store(false)
	if got, err := client.RefreshToken(ctx, "kept-refresh"); err != nil || got.AccessToken != "new-access" {
		t.Fatalf("retry of a declined grant = %+v, %v", got, err)
	}
}
