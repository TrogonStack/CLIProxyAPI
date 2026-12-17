package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	internalconfig "github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	sdkaccess "github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executionregistry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

type allowedAuthsFixture struct {
	manager  *Manager
	executor *afterAuthTestExecutor
	provider string
	model    string
}

// newAllowedAuthsFixture registers cred-a (best priority), cred-b and cred-c, each with a file name.
func newAllowedAuthsFixture(t *testing.T, selector Selector) *allowedAuthsFixture {
	t.Helper()
	name := strings.ToLower(strings.ReplaceAll(t.Name(), "/", "-"))
	provider := "allowed-auths-" + name
	model := "allowed-auths-model-" + name
	executor := &afterAuthTestExecutor{id: provider, failByAuth: map[string]error{}}
	manager := NewManager(nil, selector, nil)
	manager.SetRetryConfig(3, 0, 10)
	manager.RegisterExecutor(executor)
	for i, id := range []string{"cred-a", "cred-b", "cred-c"} {
		registry.GetGlobalRegistry().RegisterClient(id, provider, []*registry.ModelInfo{{ID: model}})
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(id) })
		_, errReg := manager.Register(WithSkipPersist(context.Background()), &Auth{
			ID: id, FileName: id + ".json", Provider: provider, Status: StatusActive,
			Attributes: map[string]string{"priority": fmt.Sprint(10 - i)},
		})
		if errReg != nil {
			t.Fatal(errReg)
		}
	}
	return &allowedAuthsFixture{manager: manager, executor: executor, provider: provider, model: model}
}

func (f *allowedAuthsFixture) run(mode string, allowed any) ([]byte, error) {
	opts := cliproxyexecutor.Options{}
	if allowed != nil {
		opts.Metadata = map[string]any{cliproxyexecutor.AllowedAuthsMetadataKey: allowed}
	}
	return invokeAfterAuthMode(f.manager, f.provider, f.model, mode, opts)
}

var errUpstream500 = &Error{Code: "upstream", Message: "boom", Retryable: true, HTTPStatus: http.StatusInternalServerError}

func TestAllowedAuthsRestrictSelectionAcrossModesAndSelectors(t *testing.T) {
	selectors := map[string]func() Selector{
		"fill-first":  func() Selector { return &FillFirstSelector{} },
		"round-robin": func() Selector { return &RoundRobinSelector{} },
	}
	for selName, newSelector := range selectors {
		for _, mode := range []string{"execute", "count", "stream"} {
			t.Run(selName+"/"+mode, func(t *testing.T) {
				f := newAllowedAuthsFixture(t, newSelector())
				for range 4 {
					payload, err := f.run(mode, []string{"cred-b.json"})
					if err != nil {
						t.Fatal(err)
					}
					if len(payload) == 0 || string(payload[len(payload)-6:]) != "cred-b" {
						t.Fatalf("payload %q was not served by cred-b", payload)
					}
				}
				for _, id := range f.executor.Calls() {
					if id != "cred-b" {
						t.Fatalf("credential %s used outside the allowed set: %v", id, f.executor.Calls())
					}
				}
			})
		}
	}
}

func TestAllowedAuthsMatchByIDAndFileName(t *testing.T) {
	f := newAllowedAuthsFixture(t, &FillFirstSelector{})
	if _, err := f.run("execute", []string{"cred-c"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.run("execute", []string{"cred-b.json", "unknown"}); err != nil {
		t.Fatal(err)
	}
	if got, want := f.executor.Calls(), []string{"cred-c", "cred-b"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("calls = %v, want %v", got, want)
	}
	// Matching is exact: no case folding and no basename matching.
	for _, ref := range []string{"CRED-B.JSON", "cred-b", "dir/cred-b.json"} {
		if ref == "cred-b" {
			continue // matches the ID, so it is a valid reference.
		}
		if _, err := f.run("execute", []string{ref}); err == nil {
			t.Fatalf("reference %q must not match", ref)
		}
	}
}

func TestAllowedAuthsFailoverNeverLeavesTheAllowedSet(t *testing.T) {
	for _, mode := range []string{"execute", "count", "stream"} {
		t.Run(mode, func(t *testing.T) {
			f := newAllowedAuthsFixture(t, &FillFirstSelector{})
			f.executor.failByAuth["cred-b"] = errUpstream500
			payload, err := f.run(mode, []string{"cred-b.json", "cred-c.json"})
			if err != nil || string(payload[len(payload)-6:]) != "cred-c" {
				t.Fatalf("payload=%q err=%v, want failover to cred-c", payload, err)
			}

			f = newAllowedAuthsFixture(t, &FillFirstSelector{})
			f.executor.failByAuth["cred-b"] = errUpstream500
			f.executor.failByAuth["cred-c"] = errUpstream500
			if _, err = f.run(mode, []string{"cred-b.json", "cred-c.json"}); err == nil {
				t.Fatal("expected an error once every allowed credential failed")
			}
			for _, id := range f.executor.Calls() {
				if id == "cred-a" {
					t.Fatalf("failover escaped to cred-a: %v", f.executor.Calls())
				}
			}
		})
	}
}

func TestAllowedAuthsEmptyIntersectionFailsInsteadOfFallingBack(t *testing.T) {
	f := newAllowedAuthsFixture(t, &FillFirstSelector{})
	if _, err := f.run("execute", []string{"not-a-credential.json"}); err == nil {
		t.Fatal("expected an error when no credential matches the binding")
	}
	if calls := f.executor.Calls(); len(calls) != 0 {
		t.Fatalf("a credential was used: %v", calls)
	}
}

func TestAllowedAuthsUnparsableRestrictionFailsClosed(t *testing.T) {
	f := newAllowedAuthsFixture(t, &FillFirstSelector{})
	for name, restriction := range map[string]any{"non-string item": []any{1}, "wrong type": 7, "blank items": []string{" "}} {
		if _, err := f.run("execute", restriction); err == nil {
			t.Fatalf("%s: expected an error", name)
		}
	}
	if calls := f.executor.Calls(); len(calls) != 0 {
		t.Fatalf("a credential was used: %v", calls)
	}
}

func TestUnboundRequestsAreUnchanged(t *testing.T) {
	f := newAllowedAuthsFixture(t, &FillFirstSelector{})
	for _, restriction := range []any{nil, []string{}, []any{}} {
		if _, err := f.run("execute", restriction); err != nil {
			t.Fatal(err)
		}
	}
	if got, want := f.executor.Calls(), []string{"cred-a", "cred-a", "cred-a"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("calls = %v, want %v", got, want)
	}
}

func TestAllowedAuthsPinnedOutsideTheSetIsRejected(t *testing.T) {
	f := newAllowedAuthsFixture(t, &FillFirstSelector{})
	opts := cliproxyexecutor.Options{Metadata: map[string]any{
		cliproxyexecutor.PinnedAuthMetadataKey:   "cred-a",
		cliproxyexecutor.AllowedAuthsMetadataKey: []string{"cred-b.json"},
	}}
	_, _, err := f.manager.pickNextLegacy(context.Background(), f.provider, f.model, opts, nil)
	var authErr *Error
	if !errors.As(err, &authErr) || authErr.Code != "auth_not_found" {
		t.Fatalf("err = %v, want auth_not_found", err)
	}
	opts.Metadata[cliproxyexecutor.PinnedAuthMetadataKey] = "cred-b"
	if auth, _, errPick := f.manager.pickNextLegacy(context.Background(), f.provider, f.model, opts, nil); errPick != nil || auth.ID != "cred-b" {
		t.Fatalf("pinned allowed credential: auth=%v err=%v", auth, errPick)
	}
}

func TestAllowedAuthsSessionAffinityOwnerOutsideTheSetIsNotUsed(t *testing.T) {
	sticky := NewSessionAffinitySelector(&FillFirstSelector{})
	t.Cleanup(sticky.Stop)
	f := newAllowedAuthsFixture(t, sticky)
	headers := http.Header{"Session_id": {"bound-session"}}
	run := func(allowed []string) string {
		opts := cliproxyexecutor.Options{Headers: headers}
		if allowed != nil {
			opts.Metadata = map[string]any{cliproxyexecutor.AllowedAuthsMetadataKey: allowed}
		}
		payload, err := invokeAfterAuthMode(f.manager, f.provider, f.model, "execute", opts)
		if err != nil {
			t.Fatal(err)
		}
		return string(payload[len(payload)-6:])
	}
	if got := run(nil); got != "cred-a" {
		t.Fatalf("unrestricted session served by %s, want cred-a", got)
	}
	// The same session now arrives with a key bound elsewhere: the sticky owner must not leak.
	for range 3 {
		if got := run([]string{"cred-b.json"}); got != "cred-b" {
			t.Fatalf("bound session served by %s, want cred-b", got)
		}
	}
}

func TestAllowedAuthsFallbackReadsGinContext(t *testing.T) {
	f := newAllowedAuthsFixture(t, &FillFirstSelector{})
	gc, _ := gin.CreateTestContext(nil)
	gc.Set(sdkaccess.AllowedAuthsContextKey, []string{"cred-c.json"})
	ctx := context.WithValue(context.Background(), "gin", gc)
	resp, err := f.manager.Execute(ctx, []string{f.provider}, cliproxyexecutor.Request{Model: f.model}, cliproxyexecutor.Options{})
	if err != nil || string(resp.Payload) != "ok:cred-c" {
		t.Fatalf("payload=%q err=%v, want cred-c", resp.Payload, err)
	}
	gc.Set(sdkaccess.AllowedAuthsContextKey, "unreadable")
	if _, err = f.manager.Execute(ctx, []string{f.provider}, cliproxyexecutor.Request{Model: f.model}, cliproxyexecutor.Options{}); err == nil {
		t.Fatal("an unreadable gin restriction must fail closed")
	}
}

func TestAllowedAuthsTypedNilGinContextIsUnrestrictedAndDoesNotPanic(t *testing.T) {
	f := newAllowedAuthsFixture(t, &FillFirstSelector{})
	ctx := context.WithValue(context.Background(), "gin", (*gin.Context)(nil))
	resp, err := f.manager.Execute(ctx, []string{f.provider}, cliproxyexecutor.Request{Model: f.model}, cliproxyexecutor.Options{})
	if err != nil || len(resp.Payload) == 0 {
		t.Fatalf("typed-nil gin context: payload=%q err=%v, want unrestricted success", resp.Payload, err)
	}
}

// The Codex alpha-search and realtime paths select a credential directly, with nothing but
// the gin request in ctx. The key's restriction must still bound that selection.
func TestAllowedAuthsGinOnlyContextBoundsDirectSelection(t *testing.T) {
	manager := NewManager(nil, &RoundRobinSelector{}, nil)
	manager.executors["codex"] = schedulerTestExecutor{}
	for _, id := range []string{"alpha-a", "alpha-b"} {
		if _, errRegister := manager.Register(WithSkipPersist(context.Background()), &Auth{
			ID: id, FileName: id + ".json", Provider: "codex", Status: StatusActive,
			Attributes: map[string]string{AttributeAPIKey: id, AttributeCodexAlphaSearch: "true", "base_url": "https://codex.example.com"},
		}); errRegister != nil {
			t.Fatalf("Register(%s) error = %v", id, errRegister)
		}
	}
	ginCtx := func(restriction any) context.Context {
		gc, _ := gin.CreateTestContext(nil)
		if restriction != nil {
			gc.Set(sdkaccess.AllowedAuthsContextKey, restriction)
		}
		return context.WithValue(context.Background(), "gin", gc)
	}
	pick := func(ctx context.Context) (string, error) {
		selected, err := manager.SelectAuthWithCredentialPolicy(ctx, "codex", "", CredentialPolicyCodexAlphaSearchV1, cliproxyexecutor.Options{})
		if err != nil {
			return "", err
		}
		return selected.ID, nil
	}

	bound := ginCtx([]string{"alpha-b.json"})
	for i := range 6 {
		if got, err := pick(bound); err != nil || got != "alpha-b" {
			t.Fatalf("pick %d = %q, %v; want alpha-b only", i, got, err)
		}
	}
	// Control: without a restriction the same pool rotates over both credentials.
	seen := map[string]bool{}
	open := ginCtx(nil)
	for range 6 {
		got, err := pick(open)
		if err != nil {
			t.Fatal(err)
		}
		seen[got] = true
	}
	if !seen["alpha-a"] || !seen["alpha-b"] {
		t.Fatalf("unrestricted pool served by %v, want both", seen)
	}
	if got, err := pick(ginCtx([]string{"missing.json"})); err == nil {
		t.Fatalf("a key bound to a missing credential selected %q", got)
	}
	if got, err := pick(ginCtx("unreadable")); err == nil {
		t.Fatalf("an unreadable restriction selected %q", got)
	}
}

func TestAuthAllowedByRefs(t *testing.T) {
	auth := &Auth{ID: "id-1", FileName: "team/work.json"}
	for refs, want := range map[string]bool{"": true, "id-1": true, "team/work.json": true, " team/work.json ": true, "work.json": false, "other": false} {
		var list []string
		if refs != "" {
			list = []string{refs}
		}
		if got := AuthAllowedByRefs(auth, list); got != want {
			t.Fatalf("AuthAllowedByRefs(%q) = %t, want %t", refs, got, want)
		}
	}
	if AuthAllowedByRefs(nil, []string{"x"}) {
		t.Fatal("nil auth must not be allowed")
	}
}

func TestHomeModeRefusesBoundKeys(t *testing.T) {
	provider := "home-bound-key"
	model := "home-bound-model"
	executor := &afterAuthTestExecutor{id: provider}
	manager := NewManager(nil, &FillFirstSelector{}, nil)
	manager.SetConfig(&internalconfig.Config{Home: internalconfig.HomeConfig{Enabled: true}})
	manager.RegisterExecutor(executor)
	dispatcher := &retryContractHomeDispatcher{authIDs: []string{"cred-a"}}
	manager.PublishHomeDispatch(dispatcher, executionregistry.New(), 1)

	opts := cliproxyexecutor.Options{Metadata: map[string]any{cliproxyexecutor.AllowedAuthsMetadataKey: []string{"cred-a.json"}}}
	_, err := invokeAfterAuthMode(manager, provider, model, "execute", opts)
	var authErr *Error
	if !errors.As(err, &authErr) || authErr.Code != "api_key_auth_binding_unsupported" || authErr.HTTPStatus != http.StatusForbidden {
		t.Fatalf("err = %v, want api_key_auth_binding_unsupported", err)
	}
	if calls := executor.Calls(); len(calls) != 0 {
		t.Fatalf("a credential was used: %v", calls)
	}
}

// A session binding made by any key, bound or not, is only a preference: a request from
// another key bound to a different set must never follow it out of that set.
func TestAllowedAuthsSessionAffinityBindingFromAnyKeyNeverLeaksIntoABoundSet(t *testing.T) {
	creators := map[string][]string{
		"unrestricted key":      nil,
		"key bound elsewhere":   {"cred-c.json"},
		"key bound to a subset": {"cred-a.json", "cred-c.json"},
	}
	for name, creatorAllowed := range creators {
		for _, mode := range []string{"execute", "count", "stream"} {
			t.Run(name+"/"+mode, func(t *testing.T) {
				sticky := NewSessionAffinitySelector(&FillFirstSelector{})
				t.Cleanup(sticky.Stop)
				f := newAllowedAuthsFixture(t, sticky)
				headers := http.Header{"Session_id": {"shared-session"}}
				run := func(allowed []string) (string, error) {
					opts := cliproxyexecutor.Options{Headers: headers}
					if allowed != nil {
						opts.Metadata = map[string]any{cliproxyexecutor.AllowedAuthsMetadataKey: allowed}
					}
					payload, err := invokeAfterAuthMode(f.manager, f.provider, f.model, mode, opts)
					if err != nil {
						return "", err
					}
					return string(payload[len(payload)-6:]), nil
				}
				owner, err := run(creatorAllowed)
				if err != nil {
					t.Fatal(err)
				}
				if owner == "cred-b" {
					t.Fatalf("creator %s was served by cred-b, the fixture needs the owner outside {cred-b}", name)
				}
				for range 3 {
					got, err := run([]string{"cred-b.json"})
					if err != nil || got != "cred-b" {
						t.Fatalf("bound request served by %q (err=%v), want cred-b", got, err)
					}
				}
				// The binding the bound key made must not drag the creator's own traffic out
				// of the creator's set either.
				if creatorAllowed != nil {
					got, err := run(creatorAllowed)
					if err != nil {
						t.Fatal(err)
					}
					if got == "cred-b" {
						t.Fatalf("creator restricted to %v was served by cred-b", creatorAllowed)
					}
				}
			})
		}
	}
}

func TestAuthAllowedByBindingEmails(t *testing.T) {
	withEmail := func(id, email string) *Auth {
		return &Auth{ID: id, FileName: id + ".json", Metadata: map[string]any{"email": email}}
	}
	plain := withEmail("c1", "alice@example.com")
	alias := withEmail("c2", "alice+team1@example.com")
	upper := withEmail("c3", "Alice@Example.COM")
	lookalike := withEmail("c4", "alice@evilexample.com")
	subdomain := withEmail("c5", "alice@sub.example.com")
	other := withEmail("c6", "bob@example.org")
	attrOnly := &Auth{ID: "c7", FileName: "c7.json", Attributes: map[string]string{"email": "carol@example.com"}}
	noEmail := &Auth{ID: "c8", FileName: "c8.json"}

	domain := sdkaccess.NewEmailBinding([]string{"example.com"}, nil)
	upperDomain := sdkaccess.NewEmailBinding([]string{" Example.COM "}, nil)
	equals := sdkaccess.NewEmailBinding(nil, []string{"bob@example.org"})
	both := sdkaccess.NewEmailBinding([]string{"example.com"}, []string{"bob@example.org"})

	scoped := sdkaccess.NewEmailBindingFromRules([]sdkaccess.EmailRule{{Equals: "alice@example.com", Providers: []string{"codex"}}})

	tests := []struct {
		name   string
		auth   *Auth
		refs   []string
		emails *sdkaccess.EmailBinding
		want   bool
	}{
		{"domain matches plain address", plain, nil, domain, true},
		{"domain matches plus alias", alias, nil, domain, true},
		{"domain is case insensitive on both sides", upper, nil, upperDomain, true},
		{"lookalike domain rejected", lookalike, nil, domain, false},
		{"subdomain not matched by parent domain", subdomain, nil, domain, false},
		{"domain does not match other domain", other, nil, domain, false},
		{"email read from attributes", attrOnly, nil, domain, true},
		{"equals matches full address", other, nil, equals, true},
		{"equals does not match another address", plain, nil, equals, false},
		{"equals is case insensitive", withEmail("c9", "BOB@EXAMPLE.ORG"), nil, equals, true},
		{"equals does not match alias", withEmail("c10", "bob+x@example.org"), nil, equals, false},
		{"credential without email never matches domain", noEmail, nil, domain, false},
		{"credential without email never matches equals", noEmail, nil, equals, false},
		{"exact auths still work", noEmail, []string{"c8.json"}, nil, true},
		{"exact id still works", noEmail, []string{"c8"}, nil, true},
		{"auths item plus emails: auths path", noEmail, []string{"c8.json"}, domain, true},
		{"auths item plus emails: email path", plain, []string{"c8.json"}, domain, true},
		{"auths item plus emails: neither", other, []string{"c8.json"}, domain, false},
		{"both matcher kinds", other, nil, both, true},
		{"a glob character is not a pattern", noEmail, []string{"c*"}, nil, false},
		{"deny-all binding matches nothing", plain, nil, sdkaccess.DenyAllEmails(), false},
		{"no restriction allows everything", noEmail, nil, nil, true},
		{"providers scope: matching provider", withProvider(plain, "codex"), nil, scoped, true},
		{"providers scope: other provider with same email is denied", withProvider(plain, "claude"), nil, scoped, false},
		{"providers scope does not block exact auths", withProvider(plain, "claude"), []string{"c1.json"}, scoped, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := AuthAllowedByBinding(tt.auth, tt.refs, tt.emails); got != tt.want {
				t.Fatalf("AuthAllowedByBinding = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestManagerAllowedAuthIDsForEmails(t *testing.T) {
	manager := NewManager(nil, nil, nil)
	for _, a := range []*Auth{
		{ID: "one", FileName: "one.json", Metadata: map[string]any{"email": "a+x@example.com"}},
		{ID: "two", FileName: "two.json", Metadata: map[string]any{"email": "b@example.org"}},
		{ID: "three", FileName: "three.json"},
	} {
		if _, err := manager.Register(WithSkipPersist(context.Background()), a); err != nil {
			t.Fatal(err)
		}
	}
	domain := sdkaccess.NewEmailBinding([]string{"example.com"}, nil)
	if got := manager.AllowedAuthIDsFor(nil, domain); len(got) != 1 {
		t.Fatalf("domain binding resolved %v, want only one", got)
	}
	got := manager.AllowedAuthIDsFor([]string{"three.json"}, domain)
	if _, ok := got["one"]; !ok || len(got) != 2 {
		t.Fatalf("auths plus emails resolved %v, want one and three", got)
	}
	if got := manager.AllowedAuthIDsFor(nil, sdkaccess.DenyAllEmails()); len(got) != 0 {
		t.Fatalf("deny-all resolved %v", got)
	}
}

func TestAllowedAuthsMetadataCarriesEmailBinding(t *testing.T) {
	auth := &Auth{ID: "x", FileName: "x.json", Metadata: map[string]any{"email": "a@example.com"}}
	meta := map[string]any{cliproxyexecutor.AllowedEmailsMetadataKey: sdkaccess.NewEmailBinding([]string{"example.com"}, nil)}
	if set := allowedAuthsFromMetadata(meta); set == nil || !set.matches(auth) {
		t.Fatal("email-only restriction should allow the matching credential")
	}
	if set := allowedAuthsFromMetadata(map[string]any{cliproxyexecutor.AllowedEmailsMetadataKey: "garbage"}); set == nil || set.matches(auth) {
		t.Fatal("an unreadable email restriction must fail closed")
	}
}

func BenchmarkAuthRefSetMatches(b *testing.B) {
	emails := sdkaccess.NewEmailBinding([]string{"example.com", "example.org"}, []string{"someone@example.net"})
	set := newAuthRefSet([]string{"claude-team.json", "codex-team.json"}, emails)
	auth := &Auth{ID: "codex-1", FileName: "codex-1.json", Metadata: map[string]any{"email": "Alice+Team1@Example.com"}}
	b.ReportAllocs()
	for b.Loop() {
		if !set.matches(auth) {
			b.Fatal("expected a match")
		}
	}
}

func withProvider(a *Auth, provider string) *Auth {
	clone := *a
	clone.Provider = provider
	return &clone
}

func TestManagerAllowedAuthIDsForScopedEmailsExcludesOtherProviders(t *testing.T) {
	manager := NewManager(nil, nil, nil)
	for _, a := range []*Auth{
		{ID: "codex-1", Provider: "codex", FileName: "codex-1.json", Metadata: map[string]any{"email": "alice@example.com"}},
		{ID: "claude-1", Provider: "claude", FileName: "claude-1.json", Metadata: map[string]any{"email": "alice@example.com"}},
	} {
		if _, err := manager.Register(WithSkipPersist(context.Background()), a); err != nil {
			t.Fatal(err)
		}
	}
	scoped := sdkaccess.NewEmailBindingFromRules([]sdkaccess.EmailRule{{Equals: "alice@example.com", Providers: []string{"codex"}}})
	got := manager.AllowedAuthIDsFor(nil, scoped)
	if _, ok := got["codex-1"]; !ok || len(got) != 1 {
		t.Fatalf("scoped binding resolved %v, want only codex-1", got)
	}
	meta := map[string]any{cliproxyexecutor.AllowedEmailsMetadataKey: scoped}
	set := allowedAuthsFromMetadata(meta)
	claude, _ := manager.GetByID("claude-1")
	if set == nil || set.matches(claude) {
		t.Fatal("a key bound to codex by email must not use a claude credential with the same email")
	}
}
