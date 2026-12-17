package access

import "testing"

func TestEmailBindingMatches(t *testing.T) {
	binding := NewEmailBinding([]string{"Example.com"}, []string{"Someone@Example.org"})
	for email, want := range map[string]bool{
		"a@example.com":          true,
		"a+alias@example.com":    true,
		"A@EXAMPLE.COM":          true,
		"a@evilexample.com":      false,
		"a@sub.example.com":      false,
		"a@example.com.evil.net": false,
		"someone@example.org":    true,
		"SOMEONE@example.org":    true,
		"other@example.org":      false,
		"":                       false,
		"example.com":            false,
		"@example.com":           false,
	} {
		if got := binding.Matches("codex", email); got != want {
			t.Fatalf("Matches(%q) = %t, want %t", email, got, want)
		}
	}
	if (*EmailBinding)(nil).Matches("codex", "a@example.com") || DenyAllEmails().Matches("codex", "a@example.com") {
		t.Fatal("nil and deny-all bindings must match nothing")
	}
	if NewEmailBinding(nil, nil) != nil {
		t.Fatal("empty matchers must compile to nil (unrestricted)")
	}
	if !binding.Equal(NewEmailBinding([]string{"example.com"}, []string{"someone@example.org"})) || binding.Equal(nil) || binding.Equal(NewEmailBinding([]string{"example.net"}, nil)) {
		t.Fatal("Equal mismatch")
	}
}

func BenchmarkEmailBindingMatches(b *testing.B) {
	binding := NewEmailBinding([]string{"example.com", "example.org"}, []string{"someone@example.net"})
	b.ReportAllocs()
	for b.Loop() {
		if !binding.Matches("codex", "alice+team1@example.com") {
			b.Fatal("expected a match")
		}
	}
}

func TestEmailBindingProviders(t *testing.T) {
	binding := NewEmailBindingFromRules([]EmailRule{
		{Domain: "example.com", Providers: []string{" Codex "}},
		{Equals: "bob@example.org", Providers: []string{"codex", "xai"}},
		{Domain: "example.net"},
	})
	tests := []struct {
		provider, email string
		want            bool
	}{
		{"codex", "alice@example.com", true},
		{"CODEX", "alice+x@example.com", true},
		{"claude", "alice@example.com", false},
		{"", "alice@example.com", false},
		{"codex", "bob@example.org", true},
		{"xai", "Bob@Example.org", true},
		{"claude", "bob@example.org", false},
		{"claude", "carol@example.org", false},
		{"claude", "carol@example.net", true},
		{"anything", "carol@example.net", true},
	}
	for _, tt := range tests {
		if got := binding.Matches(tt.provider, tt.email); got != tt.want {
			t.Fatalf("Matches(%q, %q) = %t, want %t", tt.provider, tt.email, got, tt.want)
		}
	}
}

func TestEmailBindingMergesRulesForSameMatcher(t *testing.T) {
	union := NewEmailBindingFromRules([]EmailRule{
		{Domain: "example.com", Providers: []string{"codex"}},
		{Domain: "example.com", Providers: []string{"xai"}},
	})
	if !union.Matches("codex", "a@example.com") || !union.Matches("xai", "a@example.com") || union.Matches("claude", "a@example.com") {
		t.Fatal("providers of duplicate matchers must be unioned")
	}
	widened := NewEmailBindingFromRules([]EmailRule{
		{Domain: "example.com", Providers: []string{"codex"}},
		{Domain: "example.com"},
	})
	if !widened.Matches("claude", "a@example.com") {
		t.Fatal("an unscoped duplicate must apply to every provider")
	}
}

func TestEmailBindingEqualIncludesProviders(t *testing.T) {
	a := NewEmailBindingFromRules([]EmailRule{{Domain: "example.com", Providers: []string{"codex"}}})
	same := NewEmailBindingFromRules([]EmailRule{{Domain: "EXAMPLE.com", Providers: []string{"CODEX"}}})
	other := NewEmailBindingFromRules([]EmailRule{{Domain: "example.com", Providers: []string{"xai"}}})
	any := NewEmailBinding([]string{"example.com"}, nil)
	if !a.Equal(same) || a.Equal(other) || a.Equal(any) || any.Equal(a) {
		t.Fatal("Equal must compare providers")
	}
}

func TestEmailBindingBlankOnlyProvidersMatchNothing(t *testing.T) {
	b := NewEmailBindingFromRules([]EmailRule{{Domain: "example.com", Providers: []string{" "}}, {Equals: "bob@example.org", Providers: []string{""}}})
	if b.Matches("claude", "a@example.com") || b.Matches("codex", "bob@example.org") {
		t.Fatal("a provider list of only blanks must not widen to every provider")
	}
	merged := NewEmailBindingFromRules([]EmailRule{{Domain: "example.com", Providers: []string{"codex"}}, {Domain: "example.com", Providers: []string{" "}}})
	if !merged.Matches("codex", "a@example.com") || merged.Matches("claude", "a@example.com") {
		t.Fatal("a blank-only duplicate must not remove a provider restriction")
	}
}
