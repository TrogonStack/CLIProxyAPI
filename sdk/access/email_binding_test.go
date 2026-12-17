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
		if got := binding.Matches(email); got != want {
			t.Fatalf("Matches(%q) = %t, want %t", email, got, want)
		}
	}
	if (*EmailBinding)(nil).Matches("a@example.com") || DenyAllEmails().Matches("a@example.com") {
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
		if !binding.Matches("alice+team1@example.com") {
			b.Fatal("expected a match")
		}
	}
}
