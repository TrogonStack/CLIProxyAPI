package live

import (
	"testing"
	"time"

	"github.com/MoeForge/moego/json"
)

func TestClientSecretCarriesIssuerCredentialRestriction(t *testing.T) {
	store := newClientSecretStore()
	session := json.RawMessage(`{"type":"realtime","model":"gpt-live-1-codex"}`)
	token, _, _, errCreate := store.create(session, time.Minute, "issuer", "test", []string{"personal.json"}, nil)
	if errCreate != nil {
		t.Fatal(errCreate)
	}
	authorization, errAuth := store.authenticate(token)
	if errAuth != nil {
		t.Fatal(errAuth)
	}
	if got := authorization.IssuerAllowedAuths; len(got) != 1 || got[0] != "personal.json" {
		t.Fatalf("IssuerAllowedAuths = %v, want [personal.json]", got)
	}
	unbound, _, _, _ := store.create(session, time.Minute, "issuer", "test", nil, nil)
	authorization, _ = store.authenticate(unbound)
	if len(authorization.IssuerAllowedAuths) != 0 {
		t.Fatalf("unbound issuer must stay unrestricted, got %v", authorization.IssuerAllowedAuths)
	}
}
