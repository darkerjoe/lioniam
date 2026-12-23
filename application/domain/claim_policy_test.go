package domain

import "testing"

func TestParseClaimPolicy(t *testing.T) {
	defaultPolicy, err := ParseClaimPolicy(nil)
	if err != nil || !defaultPolicy.AllowsIDToken(ClaimPolicyName) || defaultPolicy.AllowsIDToken(ClaimPolicyEmail) || !defaultPolicy.AllowsUserInfo(ClaimPolicyEmail) {
		t.Fatalf("unexpected default policy: %+v err=%v", defaultPolicy, err)
	}
	emptyPolicy, err := ParseClaimPolicy([]byte(`{}`))
	if err != nil || len(emptyPolicy.IDToken) != 0 || len(emptyPolicy.UserInfo) != 0 {
		t.Fatalf("unexpected empty policy: %+v err=%v", emptyPolicy, err)
	}
	for _, raw := range []string{
		`{"id_token":["roles"]}`,
		`{"userinfo":["name","name"]}`,
		`{"unknown":["name"]}`,
		`{"id_token":["name"]} trailing`,
	} {
		if _, err := ParseClaimPolicy([]byte(raw)); err == nil {
			t.Fatalf("policy %q should be rejected", raw)
		}
	}
	app := Application{ClaimPolicy: []byte(`{"id_token":["name"],"userinfo":["name"]}`)}
	policy := app.ParsedClaimPolicy()
	if !policy.AllowsIDToken(ClaimPolicyName) || policy.AllowsUserInfo(ClaimPolicyEmail) {
		t.Fatalf("unexpected parsed application policy: %+v", policy)
	}
}
