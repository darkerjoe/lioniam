package domain

import "testing"

func TestValidateProfileClaims(t *testing.T) {
	normalized, err := ValidateProfileClaims([]byte(`{"given_name":" OAuth ","family_name":"Profile","nickname":""}`))
	if err != nil {
		t.Fatalf("validate profile claims: %v", err)
	}
	if string(normalized) != `{"family_name":"Profile","given_name":"OAuth"}` {
		t.Fatalf("normalized profile claims = %s", normalized)
	}
	empty, err := ValidateProfileClaims(nil)
	if err != nil || string(empty) != "{}" {
		t.Fatalf("empty profile claims = %s err=%v", empty, err)
	}
	for _, raw := range []string{
		`{"roles":["admin"]}`,
		`{"name":"duplicate"}`,
		`{"given_name":123}`,
		`{"given_name":"x"} trailing`,
	} {
		if _, err := ValidateProfileClaims([]byte(raw)); err == nil {
			t.Fatalf("profile claims %q should be rejected", raw)
		}
	}
}
