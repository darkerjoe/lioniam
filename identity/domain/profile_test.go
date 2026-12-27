// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM identity/domain/profile_test
// +----------------------------------------------------------------------
package domain

import "testing"

func TestParseProfileClaims(t *testing.T) {
	claims, err := ParseProfileClaims([]byte(`{"given_name":" OAuth ","family_name":"Profile","nickname":""}`))
	if err != nil {
		t.Fatalf("parse profile claims: %v", err)
	}
	if claims.GivenName != "OAuth" || claims.FamilyName != "Profile" || claims.Nickname != "" {
		t.Fatalf("unexpected normalized profile claims: %+v", claims)
	}
	if value, ok := claims.Value("given_name"); !ok || value != "OAuth" {
		t.Fatalf("profile claim value = %q ok=%v", value, ok)
	}
	if empty, err := ParseProfileClaims(nil); err != nil || empty != (ProfileClaims{}) {
		t.Fatalf("empty profile claims = %+v err=%v", empty, err)
	}
	for _, raw := range []string{
		`{"roles":["admin"]}`,
		`{"name":"duplicate"}`,
		`{"given_name":123}`,
		`{"given_name":"x"} trailing`,
	} {
		if _, err := ParseProfileClaims([]byte(raw)); err == nil {
			t.Fatalf("profile claims %q should be rejected", raw)
		}
	}
}
