// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM application/domain/claim_policy_test
// +----------------------------------------------------------------------
package domain

import "testing"

func TestParseClaimPolicy(t *testing.T) {
	defaultPolicy, err := ParseClaimPolicy(nil)
	if err != nil || !defaultPolicy.AllowsIDToken(ClaimPolicyName) || defaultPolicy.AllowsIDToken(ClaimPolicyEmail) || !defaultPolicy.AllowsUserInfo(ClaimPolicyEmail) || !defaultPolicy.AllowsUserInfo("given_name") {
		t.Fatalf("unexpected default policy: %+v err=%v", defaultPolicy, err)
	}
	adminPolicy, err := ParseClaimPolicy([]byte(AdminClaimPolicyJSON))
	if err != nil || !adminPolicy.AllowsUserInfo("given_name") || adminPolicy.AllowsUserInfo(ClaimPolicyEmail) {
		t.Fatalf("unexpected admin policy: %+v err=%v", adminPolicy, err)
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
	policy, err := ParseClaimPolicy([]byte(`{"id_token":["name"],"userinfo":["name"]}`))
	if err != nil || !policy.AllowsIDToken(ClaimPolicyName) || policy.AllowsUserInfo(ClaimPolicyEmail) {
		t.Fatalf("unexpected parsed application policy: %+v err=%v", policy, err)
	}
	copied := policy.Copy()
	copied.IDToken[0] = "email"
	if policy.IDToken[0] != ClaimPolicyName {
		t.Fatalf("claim policy copy shares ID token slice: %+v", policy)
	}
}
