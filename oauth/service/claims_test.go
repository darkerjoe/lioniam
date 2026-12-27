// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM oauth/service/claims_test
// +----------------------------------------------------------------------
package service

import (
	"testing"

	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
)

func TestParseClaimsRequest(t *testing.T) {
	request, err := parseClaimsRequest(`{"userinfo":{"name":{"essential":true}},"id_token":{"email":{"essential":false}}}`)
	if err != nil {
		t.Fatalf("parse claims request: %v", err)
	}
	if !request.UserInfo[applicationdomain.ClaimPolicyName].Essential || !request.UserInfo[applicationdomain.ClaimPolicyName].Requested {
		t.Fatalf("unexpected userinfo claim requirement: %+v", request.UserInfo)
	}
	if request.IDToken[applicationdomain.ClaimPolicyEmail].Essential || !request.IDToken[applicationdomain.ClaimPolicyEmail].Requested {
		t.Fatalf("unexpected id_token claim requirement: %+v", request.IDToken)
	}
	for _, raw := range []string{
		`{"userinfo":{"name":{"value":"x"}}}`,
		`{"userinfo":{"name":{"essential":"yes"}}}`,
		`{"userinfo":{"name":{"unknown":true}}}`,
		`{"other":{"name":{"essential":true}}}`,
		`{"userinfo":{"name":{"essential":true}}} trailing`,
	} {
		if _, err := parseClaimsRequest(raw); err == nil {
			t.Fatalf("claims request %q should be rejected", raw)
		}
	}
}

func TestValidateClaimsRequestAgainstPolicy(t *testing.T) {
	policy, err := applicationdomain.ParseClaimPolicy([]byte(`{"id_token":["name"],"userinfo":["name"]}`))
	if err != nil {
		t.Fatalf("parse policy: %v", err)
	}
	if err := validateClaimsRequest(`{"userinfo":{"name":{"essential":true}}}`, policy); err != nil {
		t.Fatalf("authorized essential name should be accepted: %v", err)
	}
	if err := validateClaimsRequest(`{"userinfo":{"email":{"essential":true}}}`, policy); err == nil {
		t.Fatal("unauthorized essential email should be rejected")
	}
	if err := validateClaimsRequest(`{"userinfo":{"email":{"essential":false}}}`, policy); err != nil {
		t.Fatalf("unauthorized non-essential email should be ignored: %v", err)
	}
	profilePolicy, err := applicationdomain.ParseClaimPolicy([]byte(`{"id_token":["name"],"userinfo":["given_name"]}`))
	if err != nil {
		t.Fatalf("parse profile policy: %v", err)
	}
	if err := validateClaimsRequest(`{"userinfo":{"given_name":{"essential":true}}}`, profilePolicy); err != nil {
		t.Fatalf("authorized standard profile claim should be accepted: %v", err)
	}
}
