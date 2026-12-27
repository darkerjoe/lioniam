// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM application/domain/claim_policy
// +----------------------------------------------------------------------
package domain

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	platformdomain "github.com/darkerjoe/lioniam/platform/domain"
)

const maxClaimPolicySize = 8192

const (
	// ClaimPolicyName and ClaimPolicyEmail are the user claims that may be
	// released through the client claim policy. Keep this list deliberately
	// small; sensitive or multi-role claims should be added only after a
	// dedicated whitelist design.
	ClaimPolicyName  = "name"
	ClaimPolicyEmail = "email"

	// DefaultClaimPolicyJSON preserves the scope-based behavior for existing
	// clients: profile name in the ID token, and standard profile plus email
	// claims in UserInfo. ID tokens do not receive email by default.
	DefaultClaimPolicyJSON = `{"id_token":["name"],"userinfo":["name","given_name","family_name","middle_name","nickname","preferred_username","profile","picture","website","gender","birthdate","zoneinfo","locale","updated_at","email"]}`

	// AdminClaimPolicyJSON is intended for the iam-admin client. Admin clients
	// retrieve email and other user attributes from the admin API instead of
	// releasing email through token claims.
	AdminClaimPolicyJSON = `{"id_token":["name"],"userinfo":["name","given_name","family_name","middle_name","nickname","preferred_username","profile","picture","website","gender","birthdate","zoneinfo","locale","updated_at"]}`
)

// StandardProfileClaims is the fixed standard OpenID Connect profile claim set.
// These claims are data, not protocol claims, and are released only when the
// client policy allows them.
var StandardProfileClaims = []string{
	"name", "given_name", "family_name", "middle_name", "nickname", "preferred_username",
	"profile", "picture", "website", "gender", "birthdate", "zoneinfo", "locale", "updated_at",
}

func IsStandardProfileClaim(claim string) bool {
	for _, item := range StandardProfileClaims {
		if item == claim {
			return true
		}
	}
	return false
}

// ClaimPolicy controls which optional user claims may be released to a client.
// Essential protocol claims (iss, sub, aud, exp, iat, auth_time, nonce, acr)
// are always controlled by the issuer and are not listed here.
type ClaimPolicy struct {
	IDToken  []string `json:"id_token,omitempty"`
	UserInfo []string `json:"userinfo,omitempty"`
}

func DefaultClaimPolicy() ClaimPolicy {
	return ClaimPolicy{
		IDToken:  []string{ClaimPolicyName},
		UserInfo: append(append([]string{}, StandardProfileClaims...), ClaimPolicyEmail),
	}
}

// ParseClaimPolicy validates and normalizes a stored claim policy. An empty
// value uses the backward-compatible standard policy; a JSON "{}" explicitly
// releases no optional user claims.
func ParseClaimPolicy(raw []byte) (ClaimPolicy, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return DefaultClaimPolicy(), nil
	}
	if len(raw) > maxClaimPolicySize {
		return ClaimPolicy{}, platformdomain.Validation("claim_policy", "application.claim_policy.too_large", "claim policy must be at most 8192 bytes")
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.DisallowUnknownFields()
	var policy ClaimPolicy
	if err := decoder.Decode(&policy); err != nil {
		return ClaimPolicy{}, platformdomain.Validation("claim_policy", "application.claim_policy.invalid", fmt.Sprintf("invalid claim policy JSON: %v", err))
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return ClaimPolicy{}, platformdomain.Validation("claim_policy", "application.claim_policy.invalid", "claim policy must contain a single JSON object")
	}
	var err error
	if policy.IDToken, err = normalizePolicyClaims("id_token", policy.IDToken); err != nil {
		return ClaimPolicy{}, err
	}
	if policy.UserInfo, err = normalizePolicyClaims("userinfo", policy.UserInfo); err != nil {
		return ClaimPolicy{}, err
	}
	return policy, nil
}

func normalizePolicyClaims(target string, claims []string) ([]string, error) {
	normalized := make([]string, 0, len(claims))
	seen := make(map[string]bool, len(claims))
	for _, claim := range claims {
		claim = strings.TrimSpace(claim)
		if claim != ClaimPolicyEmail && !IsStandardProfileClaim(claim) {
			return nil, platformdomain.Validation("claim_policy", "application.claim_policy.claim_unsupported", fmt.Sprintf("%s claim %q is not supported", target, claim))
		}
		if seen[claim] {
			return nil, platformdomain.Validation("claim_policy", "application.claim_policy.claim_duplicate", fmt.Sprintf("%s claim %q is duplicated", target, claim))
		}
		seen[claim] = true
		normalized = append(normalized, claim)
	}
	return normalized, nil
}

// MarshalJSON 始终输出 id_token 与 userinfo 两个数组，保证显式空策略与未设置字段
// 在 API 响应中保持可辨识的形状。
func (p ClaimPolicy) MarshalJSON() ([]byte, error) {
	idToken := p.IDToken
	if idToken == nil {
		idToken = []string{}
	}
	userInfo := p.UserInfo
	if userInfo == nil {
		userInfo = []string{}
	}
	return json.Marshal(struct {
		IDToken  []string `json:"id_token"`
		UserInfo []string `json:"userinfo"`
	}{IDToken: idToken, UserInfo: userInfo})
}

// Copy 返回独立副本，避免调用方修改策略切片时影响聚合状态。
func (p ClaimPolicy) Copy() ClaimPolicy {
	return ClaimPolicy{
		IDToken:  platformdomain.CloneSlice(p.IDToken),
		UserInfo: platformdomain.CloneSlice(p.UserInfo),
	}
}

// Validate 校验策略内容；Application 构造和更新时调用。
func (p ClaimPolicy) Validate() error {
	if _, err := normalizePolicyClaims("id_token", p.IDToken); err != nil {
		return err
	}
	if _, err := normalizePolicyClaims("userinfo", p.UserInfo); err != nil {
		return err
	}
	return nil
}

func (p ClaimPolicy) AllowsIDToken(claim string) bool {
	return containsPolicyClaim(p.IDToken, claim)
}

func (p ClaimPolicy) AllowsUserInfo(claim string) bool {
	return containsPolicyClaim(p.UserInfo, claim)
}

func containsPolicyClaim(claims []string, wanted string) bool {
	for _, claim := range claims {
		if claim == wanted {
			return true
		}
	}
	return false
}
