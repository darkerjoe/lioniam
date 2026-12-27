// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM oauth/service/claims
// +----------------------------------------------------------------------
package service

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
)

const maxClaimsRequestSize = 8192

type claimRequirement struct {
	Essential bool
	Requested bool
}

type claimsRequest struct {
	UserInfo map[string]claimRequirement
	IDToken  map[string]claimRequirement
}

func parseClaimsRequest(raw string) (claimsRequest, error) {
	if strings.TrimSpace(raw) == "" {
		return claimsRequest{}, nil
	}
	if len(raw) > maxClaimsRequestSize {
		return claimsRequest{}, fmt.Errorf("claims request is too large")
	}
	var root map[string]json.RawMessage
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&root); err != nil {
		return claimsRequest{}, fmt.Errorf("claims request must be a JSON object")
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return claimsRequest{}, fmt.Errorf("claims request must contain a single JSON object")
	}
	request := claimsRequest{}
	for target, targetRaw := range root {
		var claims map[string]json.RawMessage
		if err := json.Unmarshal(targetRaw, &claims); err != nil {
			return claimsRequest{}, fmt.Errorf("claims.%s must be an object", target)
		}
		parsed := make(map[string]claimRequirement, len(claims))
		for claim, requirementRaw := range claims {
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(requirementRaw, &fields); err != nil {
				return claimsRequest{}, fmt.Errorf("claims.%s.%s must be an object", target, claim)
			}
			requirement := claimRequirement{Requested: true}
			for field, value := range fields {
				switch field {
				case "essential":
					if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
						return claimsRequest{}, fmt.Errorf("claims.%s.%s.essential must be a boolean", target, claim)
					}
					if err := json.Unmarshal(value, &requirement.Essential); err != nil {
						return claimsRequest{}, fmt.Errorf("claims.%s.%s.essential must be a boolean", target, claim)
					}
				case "value", "values":
					return claimsRequest{}, fmt.Errorf("claims.%s.%s value constraints are not supported", target, claim)
				default:
					return claimsRequest{}, fmt.Errorf("claims.%s.%s has unsupported field %q", target, claim, field)
				}
			}
			parsed[claim] = requirement
		}
		switch target {
		case "userinfo":
			request.UserInfo = parsed
		case "id_token":
			request.IDToken = parsed
		default:
			return claimsRequest{}, fmt.Errorf("claims target %q is not supported", target)
		}
	}
	return request, nil
}

func validateClaimsRequest(raw string, policy applicationdomain.ClaimPolicy) error {
	request, err := parseClaimsRequest(raw)
	if err != nil {
		return err
	}
	for claim, requirement := range request.UserInfo {
		if !claimAllowed(policy, "userinfo", claim) && requirement.Essential {
			return fmt.Errorf("essential userinfo claim %q is not supported for this client", claim)
		}
	}
	for claim, requirement := range request.IDToken {
		if !claimAllowed(policy, "id_token", claim) && requirement.Essential {
			return fmt.Errorf("essential id_token claim %q is not supported for this client", claim)
		}
	}
	return nil
}

func claimAllowed(policy applicationdomain.ClaimPolicy, target, claim string) bool {
	if claim == applicationdomain.ClaimPolicyEmail {
		if target == "id_token" {
			return policy.AllowsIDToken(applicationdomain.ClaimPolicyEmail)
		}
		return policy.AllowsUserInfo(applicationdomain.ClaimPolicyEmail)
	}
	if !applicationdomain.IsStandardProfileClaim(claim) {
		return false
	}
	if target == "id_token" {
		return policy.AllowsIDToken(claim)
	}
	return policy.AllowsUserInfo(claim)
}

func applyProfileClaims(target string, policy applicationdomain.ClaimPolicy, scope string, request map[string]claimRequirement, user identitydomain.User, result map[string]any) error {
	for _, claim := range applicationdomain.StandardProfileClaims {
		requirement, requested := request[claim]
		allowed := false
		if target == "id_token" {
			allowed = policy.AllowsIDToken(claim)
		} else {
			allowed = policy.AllowsUserInfo(claim)
		}
		if !allowed {
			if requested && requirement.Essential {
				return essentialProfileClaimError(target, claim)
			}
			continue
		}
		if !hasScope(scope, "profile") && !requested {
			continue
		}
		value, ok := profileClaimValue(user, claim)
		if !ok {
			if requested && requirement.Essential {
				return essentialProfileClaimError(target, claim)
			}
			continue
		}
		result[claim] = value
	}
	return nil
}

func essentialProfileClaimError(target, claim string) error {
	return &OAuthError{
		Code: "invalid_request", Description: fmt.Sprintf("essential %s claim %s is unavailable", target, claim),
		Status: 400,
	}
}

func profileClaimValue(user identitydomain.User, claim string) (any, bool) {
	switch claim {
	case "name":
		if user.DisplayName() == "" {
			return nil, false
		}
		return user.DisplayName(), true
	case "locale":
		if user.Locale() == "" {
			return nil, false
		}
		return user.Locale(), true
	case "zoneinfo":
		if user.Timezone() == "" {
			return nil, false
		}
		return user.Timezone(), true
	case "updated_at":
		if user.UpdatedAt().IsZero() {
			return nil, false
		}
		return user.UpdatedAt().Unix(), true
	}
	if value, ok := user.ProfileClaims().Value(claim); ok {
		return value, true
	}
	return nil, false
}
