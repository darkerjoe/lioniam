package service

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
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

func validateClaimsRequest(raw string, app applicationdomain.Application) error {
	request, err := parseClaimsRequest(raw)
	if err != nil {
		return err
	}
	policy := app.ParsedClaimPolicy()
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
	switch claim {
	case applicationdomain.ClaimPolicyName:
		if target == "id_token" {
			return policy.AllowsIDToken(applicationdomain.ClaimPolicyName)
		}
		return policy.AllowsUserInfo(applicationdomain.ClaimPolicyName)
	case applicationdomain.ClaimPolicyEmail:
		if target == "id_token" {
			return policy.AllowsIDToken(applicationdomain.ClaimPolicyEmail)
		}
		return policy.AllowsUserInfo(applicationdomain.ClaimPolicyEmail)
	default:
		return false
	}
}
