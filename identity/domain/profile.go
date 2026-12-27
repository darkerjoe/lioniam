// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM identity/domain/profile
// +----------------------------------------------------------------------
package domain

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	platformdomain "github.com/darkerjoe/lioniam/platform/domain"
)

const (
	maxProfileClaimsSize  = 4096
	maxProfileClaimLength = 512
)

// ProfileClaims 是标准的可选 OIDC profile 属性。name/locale/zoneinfo/updated_at
// 来自 users 的专用列，不存于此对象。
type ProfileClaims struct {
	GivenName         string `json:"given_name,omitempty"`
	FamilyName        string `json:"family_name,omitempty"`
	MiddleName        string `json:"middle_name,omitempty"`
	Nickname          string `json:"nickname,omitempty"`
	PreferredUsername string `json:"preferred_username,omitempty"`
	Profile           string `json:"profile,omitempty"`
	Picture           string `json:"picture,omitempty"`
	Website           string `json:"website,omitempty"`
	Gender            string `json:"gender,omitempty"`
	Birthdate         string `json:"birthdate,omitempty"`
}

// ParseProfileClaims 校验并规范化用户 profile claim JSON。空输入表示空对象。
func ParseProfileClaims(raw []byte) (ProfileClaims, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return ProfileClaims{}, nil
	}
	if len(raw) > maxProfileClaimsSize {
		return ProfileClaims{}, platformdomain.Validation("profile_claims", "identity.profile_claims.too_large", "profile_claims must be at most 4096 bytes")
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return ProfileClaims{}, platformdomain.Validation("profile_claims", "identity.profile_claims.invalid", "profile_claims must be a JSON object")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var claims ProfileClaims
	if err := decoder.Decode(&claims); err != nil {
		return ProfileClaims{}, platformdomain.Validation("profile_claims", "identity.profile_claims.invalid", fmt.Sprintf("invalid profile_claims JSON: %v", err))
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return ProfileClaims{}, platformdomain.Validation("profile_claims", "identity.profile_claims.invalid", "profile_claims must contain a single JSON object")
	}
	claims.normalize()
	if err := claims.Validate(); err != nil {
		return ProfileClaims{}, err
	}
	return claims, nil
}

func (p *ProfileClaims) normalize() {
	values := []*string{
		&p.GivenName, &p.FamilyName, &p.MiddleName, &p.Nickname, &p.PreferredUsername,
		&p.Profile, &p.Picture, &p.Website, &p.Gender, &p.Birthdate,
	}
	for _, value := range values {
		*value = strings.TrimSpace(*value)
	}
}

func (p ProfileClaims) Validate() error {
	values := map[string]string{
		"given_name": p.GivenName, "family_name": p.FamilyName, "middle_name": p.MiddleName,
		"nickname": p.Nickname, "preferred_username": p.PreferredUsername, "profile": p.Profile,
		"picture": p.Picture, "website": p.Website, "gender": p.Gender, "birthdate": p.Birthdate,
	}
	for key, value := range values {
		if utf8.RuneCountInString(value) > maxProfileClaimLength {
			return platformdomain.Validation("profile_claims", "identity.profile_claims.too_long", fmt.Sprintf("profile claim %q is too long", key))
		}
	}
	return nil
}

// Value 返回标准 profile claim 的字符串值。
func (p ProfileClaims) Value(claim string) (string, bool) {
	switch claim {
	case "given_name":
		return p.GivenName, p.GivenName != ""
	case "family_name":
		return p.FamilyName, p.FamilyName != ""
	case "middle_name":
		return p.MiddleName, p.MiddleName != ""
	case "nickname":
		return p.Nickname, p.Nickname != ""
	case "preferred_username":
		return p.PreferredUsername, p.PreferredUsername != ""
	case "profile":
		return p.Profile, p.Profile != ""
	case "picture":
		return p.Picture, p.Picture != ""
	case "website":
		return p.Website, p.Website != ""
	case "gender":
		return p.Gender, p.Gender != ""
	case "birthdate":
		return p.Birthdate, p.Birthdate != ""
	default:
		return "", false
	}
}
