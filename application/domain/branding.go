// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM application/domain/branding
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
	maxBrandingSize = 4096
	maxBrandingText = 256
	maxBrandingURL  = 2048
)

// Branding 是登录页展示的受控品牌配置。未知字段会被拒绝，避免 JSON 变成无契约的垃圾桶。
type Branding struct {
	DisplayName  string `json:"display_name,omitempty"`
	PrimaryColor string `json:"primary_color,omitempty"`
	LogoURL      string `json:"logo_url,omitempty"`
	TermsURL     string `json:"terms_url,omitempty"`
	PrivacyURL   string `json:"privacy_url,omitempty"`
}

// ParseBranding 校验并解析 Branding JSON。空输入视为空品牌配置。
func ParseBranding(raw []byte) (Branding, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return Branding{}, nil
	}
	if len(raw) > maxBrandingSize {
		return Branding{}, platformdomain.Validation("branding", "application.branding.too_large", "branding must be at most 4096 bytes")
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return Branding{}, platformdomain.Validation("branding", "application.branding.invalid", "branding must be a JSON object")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var branding Branding
	if err := decoder.Decode(&branding); err != nil {
		return Branding{}, platformdomain.Validation("branding", "application.branding.invalid", fmt.Sprintf("invalid branding JSON: %v", err))
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return Branding{}, platformdomain.Validation("branding", "application.branding.invalid", "branding must contain a single JSON object")
	}
	if err := branding.Validate(); err != nil {
		return Branding{}, err
	}
	return branding, nil
}

func (b Branding) Validate() error {
	if utf8.RuneCountInString(b.DisplayName) > 100 {
		return platformdomain.Validation("branding", "application.branding.display_name_too_long", "branding display_name is too long")
	}
	for field, value := range map[string]string{
		"primary_color": b.PrimaryColor,
		"logo_url":      b.LogoURL,
		"terms_url":     b.TermsURL,
		"privacy_url":   b.PrivacyURL,
	} {
		if strings.TrimSpace(value) != value {
			return platformdomain.Validation("branding", "application.branding."+field+".whitespace", fmt.Sprintf("branding %s must not have leading or trailing whitespace", field))
		}
		limit := maxBrandingText
		if field != "primary_color" {
			limit = maxBrandingURL
		}
		if utf8.RuneCountInString(value) > limit {
			return platformdomain.Validation("branding", "application.branding."+field+".too_long", fmt.Sprintf("branding %s is too long", field))
		}
	}
	return nil
}
