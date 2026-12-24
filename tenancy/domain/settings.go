package domain

import (
	"bytes"
	"encoding/json"
	"fmt"

	platformdomain "github.com/darkerjoe/lioniam/platform/domain"
)

const maxTenantSettingsSize = 8192

// TenantSettings 是租户级扩展配置。当前没有业务字段消费它，因此只接受受限大小的
// JSON 对象；它保留为后续租户策略扩展的显式边界，而不是无约束的裸字节。
type TenantSettings map[string]any

func ParseTenantSettings(raw []byte) (TenantSettings, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return TenantSettings{}, nil
	}
	if len(raw) > maxTenantSettingsSize {
		return nil, platformdomain.Validation("settings", "tenant.settings.too_large", "tenant settings must be at most 8192 bytes")
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, platformdomain.Validation("settings", "tenant.settings.invalid", "tenant settings must be a JSON object")
	}
	var settings map[string]any
	if err := json.Unmarshal(raw, &settings); err != nil {
		return nil, platformdomain.Validation("settings", "tenant.settings.invalid", fmt.Sprintf("tenant settings must be a JSON object: %v", err))
	}
	if settings == nil {
		settings = map[string]any{}
	}
	return TenantSettings(settings), nil
}

func (s TenantSettings) Clone() TenantSettings {
	if s == nil {
		return TenantSettings{}
	}
	encoded, err := json.Marshal(map[string]any(s))
	if err != nil {
		return TenantSettings{}
	}
	var clone map[string]any
	if err := json.Unmarshal(encoded, &clone); err != nil {
		return TenantSettings{}
	}
	return TenantSettings(clone)
}

func (s TenantSettings) MarshalJSON() ([]byte, error) {
	if s == nil {
		return []byte(`{}`), nil
	}
	return json.Marshal(map[string]any(s))
}
