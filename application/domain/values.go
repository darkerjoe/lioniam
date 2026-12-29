// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM application/domain/values
// +----------------------------------------------------------------------
package domain

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"unicode/utf8"

	platformdomain "github.com/darkerjoe/lioniam/platform/domain"
)

const (
	maxSlugLength        = 64
	maxScopeLength       = 128
	maxRedirectURILength = 2048
	maxAllowedGrantTypes = 8
	maxAllowedScopes     = 128
)

var allowedGrantTypes = map[string]struct{}{
	"authorization_code": {}, "refresh_token": {}, "client_credentials": {},
}

type Status string

const (
	StatusActive   Status = "active"
	StatusDisabled Status = "disabled"
)

type ClientType string

const (
	ClientConfidential ClientType = "confidential"
	ClientPublic       ClientType = "public"
)

type AuthMethod string

const (
	AuthMethodBasic AuthMethod = "client_secret_basic"
	AuthMethodPost  AuthMethod = "client_secret_post"
	AuthMethodNone  AuthMethod = "none"
)

func normalizeAuthMethods(values []string) []string {
	normalized := normalizeStrings(values)
	if len(normalized) == 0 {
		return []string{"password"}
	}
	return normalized
}

func ValidateAuthMethods(values []string) error {
	if len(values) == 0 {
		return platformdomain.Validation("allowed_auth_methods", "application.auth_methods.empty", "at least one allowed authentication method is required")
	}
	seen := make(map[string]struct{}, len(values))
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if value == "" || strings.ContainsAny(value, " \t\r\n") || !utf8.ValidString(value) {
			return platformdomain.Validation("allowed_auth_methods", "application.auth_method.invalid", fmt.Sprintf("invalid authentication method %q", raw))
		}
		if len(value) > maxScopeLength {
			return platformdomain.Validation("allowed_auth_methods", "application.auth_method.too_long", fmt.Sprintf("authentication method %q is too long", value))
		}
		if _, exists := seen[value]; exists {
			return platformdomain.Validation("allowed_auth_methods", "application.auth_method.duplicate", fmt.Sprintf("duplicate authentication method %q", value))
		}
		seen[value] = struct{}{}
	}
	return nil
}

func normalizeStrings(values []string) []string {
	normalized := make([]string, len(values))
	for i, value := range values {
		normalized[i] = strings.TrimSpace(value)
	}
	return normalized
}

func ParseStatus(value string) (Status, error) {
	status := Status(strings.TrimSpace(value))
	if status != StatusActive && status != StatusDisabled {
		return "", platformdomain.Validation("status", "application.status.invalid", "invalid application status")
	}
	return status, nil
}

func ParseClientType(value string) (ClientType, error) {
	clientType := ClientType(strings.TrimSpace(value))
	if clientType != ClientConfidential && clientType != ClientPublic {
		return "", platformdomain.Validation("client_type", "application.client_type.invalid", "client_type must be public or confidential")
	}
	return clientType, nil
}

func ParseAuthMethod(value string) (AuthMethod, error) {
	method := AuthMethod(strings.TrimSpace(value))
	if method != AuthMethodBasic && method != AuthMethodPost && method != AuthMethodNone {
		return "", platformdomain.Validation("token_endpoint_auth_method", "application.auth_method.invalid", "token_endpoint_auth_method must be client_secret_basic, client_secret_post or none")
	}
	return method, nil
}

// ParseSlug 统一 slug 的规范化与校验规则。系统应用可在构造时显式跳过保留字检查。
func ParseSlug(value string, allowReserved bool) (string, error) {
	return platformdomain.ParseSlug(value, platformdomain.SlugOptions{
		Field: "slug", CodePrefix: "application", MaxLength: maxSlugLength, AllowReserved: allowReserved,
	})
}

// ValidateRedirectURIs 校验 Redirect URI / Post Logout Redirect URI 列表。
func ValidateRedirectURIs(field string, values []string) error {
	if len(values) > 0 {
		seen := make(map[string]struct{}, len(values))
		for _, raw := range values {
			value := strings.TrimSpace(raw)
			if value == "" {
				return platformdomain.Validation(field, "application.redirect_uri.empty", "redirect URI must not be empty")
			}
			if len(value) > maxRedirectURILength {
				return platformdomain.Validation(field, "application.redirect_uri.too_long", "redirect URI is too long")
			}
			if _, exists := seen[value]; exists {
				return platformdomain.Validation(field, "application.redirect_uri.duplicate", fmt.Sprintf("duplicate redirect URI %q", value))
			}
			seen[value] = struct{}{}
			parsed, err := url.ParseRequestURI(value)
			if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.Fragment != "" || strings.Contains(value, "#") {
				return platformdomain.Validation(field, "application.redirect_uri.invalid", fmt.Sprintf("invalid redirect URI %q", value))
			}
			if parsed.Scheme != "https" && parsed.Scheme != "http" {
				return platformdomain.Validation(field, "application.redirect_uri.scheme", fmt.Sprintf("redirect URI must use https: %q", value))
			}
			if parsed.Scheme == "http" && !isLoopbackHost(parsed.Hostname()) {
				return platformdomain.Validation(field, "application.redirect_uri.https_required", fmt.Sprintf("redirect URI must use https unless it targets loopback: %q", value))
			}
		}
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ValidateGrantTypes 校验授权类型非空、无重复且在白名单内。
func ValidateGrantTypes(values []string) error {
	if len(values) == 0 {
		return platformdomain.Validation("allowed_grant_types", "application.grant_types.empty", "at least one allowed_grant_type is required")
	}
	if len(values) > maxAllowedGrantTypes {
		return platformdomain.Validation("allowed_grant_types", "application.grant_types.too_many", "too many allowed grant types")
	}
	seen := make(map[string]struct{}, len(values))
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if _, ok := allowedGrantTypes[value]; !ok {
			return platformdomain.Validation("allowed_grant_types", "application.grant_type.invalid", fmt.Sprintf("unsupported grant type %q", value))
		}
		if _, exists := seen[value]; exists {
			return platformdomain.Validation("allowed_grant_types", "application.grant_type.duplicate", fmt.Sprintf("duplicate grant type %q", value))
		}
		seen[value] = struct{}{}
	}
	return nil
}

// ValidateScopes 校验scope 列表非空、无重复、无空白并限制长度。
func ValidateScopes(values []string) error {
	if len(values) == 0 {
		return platformdomain.Validation("allowed_scopes", "application.scopes.empty", "at least one allowed_scope is required")
	}
	if len(values) > maxAllowedScopes {
		return platformdomain.Validation("allowed_scopes", "application.scopes.too_many", "too many allowed scopes")
	}
	seen := make(map[string]struct{}, len(values))
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if value == "" || strings.ContainsAny(value, " \t\r\n") || !utf8.ValidString(value) {
			return platformdomain.Validation("allowed_scopes", "application.scope.invalid", fmt.Sprintf("invalid scope %q", raw))
		}
		if len(value) > maxScopeLength {
			return platformdomain.Validation("allowed_scopes", "application.scope.too_long", fmt.Sprintf("scope %q is too long", value))
		}
		if _, exists := seen[value]; exists {
			return platformdomain.Validation("allowed_scopes", "application.scope.duplicate", fmt.Sprintf("duplicate scope %q", value))
		}
		seen[value] = struct{}{}
	}
	return nil
}
