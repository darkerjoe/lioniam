// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM platform/domain/slug
// +----------------------------------------------------------------------
package domain

import (
	"fmt"
	"regexp"
	"strings"
)

const defaultMaxSlugLength = 64

var slugPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$`)

// DefaultReservedSlugs 是系统和协议路径使用的保留 slug。
var DefaultReservedSlugs = map[string]struct{}{
	"admin": {}, "api": {}, "auth": {}, "dashboard": {}, "healthz": {},
	"iam": {}, "login": {}, "logout": {}, "oauth2": {}, "openid": {},
	"readyz": {}, "system": {}, "well-known": {},
}

type SlugOptions struct {
	Field         string
	CodePrefix    string
	MaxLength     int
	Reserved      map[string]struct{}
	AllowReserved bool
}

// ParseSlug 规范化并校验 slug。调用方通过 options 决定错误前缀、保留字和长度。
func ParseSlug(value string, options SlugOptions) (string, error) {
	maxLength := options.MaxLength
	if maxLength <= 0 {
		maxLength = defaultMaxSlugLength
	}
	field := options.Field
	if field == "" {
		field = "slug"
	}
	prefix := options.CodePrefix
	if prefix == "" {
		prefix = "slug"
	}
	slug := strings.ToLower(strings.TrimSpace(value))
	if slug == "" || len(slug) > maxLength || !slugPattern.MatchString(slug) {
		return "", Validation(field, prefix+".slug.invalid", fmt.Sprintf("slug must use lowercase letters, digits and hyphens, start and end with a letter or digit, and be at most %d characters", maxLength))
	}
	if !options.AllowReserved {
		reserved := options.Reserved
		if reserved == nil {
			reserved = DefaultReservedSlugs
		}
		if _, exists := reserved[slug]; exists {
			return "", Validation(field, prefix+".slug.reserved", fmt.Sprintf("slug %q is reserved", slug))
		}
	}
	return slug, nil
}
