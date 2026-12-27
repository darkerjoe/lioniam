// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM platform/domain/slug_test
// +----------------------------------------------------------------------
package domain

import (
	"errors"
	"strings"
	"testing"
)

func TestParseSlugValidationAndReservedOptions(t *testing.T) {
	slug, err := ParseSlug("  Demo-App  ", SlugOptions{})
	if err != nil || slug != "demo-app" {
		t.Fatalf("ParseSlug = %q, %v", slug, err)
	}
	for _, value := range []string{"", " ", "Bad_Slug", "-demo", "demo-", "demo/app"} {
		if _, err := ParseSlug(value, SlugOptions{}); err == nil {
			t.Fatalf("ParseSlug(%q) must fail", value)
		}
	}
	if _, err := ParseSlug(strings.Repeat("a", 65), SlugOptions{}); err == nil {
		t.Fatal("oversized slug must fail")
	}
	if _, err := ParseSlug("admin", SlugOptions{}); err == nil {
		t.Fatal("reserved default slug must fail")
	} else {
		structured, ok := As(err)
		if !ok || structured.Kind != KindValidation || structured.Field != "slug" || structured.Code != "slug.slug.reserved" {
			t.Fatalf("reserved slug error = %+v", structured)
		}
	}
	if slug, err := ParseSlug("admin", SlugOptions{AllowReserved: true}); err != nil || slug != "admin" {
		t.Fatalf("allowed reserved slug = %q, %v", slug, err)
	}
	options := SlugOptions{
		Field: "tenant_slug", CodePrefix: "tenancy", MaxLength: 8,
		Reserved: map[string]struct{}{"custom": {}},
	}
	if _, err := ParseSlug("custom", options); err == nil {
		t.Fatal("custom reserved slug must fail")
	} else if structured, ok := As(err); !ok || structured.Field != "tenant_slug" || structured.Code != "tenancy.slug.reserved" {
		t.Fatalf("custom reserved error = %+v", structured)
	}
	if _, err := ParseSlug("too-long-slug", options); err == nil {
		t.Fatal("custom max length must be enforced")
	}
	if slug, err := ParseSlug("short", options); err != nil || slug != "short" {
		t.Fatalf("custom valid slug = %q, %v", slug, err)
	}
}

func TestDomainErrorFallbackBranches(t *testing.T) {
	var nilError *Error
	if nilError.Error() != "<nil>" || nilError.Unwrap() != nil {
		t.Fatal("nil error receiver must be safe")
	}
	cause := errors.New("cause")
	if got := (&Error{Cause: cause}).Error(); got != "cause" {
		t.Fatalf("cause-only Error() = %q", got)
	}
	if got := (&Error{Kind: KindValidation, Code: "x"}).Error(); got != "validation: x" {
		t.Fatalf("kind/code Error() = %q", got)
	}
	if got := (&Error{Message: "message", Cause: cause}); !errors.Is(got.Unwrap(), cause) {
		t.Fatal("Unwrap must expose cause")
	}
	if err := Validation("field", "code", "message"); err.Kind != KindValidation || err.Field != "field" {
		t.Fatalf("Validation = %+v", err)
	}
	if err := Conflict("resource", "field", "code", "message", cause); err.Kind != KindConflict || err.Resource != "resource" {
		t.Fatalf("Conflict = %+v", err)
	}
	if err := NotFound("resource", "code", "message", cause); err.Kind != KindNotFound {
		t.Fatalf("NotFound = %+v", err)
	}
	if err := Forbidden("resource", "code", "message", cause); err.Kind != KindForbidden {
		t.Fatalf("Forbidden = %+v", err)
	}
	if err := InvalidState("resource", "code", "message", cause); err.Kind != KindInvalidState {
		t.Fatalf("InvalidState = %+v", err)
	}
	if _, ok := As(cause); ok {
		t.Fatal("plain error must not be structured")
	}
	if _, ok := As(nil); ok {
		t.Fatal("nil error must not be structured")
	}
}
