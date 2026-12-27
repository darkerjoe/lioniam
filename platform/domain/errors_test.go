// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM platform/domain/errors_test
// +----------------------------------------------------------------------
package domain

import (
	"errors"
	"testing"
)

func TestErrorClassificationAndUnwrap(t *testing.T) {
	cause := errors.New("legacy conflict")
	err := Conflict("application", "slug", "application.slug_conflict", "slug exists", cause)
	var structured *Error
	if !errors.As(err, &structured) {
		t.Fatal("structured error not found")
	}
	if structured.Kind != KindConflict || structured.Code != "application.slug_conflict" || structured.Field != "slug" {
		t.Fatalf("unexpected structured error: %+v", structured)
	}
	if !errors.Is(err, cause) || err.Error() != "slug exists" {
		t.Fatalf("conflict cause/message lost: %v", err)
	}
	if found, ok := As(err); !ok || found != structured {
		t.Fatal("As helper failed")
	}
}

func TestCloneSlice(t *testing.T) {
	input := []string{"a", "b"}
	cloned := CloneSlice(input)
	cloned[0] = "changed"
	if input[0] != "a" {
		t.Fatal("CloneSlice shares input backing array")
	}
	if CloneSlice[string](nil) != nil {
		t.Fatal("nil slice should stay nil")
	}
}
