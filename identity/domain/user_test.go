// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM identity/domain/user_test
// +----------------------------------------------------------------------
package domain

import (
	"testing"
	"time"

	platformdomain "github.com/darkerjoe/lioniam/platform/domain"
)

var (
	userTestNow = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	userTestID  = "019b0000-0000-7000-8000-000000000030"
)

func validUserParams() NewUserParams {
	return NewUserParams{
		ID: userTestID, Email: "user@example.com", DisplayName: "User", Status: UserActive,
		CreatedAt: userTestNow, UpdatedAt: userTestNow,
	}
}

func TestNewUserInvariants(t *testing.T) {
	verifiedAt := userTestNow
	params := validUserParams()
	params.EmailVerifiedAt = &verifiedAt
	user, err := NewUser(params)
	if err != nil {
		t.Fatalf("valid user: %v", err)
	}
	if user.ID() != userTestID || user.Email() != "user@example.com" || user.Status() != UserActive {
		t.Fatalf("unexpected user: %+v", user)
	}
	verifiedAt = userTestNow.Add(time.Hour)
	if user.EmailVerifiedAt() == nil || !user.EmailVerifiedAt().Equal(userTestNow) {
		t.Fatal("user shares caller email verified pointer")
	}

	params = validUserParams()
	params.ID = "not-a-uuid"
	if _, err := NewUser(params); err == nil {
		t.Fatal("invalid user id must be rejected")
	}
	params = validUserParams()
	params.Email = "not-an-email"
	if _, err := NewUser(params); err == nil {
		t.Fatal("invalid user email must be rejected")
	}
	params = validUserParams()
	params.DisplayName = ""
	if _, err := NewUser(params); err == nil {
		t.Fatal("empty display name must be rejected")
	}
	params = validUserParams()
	params.UpdatedAt = userTestNow.Add(-time.Hour)
	if _, err := NewUser(params); err == nil {
		t.Fatal("updated_at before created_at must be rejected")
	}
	params = validUserParams()
	params.ProfileClaims = ProfileClaims{GivenName: string(make([]byte, 513))}
	if _, err := NewUser(params); err == nil {
		t.Fatal("oversized profile claim must be rejected")
	}
}

func TestUserProfileAndLifecycle(t *testing.T) {
	user, err := NewUser(validUserParams())
	if err != nil {
		t.Fatalf("new user: %v", err)
	}
	name := "Updated"
	locale := "en-US"
	claims := ProfileClaims{GivenName: "Given"}
	updated, err := user.UpdateProfile(UserProfileUpdate{
		DisplayName: &name, Locale: &locale, ProfileClaims: &claims, UpdatedAt: userTestNow.Add(time.Hour),
	})
	if err != nil || updated.DisplayName() != "Updated" || updated.Locale() != "en-US" || updated.ProfileClaims().GivenName != "Given" {
		t.Fatalf("update profile: %+v err=%v", updated, err)
	}

	now := userTestNow.Add(2 * time.Hour)
	disabled, err := user.Disable(now)
	if err != nil || disabled.Status() != UserDisabled || disabled.DisabledAt() == nil {
		t.Fatalf("disable user: %+v err=%v", disabled, err)
	}
	if _, err := disabled.Disable(now); err == nil {
		t.Fatal("disabled user must not be disabled again")
	}
	enabled, err := disabled.Enable(now.Add(time.Hour))
	if err != nil || enabled.Status() != UserActive || enabled.DisabledAt() != nil {
		t.Fatalf("enable user: %+v err=%v", enabled, err)
	}
	pendingDeletion, err := enabled.RequestDeletion(now.Add(2 * time.Hour))
	if err != nil || pendingDeletion.Status() != UserPendingDeletion {
		t.Fatalf("request deletion: %+v err=%v", pendingDeletion, err)
	}
	if _, err := pendingDeletion.Enable(now.Add(3 * time.Hour)); err == nil {
		t.Fatal("pending deletion user must not be enabled")
	}

	pending, err := NewUser(NewUserParams{
		ID: userTestID, Email: "pending@example.com", DisplayName: "Pending", Status: UserPending,
		CreatedAt: userTestNow, UpdatedAt: userTestNow,
	})
	if err != nil {
		t.Fatalf("new pending user: %v", err)
	}
	activated, err := pending.Activate(now)
	if err != nil || activated.Status() != UserActive || activated.EmailVerifiedAt() == nil {
		t.Fatalf("activate user: %+v err=%v", activated, err)
	}
	loggedIn, err := activated.RecordLogin(now.Add(time.Hour))
	if err != nil || loggedIn.LastLoginAt() == nil {
		t.Fatalf("record login: %+v err=%v", loggedIn, err)
	}
	changed, err := loggedIn.MarkPasswordChanged(now.Add(2 * time.Hour))
	if err != nil || !changed.UpdatedAt().After(loggedIn.UpdatedAt()) {
		t.Fatalf("mark password changed: %+v err=%v", changed, err)
	}
}

func TestUserInvalidTransitionIsStructured(t *testing.T) {
	pending, err := NewUser(NewUserParams{
		ID: userTestID, Email: "pending@example.com", DisplayName: "Pending", Status: UserPending,
		CreatedAt: userTestNow, UpdatedAt: userTestNow,
	})
	if err != nil {
		t.Fatalf("new pending user: %v", err)
	}
	if _, err := pending.Enable(userTestNow.Add(time.Hour)); err == nil {
		t.Fatal("pending user must not be enabled directly")
	} else if domainErr, ok := platformdomain.As(err); !ok || domainErr.Kind != platformdomain.KindInvalidState {
		t.Fatalf("invalid transition error = %v", err)
	}
}
