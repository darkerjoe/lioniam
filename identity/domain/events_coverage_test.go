// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Identity user events and error coverage tests
// +----------------------------------------------------------------------
package domain

import (
	"testing"
	"time"
)

func TestUserEventCoverage(t *testing.T) {
	user, err := NewUser(validUserParams())
	if err != nil {
		t.Fatalf("new user: %v", err)
	}
	created := user.RecordCreated(time.Time{})
	events := created.Events()
	if len(events) != 1 || events[0].GetName() != "UserCreated" || outboxEventName(events[0]) != "user.created" ||
		events[0].GetDesc() == "" || !events[0].GetOccurredOn().Equal(user.UpdatedAt()) {
		t.Fatalf("created events = %+v", events)
	}
	data, ok := events[0].GetAttr().(UserEventData)
	if !ok || data.UserID != user.ID() || data.Email != user.Email() || data.Status != user.Status() {
		t.Fatalf("created event data = %+v", events[0].GetAttr())
	}
	events[0] = nil
	if created.Events()[0] == nil {
		t.Fatal("Events returned shared event slice")
	}
	if len(created.ClearEvents().Events()) != 0 || len(created.Events()) != 1 {
		t.Fatal("ClearEvents must not mutate the original aggregate")
	}

	pending, err := NewUser(NewUserParams{
		ID: userTestID, Email: "pending-events@example.com", DisplayName: "Pending Events", Status: UserPending,
		CreatedAt: userTestNow, UpdatedAt: userTestNow,
	})
	if err != nil {
		t.Fatalf("new pending user: %v", err)
	}
	activated, err := pending.Activate(userTestNow.Add(time.Hour))
	if err != nil || lastUserName(activated) != "UserActivated" || lastOutboxType(activated) != "user.activated" {
		t.Fatalf("activate = %+v, %v", activated, err)
	}
	disabled, err := activated.Disable(userTestNow.Add(2 * time.Hour))
	if err != nil || lastUserName(disabled) != "UserDisabled" || lastOutboxType(disabled) != "user.disabled" {
		t.Fatalf("disable = %+v, %v", disabled, err)
	}
	enabled, err := disabled.Enable(userTestNow.Add(3 * time.Hour))
	if err != nil || lastUserName(enabled) != "UserEnabled" || lastOutboxType(enabled) != "user.enabled" {
		t.Fatalf("enable = %+v, %v", enabled, err)
	}
	deletion, err := enabled.RequestDeletion(userTestNow.Add(4 * time.Hour))
	if err != nil || lastUserName(deletion) != "UserDeletionRequested" || lastOutboxType(deletion) != "user.deletion_requested" {
		t.Fatalf("request deletion = %+v, %v", deletion, err)
	}
}

func lastUserName(user User) string {
	events := user.Events()
	if len(events) == 0 {
		return ""
	}
	return events[len(events)-1].GetName()
}

func lastOutboxType(user User) string {
	events := user.Events()
	if len(events) == 0 {
		return ""
	}
	return outboxEventName(events[len(events)-1])
}

func outboxEventName(value any) string {
	event, ok := value.(interface{ OutboxEventType() string })
	if !ok {
		return ""
	}
	return event.OutboxEventType()
}

func TestIdentityErrorConstructors(t *testing.T) {
	statuses := map[int]string{
		400: "validation", 401: "unauthenticated", 403: "forbidden", 404: "not_found", 409: "conflict", 429: "rate_limited", 500: "internal",
	}
	for status, kind := range statuses {
		err := NewError(status, status, "message")
		if err.HTTPStatus != status || err.BusinessCode != status || string(err.Kind) != kind || err.Message != "message" {
			t.Fatalf("NewError(%d) = %+v", status, err)
		}
	}
	for _, err := range []*Error{
		ErrInvalidCredentials(), ErrAccountUnavailable(), ErrSessionInvalid(), ErrTokenInvalid(), ErrEmailConflict(),
		ErrRateLimited(), ErrBadRequest("bad"), ErrForbidden("forbidden"), ErrUnavailable("unavailable"),
	} {
		if err == nil || err.Code == "" || err.Message == "" {
			t.Fatalf("identity error = %+v", err)
		}
	}
	if err := ErrInternal(errInvalid()); err == nil || err.Cause == nil {
		t.Fatalf("internal error must retain cause: %+v", err)
	}
}

func errInvalid() error {
	return &identityTestError{}
}

type identityTestError struct{}

func (*identityTestError) Error() string { return "cause" }

func TestUserDeletedAtAndValidationBranches(t *testing.T) {
	deletedAt := userTestNow.Add(time.Hour)
	params := validUserParams()
	params.DeletedAt = &deletedAt
	params.EmailVerifiedAt = &deletedAt
	user, err := NewUser(params)
	if err != nil {
		t.Fatalf("new user: %v", err)
	}
	if user.DeletedAt() == nil || !user.DeletedAt().Equal(deletedAt) || user.EmailVerifiedAt() == nil {
		t.Fatalf("user timestamps = %+v", user)
	}
	params.DeletedAt = nil
	if user.DeletedAt() == nil {
		t.Fatal("user deleted_at pointer leaked caller mutation")
	}
	params = validUserParams()
	params.Status = UserStatus("invalid")
	if _, err := NewUser(params); err == nil {
		t.Fatal("invalid user status must fail")
	}
	params = validUserParams()
	params.CreatedAt = time.Time{}
	if _, err := NewUser(params); err == nil {
		t.Fatal("missing created_at must fail")
	}
}
