// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Identity registration rejection and DTO mapper tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"testing"
	"time"

	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
)

func TestIdentityRejectRegistrationCoverage(t *testing.T) {
	ctx := context.Background()
	svc, users, _, _, registrations, _, audit, _ := identityAdminFixture(t)
	if err := svc.RejectRegistration(ctx, "019b0000-0000-7000-8000-000000007099", "reviewer", "reason"); err == nil {
		t.Fatal("missing registration must fail")
	}
	completed := identitydomain.RegistrationRequest{
		ID: "019b0000-0000-7000-8000-000000007040", Email: "completed@example.com",
		Status: identitydomain.RegistrationCompleted, CreatedAt: identityAdminNow, UpdatedAt: identityAdminNow,
	}
	registrations.byID[completed.ID] = completed
	if err := svc.RejectRegistration(ctx, completed.ID, "reviewer", "reason"); err == nil {
		t.Fatal("completed registration must not be rejected")
	}
	reviewer := identityAdminUser(t, "019b0000-0000-7000-8000-000000007041", "self-review@example.com", identitydomain.UserActive)
	if err := users.Create(ctx, reviewer); err != nil {
		t.Fatalf("create reviewer: %v", err)
	}
	selfReview := identitydomain.RegistrationRequest{
		ID: "019b0000-0000-7000-8000-000000007042", Email: "self-review@example.com",
		Status: identitydomain.RegistrationPendingReview, CreatedAt: identityAdminNow, UpdatedAt: identityAdminNow,
	}
	registrations.byID[selfReview.ID] = selfReview
	if err := svc.RejectRegistration(ctx, selfReview.ID, reviewer.ID(), "self"); err == nil {
		t.Fatal("self-review rejection must fail")
	}
	other := identityAdminUser(t, "019b0000-0000-7000-8000-000000007043", "other-reviewer@example.com", identitydomain.UserActive)
	if err := users.Create(ctx, other); err != nil {
		t.Fatalf("create other reviewer: %v", err)
	}
	if err := svc.RejectRegistration(ctx, selfReview.ID, other.ID(), "not eligible"); err != nil {
		t.Fatalf("RejectRegistration: %v", err)
	}
	rejected := registrations.byID[selfReview.ID]
	if rejected.Status != identitydomain.RegistrationRejected || rejected.ReviewedByUserID != other.ID() ||
		rejected.RejectReason != "not eligible" || rejected.ReviewedAt == nil {
		t.Fatalf("rejected registration = %+v", rejected)
	}
	actions := map[string]bool{}
	for _, event := range audit.events {
		actions[event.Action] = true
	}
	if !actions["registration.rejection_denied"] || !actions["registration.rejected"] {
		t.Fatalf("rejection audit actions = %+v", actions)
	}
}

func TestIdentityQueryNamesAndDTOMappers(t *testing.T) {
	if (ListUsersQuery{}).QueryName() != "identity.users.list" {
		t.Fatal("unexpected user query name")
	}
	if (ListRegistrationRequestsQuery{}).QueryName() != "identity.registrations.list" {
		t.Fatal("unexpected registration query name")
	}
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	user, err := identitydomain.NewUser(identitydomain.NewUserParams{
		ID: "019b0000-0000-7000-8000-000000007050", Email: "dto@example.com", DisplayName: "DTO User",
		Status: identitydomain.UserActive, CreatedAt: now, UpdatedAt: now, EmailVerifiedAt: &now,
	})
	if err != nil {
		t.Fatalf("new user: %v", err)
	}
	userDTO := UserDTOFrom(user)
	if userDTO.ID != user.ID() || userDTO.Email != user.Email() || !userDTO.EmailVerified ||
		userDTO.EmailVerifiedAt == nil || userDTO.ProfileClaims == nil || userDTO.Status != "active" {
		t.Fatalf("UserDTOFrom = %+v", userDTO)
	}
	reviewedAt := now
	registration := identitydomain.RegistrationRequest{
		ID: "019b0000-0000-7000-8000-000000007051", Email: "registration-dto@example.com",
		DisplayName: "Registration DTO", RequestedTenantID: "tenant-1", SourceAppID: "app-1",
		Status: identitydomain.RegistrationRejected, ReviewedByUserID: "reviewer-1",
		ReviewedAt: &reviewedAt, RejectReason: "not eligible", CreatedUserID: "user-1",
		CreatedAt: now, UpdatedAt: now,
	}
	registrationDTO := RegistrationDTOFrom(registration)
	if registrationDTO.ID != registration.ID || registrationDTO.Status != string(registration.Status) ||
		registrationDTO.RequestedTenantID == nil || *registrationDTO.RequestedTenantID != "tenant-1" ||
		registrationDTO.RejectReason == nil || *registrationDTO.RejectReason != "not eligible" ||
		registrationDTO.ReviewedAt == nil {
		t.Fatalf("RegistrationDTOFrom = %+v", registrationDTO)
	}
}
