// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/service invitation activation failure tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/identity/domain"
	tenancydomain "github.com/darkerjoe/lioniam/tenancy/domain"
)

func TestInvitationActivationFailures(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	svc, _, _, _, _ := newTestService(t)
	if err := svc.Activate(ctx, "invitation-token", "invalid"); err == nil {
		t.Fatal("invalid invitation password must fail")
	}
	if err := svc.Activate(ctx, "invitation-token", "valid password 123"); err == nil {
		t.Fatal("activation without invitation service must fail")
	}
	svc.opts.Invitations = &fakeInvitationService{findErr: errors.New("invitation store failed")}
	if err := svc.Activate(ctx, "invitation-token", "valid password 123"); err == nil {
		t.Fatal("invitation lookup error must fail")
	}
	users := svc.opts.Users.(*fakeUsers)
	existing, err := domain.NewUser(domain.NewUserParams{
		ID: "019b0000-0000-7000-8000-000000002001", Email: "existing-invite@example.com",
		DisplayName: "Existing", Status: domain.UserActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	users.byEmail[existing.Email()] = existing.ID()
	users.byID[existing.ID()] = existing
	svc.opts.Invitations = &fakeInvitationService{invitation: tenancydomain.Invitation{
		ID: "inv-1", TenantID: "tenant-1", Email: existing.Email(),
		Status: tenancydomain.InvitationPending, ExpiresAt: now.Add(time.Hour),
	}}
	if err := svc.Activate(ctx, "invitation-token", "valid password 123"); err == nil {
		t.Fatal("invitation for existing email must fail")
	}
	svc.opts.Invitations = &fakeInvitationService{
		invitation: tenancydomain.Invitation{
			ID: "inv-2", TenantID: "tenant-1", Email: "accept-error@example.com",
			Status: tenancydomain.InvitationPending, ExpiresAt: now.Add(time.Hour),
		},
		acceptErr: errors.New("accept failed"),
	}
	if err := svc.Activate(ctx, "invitation-token", "valid password 123"); err == nil {
		t.Fatal("accept invitation error must fail")
	}
}
