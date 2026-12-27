// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Tenancy service query, DTO, and pagination coverage tests
// +----------------------------------------------------------------------
package service

import (
	"context"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/tenancy/domain"
)

func TestTenancyServiceQueryNamesAndConstructors(t *testing.T) {
	if (ListTenantsQuery{}).QueryName() != "tenancy.list" {
		t.Fatal("unexpected tenant query name")
	}
	if (ListInvitationsQuery{}).QueryName() != "tenancy.invitations.list" {
		t.Fatal("unexpected invitation query name")
	}
	if (ListMembersQuery{}).QueryName() != "tenancy.members.list" {
		t.Fatal("unexpected member query name")
	}
	if _, err := NewTenantQuery(nil); err == nil {
		t.Fatal("nil tenant DAO must fail")
	}
	if _, err := NewInvitationQuery(nil); err == nil {
		t.Fatal("nil invitation DAO must fail")
	}
	if _, err := NewMemberQuery(nil, fakeMemberTenantRepo{}); err == nil {
		t.Fatal("nil member DAO must fail")
	}
	if _, err := NewMemberQuery(&fakeMemberDAO{}, nil); err == nil {
		t.Fatal("nil member tenant repository must fail")
	}
	tenantQuery, err := NewTenantQuery(&fakeTenantDAO{})
	if err != nil {
		t.Fatalf("tenant query: %v", err)
	}
	if _, err := tenantQuery.List(context.Background(), ListTenantsQuery{Limit: 0, Offset: -1}); err != nil {
		t.Fatalf("default tenant page: %v", err)
	}
	if _, err := tenantQuery.List(context.Background(), ListTenantsQuery{Limit: 500}); err != nil {
		t.Fatalf("large tenant page: %v", err)
	}
	memberQuery, err := NewMemberQuery(&fakeMemberDAO{}, fakeMemberTenantRepo{})
	if err != nil {
		t.Fatalf("member query: %v", err)
	}
	if _, err := memberQuery.List(context.Background(), ListMembersQuery{TenantID: "tenant-1", Limit: 0, Offset: -1}); err != nil {
		t.Fatalf("default member page: %v", err)
	}
	if _, err := memberQuery.List(context.Background(), ListMembersQuery{TenantID: "tenant-1", Limit: 500}); err != nil {
		t.Fatalf("large member page: %v", err)
	}
	invitationQuery, err := NewInvitationQuery(&fakeInvitationDAO{})
	if err != nil {
		t.Fatalf("invitation query: %v", err)
	}
	if _, err := invitationQuery.List(context.Background(), ListInvitationsQuery{TenantID: "tenant-1", Limit: 0, Offset: -1}); err != nil {
		t.Fatalf("default invitation page: %v", err)
	}
	if _, err := invitationQuery.List(context.Background(), ListInvitationsQuery{TenantID: "tenant-1", Limit: 500}); err != nil {
		t.Fatalf("large invitation page: %v", err)
	}
}

func TestTenancyServiceDTOMappers(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	tenant, err := domain.NewTenant(domain.NewTenantParams{
		ID: "019b0000-0000-7000-8000-000000009101", Name: "Tenant DTO", Slug: "tenant-dto",
		Status: domain.TenantActive, CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		t.Fatalf("new tenant: %v", err)
	}
	tenantDTO := TenantDTOFrom(tenant)
	if tenantDTO.ID != tenant.ID() || tenantDTO.Slug != "tenant-dto" || tenantDTO.Status != "active" {
		t.Fatalf("TenantDTOFrom = %+v", tenantDTO)
	}
	joinedAt := now
	memberView := domain.MemberView{
		Membership: domain.Membership{
			ID: "member-1", TenantID: tenant.ID(), UserID: "user-1", Status: domain.MembershipActive,
			IsHome: true, JoinedAt: &joinedAt, CreatedAt: now, UpdatedAt: now,
		},
		User: domain.UserSummary{ID: "user-1", Email: "member@example.com", DisplayName: "Member", Status: "active"},
	}
	memberDTO := MemberDTOFrom(memberView)
	if memberDTO.ID != "member-1" || memberDTO.User.Email != "member@example.com" || memberDTO.JoinedAt == nil || !memberDTO.IsHome {
		t.Fatalf("MemberDTOFrom = %+v", memberDTO)
	}
	invitedAt := now
	invitationView := domain.InvitationView{
		Invitation: domain.Invitation{
			ID: "invitation-1", TenantID: tenant.ID(), Email: "invite@example.com", Status: domain.InvitationPending,
			InvitedByUserID: "inviter-1", ExpiresAt: now.Add(time.Hour),
			CreatedAt: now, AcceptedAt: &joinedAt, RevokedAt: &invitedAt,
		},
		RoleIDs: []string{"role-1"},
	}
	invitationDTO := InvitationDTOFrom(invitationView)
	if invitationDTO.ID != "invitation-1" || invitationDTO.InvitedByUserID == nil || *invitationDTO.InvitedByUserID != "inviter-1" ||
		invitationDTO.AcceptedByUserID != nil || len(invitationDTO.RoleIDs) != 1 || invitationDTO.AcceptedAt == nil {
		t.Fatalf("InvitationDTOFrom = %+v", invitationDTO)
	}
	emptyInvitation := InvitationDTOFrom(domain.InvitationView{Invitation: domain.Invitation{ID: "invitation-2"}})
	if emptyInvitation.RoleIDs == nil || emptyInvitation.InvitedByUserID != nil || emptyInvitation.AcceptedByUserID != nil {
		t.Fatalf("empty InvitationDTOFrom = %+v", emptyInvitation)
	}
}
