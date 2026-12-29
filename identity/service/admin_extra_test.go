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
	"testing"
	"time"

	identitydomain "github.com/darkerjoe/lioniam/identity/domain"
)

func TestIdentityQueryNamesAndDTOMappers(t *testing.T) {
	if (ListUsersQuery{}).QueryName() != "identity.users.list" {
		t.Fatal("unexpected user query name")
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
}
