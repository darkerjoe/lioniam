// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: User read-side DTO
// +----------------------------------------------------------------------
package service

import (
	"encoding/json"
	"time"

	"github.com/darkerjoe/lioniam/identity/domain"
)

// UserDTO is the read-side transport DTO for users.
type UserDTO struct {
	ID              string          `json:"id"`
	Email           string          `json:"email"`
	EmailVerified   bool            `json:"email_verified"`
	EmailVerifiedAt *time.Time      `json:"email_verified_at"`
	DisplayName     string          `json:"display_name"`
	ProfileClaims   json.RawMessage `json:"profile_claims"`
	Locale          *string         `json:"locale"`
	Timezone        *string         `json:"timezone"`
	Status          string          `json:"status"`
	LastLoginAt     *time.Time      `json:"last_login_at"`
	CreatedAt       time.Time       `json:"created_at"`
	UpdatedAt       time.Time       `json:"updated_at"`
	DisabledAt      *time.Time      `json:"disabled_at"`
	DeletedAt       *time.Time      `json:"deleted_at"`
}

// UserDTOFrom maps a domain user to the read-side DTO.
func UserDTOFrom(user domain.User) UserDTO {
	claims, err := json.Marshal(user.ProfileClaims())
	if err != nil {
		claims = []byte(`{}`)
	}
	return UserDTO{
		ID: user.ID(), Email: user.Email(), EmailVerified: user.EmailVerifiedAt() != nil,
		EmailVerifiedAt: user.EmailVerifiedAt(), DisplayName: user.DisplayName(),
		ProfileClaims: claims, Locale: nullableString(user.Locale()), Timezone: nullableString(user.Timezone()),
		Status: string(user.Status()), LastLoginAt: user.LastLoginAt(), CreatedAt: user.CreatedAt(),
		UpdatedAt: user.UpdatedAt(), DisabledAt: user.DisabledAt(), DeletedAt: user.DeletedAt(),
	}
}

func nullableString(value string) *string {
	if value == "" {
		return nil
	}
	copy := value
	return &copy
}
