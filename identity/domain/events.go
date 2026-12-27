// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM identity/domain/events
// +----------------------------------------------------------------------
package domain

import (
	"time"

	"github.com/darkerjoe/liongo/ddd/domain/event"
)

// UserEventData 是用户生命周期事件快照，不包含密码、会话、令牌或凭据。
type UserEventData struct {
	UserID        string     `json:"user_id"`
	Email         string     `json:"email"`
	DisplayName   string     `json:"display_name"`
	Status        UserStatus `json:"status"`
	Locale        string     `json:"locale,omitempty"`
	Timezone      string     `json:"timezone,omitempty"`
	EmailVerified bool       `json:"email_verified"`
	OccurredAt    time.Time  `json:"occurred_at"`
}

type userEventBase struct {
	data       UserEventData
	occurredOn time.Time
}

func (e userEventBase) GetDesc() string          { return "user lifecycle event" }
func (e userEventBase) GetAttr() any             { return e.data }
func (e userEventBase) GetOccurredOn() time.Time { return e.occurredOn }

// UserCreated 是用户创建事件。
type UserCreated struct{ userEventBase }

func (UserCreated) GetName() string         { return "UserCreated" }
func (UserCreated) OutboxEventType() string { return "user.created" }

// UserProfileUpdated 是用户资料更新事件。
type UserProfileUpdated struct{ userEventBase }

func (UserProfileUpdated) GetName() string         { return "UserProfileUpdated" }
func (UserProfileUpdated) OutboxEventType() string { return "user.profile.updated" }

// UserActivated 是用户激活事件。
type UserActivated struct{ userEventBase }

func (UserActivated) GetName() string         { return "UserActivated" }
func (UserActivated) OutboxEventType() string { return "user.activated" }

// UserDisabledEvent 是用户禁用事件（避免与 UserStatus 常量 UserDisabled 重名）。
type UserDisabledEvent struct{ userEventBase }

func (UserDisabledEvent) GetName() string         { return "UserDisabled" }
func (UserDisabledEvent) OutboxEventType() string { return "user.disabled" }

// UserEnabled 是用户启用事件。
type UserEnabled struct{ userEventBase }

func (UserEnabled) GetName() string         { return "UserEnabled" }
func (UserEnabled) OutboxEventType() string { return "user.enabled" }

// UserDeletionRequested 是用户请求注销事件。
type UserDeletionRequested struct{ userEventBase }

func (UserDeletionRequested) GetName() string         { return "UserDeletionRequested" }
func (UserDeletionRequested) OutboxEventType() string { return "user.deletion_requested" }

func newUserEventData(user User, occurredOn time.Time) UserEventData {
	return UserEventData{
		UserID: user.ID(), Email: user.Email(), DisplayName: user.DisplayName(), Status: user.Status(),
		Locale: user.Locale(), Timezone: user.Timezone(), EmailVerified: user.EmailVerifiedAt() != nil,
		OccurredAt: occurredOn,
	}
}

// UserEvent 是带 Outbox 类型映射的用户领域事件。
type UserEvent interface {
	event.Event
	OutboxEventType() string
}
