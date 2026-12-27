// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM tenancy/domain/events
// +----------------------------------------------------------------------
package domain

import (
	"time"

	"github.com/darkerjoe/liongo/ddd/domain/event"
)

// TenantEventData 是租户生命周期事件快照。
type TenantEventData struct {
	TenantID   string       `json:"tenant_id"`
	Name       string       `json:"name"`
	Slug       string       `json:"slug"`
	Status     TenantStatus `json:"status"`
	OccurredAt time.Time    `json:"occurred_at"`
}

type tenantEventBase struct {
	data       TenantEventData
	occurredOn time.Time
}

func (e tenantEventBase) GetDesc() string          { return "tenant lifecycle event" }
func (e tenantEventBase) GetAttr() any             { return e.data }
func (e tenantEventBase) GetOccurredOn() time.Time { return e.occurredOn }

// TenantCreated 是租户创建事件。
type TenantCreated struct{ tenantEventBase }

func (TenantCreated) GetName() string         { return "TenantCreated" }
func (TenantCreated) OutboxEventType() string { return "tenant.created" }

// TenantUpdated 是租户资料更新事件。
type TenantUpdated struct{ tenantEventBase }

func (TenantUpdated) GetName() string         { return "TenantUpdated" }
func (TenantUpdated) OutboxEventType() string { return "tenant.updated" }

// TenantDisabledEvent 是租户禁用事件（避免与 TenantStatus 常量重名）。
type TenantDisabledEvent struct{ tenantEventBase }

func (TenantDisabledEvent) GetName() string         { return "TenantDisabled" }
func (TenantDisabledEvent) OutboxEventType() string { return "tenant.disabled" }

// TenantEnabledEvent 是租户启用事件。
type TenantEnabledEvent struct{ tenantEventBase }

func (TenantEnabledEvent) GetName() string         { return "TenantEnabled" }
func (TenantEnabledEvent) OutboxEventType() string { return "tenant.enabled" }

func newTenantEventData(tenant Tenant, occurredOn time.Time) TenantEventData {
	return TenantEventData{
		TenantID: tenant.ID(), Name: tenant.Name(), Slug: tenant.Slug(),
		Status: tenant.Status(), OccurredAt: occurredOn,
	}
}

// TenantEvent 是带 Outbox 类型映射的租户领域事件。
type TenantEvent interface {
	event.Event
	OutboxEventType() string
}
