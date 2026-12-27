// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Tenant domain event and deleted-at coverage tests
// +----------------------------------------------------------------------
package domain

import (
	"testing"
	"time"
)

func TestTenantEventsAndDeletedAtCoverage(t *testing.T) {
	deletedAt := tenantTestNow.Add(time.Hour)
	params := validTenantParams()
	params.DeletedAt = &deletedAt
	tenant, err := NewTenant(params)
	if err != nil {
		t.Fatalf("new tenant with deleted_at: %v", err)
	}
	if tenant.DeletedAt() == nil || !tenant.DeletedAt().Equal(deletedAt) {
		t.Fatalf("deleted_at = %v", tenant.DeletedAt())
	}
	deletedAt = deletedAt.Add(time.Hour)
	if !tenant.DeletedAt().Equal(tenantTestNow.Add(time.Hour)) {
		t.Fatal("tenant shares caller deleted_at pointer")
	}

	created := tenant.RecordCreated(time.Time{})
	events := created.Events()
	if len(events) != 1 {
		t.Fatalf("created events = %d", len(events))
	}
	if events[0].GetName() != "TenantCreated" || outboxEventType(events[0]) != "tenant.created" ||
		events[0].GetDesc() == "" || !events[0].GetOccurredOn().Equal(tenant.UpdatedAt()) {
		t.Fatalf("created event = %+v", events[0])
	}
	data, ok := events[0].GetAttr().(TenantEventData)
	if !ok || data.TenantID != tenant.ID() || data.Name != tenant.Name() || data.Status != tenant.Status() {
		t.Fatalf("created event data = %+v", events[0].GetAttr())
	}
	events[0] = nil
	if created.Events()[0] == nil {
		t.Fatal("Events returned shared event slice")
	}
	cleared := created.ClearEvents()
	if len(cleared.Events()) != 0 || len(created.Events()) != 1 {
		t.Fatalf("ClearEvents cleared=%d original=%d", len(cleared.Events()), len(created.Events()))
	}

	name := "Acme Renamed"
	renamed, err := tenant.Update(TenantUpdate{Name: &name, UpdatedAt: tenantTestNow.Add(time.Hour)})
	if err != nil || len(renamed.Events()) != 1 || namedEvent(renamed) != "TenantUpdated" {
		t.Fatalf("renamed events = %+v, %v", renamed.Events(), err)
	}
	disabledStatus := TenantDisabled
	disabled, err := tenant.Update(TenantUpdate{Status: &disabledStatus, UpdatedAt: tenantTestNow.Add(time.Hour)})
	if err != nil || len(disabled.Events()) != 1 || namedEvent(disabled) != "TenantDisabled" {
		t.Fatalf("disabled events = %+v, %v", disabled.Events(), err)
	}
	enabledStatus := TenantActive
	enabled, err := disabled.Update(TenantUpdate{Status: &enabledStatus, UpdatedAt: tenantTestNow.Add(2 * time.Hour)})
	if err != nil || len(enabled.Events()) != 2 || eventName(enabled.Events()[1]) != "TenantEnabled" {
		t.Fatalf("enabled events = %+v, %v", enabled.Events(), err)
	}
}

func namedEvent(tenant Tenant) string {
	events := tenant.Events()
	if len(events) == 0 {
		return ""
	}
	return eventName(events[0])
}

func eventName(value interface{ GetName() string }) string {
	return value.GetName()
}

func outboxEventType(value any) string {
	event, ok := value.(interface{ OutboxEventType() string })
	if !ok {
		return ""
	}
	return event.OutboxEventType()
}
