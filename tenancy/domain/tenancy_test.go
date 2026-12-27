// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM tenancy/domain/tenancy_test
// +----------------------------------------------------------------------
package domain

import (
	"testing"
	"time"
)

var (
	tenantTestNow = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	tenantTestID  = "019b0000-0000-7000-8000-000000000020"
)

func validTenantParams() NewTenantParams {
	return NewTenantParams{
		ID: tenantTestID, Name: "Acme", Slug: "acme", Status: TenantActive,
		CreatedAt: tenantTestNow, UpdatedAt: tenantTestNow,
	}
}

func TestNewTenantInvariants(t *testing.T) {
	tenant, err := NewTenant(validTenantParams())
	if err != nil {
		t.Fatalf("valid tenant: %v", err)
	}
	if tenant.ID() != tenantTestID || tenant.Name() != "Acme" || tenant.Slug() != "acme" || tenant.Status() != TenantActive {
		t.Fatalf("unexpected tenant: %+v", tenant)
	}

	params := validTenantParams()
	params.Slug = "admin"
	if _, err := NewTenant(params); err == nil {
		t.Fatal("reserved tenant slug must be rejected")
	}
	params = validTenantParams()
	params.Name = ""
	if _, err := NewTenant(params); err == nil {
		t.Fatal("empty tenant name must be rejected")
	}
	params = validTenantParams()
	params.UpdatedAt = tenantTestNow.Add(-time.Hour)
	if _, err := NewTenant(params); err == nil {
		t.Fatal("updated_at before created_at must be rejected")
	}
}

func TestTenantUpdateStatus(t *testing.T) {
	tenant, err := NewTenant(validTenantParams())
	if err != nil {
		t.Fatalf("new tenant: %v", err)
	}
	name := "Acme Updated"
	status := TenantDisabled
	updated, err := tenant.Update(TenantUpdate{Name: &name, Status: &status, UpdatedAt: tenantTestNow.Add(time.Hour)})
	if err != nil || updated.Name() != "Acme Updated" || updated.Status() != TenantDisabled || updated.Slug() != "acme" {
		t.Fatalf("update tenant: %+v err=%v", updated, err)
	}
	invalid := TenantDeleted
	if _, err := tenant.Update(TenantUpdate{Status: &invalid, UpdatedAt: tenantTestNow.Add(time.Hour)}); err == nil {
		t.Fatal("tenant admin update must reject deleted status")
	}
}
