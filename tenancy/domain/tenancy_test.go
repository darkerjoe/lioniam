package domain

import (
	"testing"
	"time"

	platformdomain "github.com/darkerjoe/lioniam/platform/domain"
)

var (
	tenantTestNow = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	tenantTestID  = "019b0000-0000-7000-8000-000000000020"
)

func validTenantParams() NewTenantParams {
	return NewTenantParams{
		ID: tenantTestID, Name: "Acme", Slug: "acme", Status: TenantActive,
		Settings: TenantSettings{"region": "cn"}, CreatedAt: tenantTestNow, UpdatedAt: tenantTestNow,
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

func TestTenantDefensiveSettingsCopy(t *testing.T) {
	params := validTenantParams()
	params.Settings = TenantSettings{"region": "cn", "nested": map[string]any{"flag": true}}
	tenant, err := NewTenant(params)
	if err != nil {
		t.Fatalf("new tenant: %v", err)
	}
	params.Settings["region"] = "us"
	if tenant.Settings()["region"] != "cn" {
		t.Fatal("tenant settings share caller map")
	}
	settings := tenant.Settings()
	settings["region"] = "eu"
	if tenant.Settings()["region"] != "cn" {
		t.Fatal("tenant settings getter returned shared map")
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

func TestParseTenantSettings(t *testing.T) {
	settings, err := ParseTenantSettings([]byte(`{"region":"cn"}`))
	if err != nil || settings["region"] != "cn" {
		t.Fatalf("parse tenant settings: %+v err=%v", settings, err)
	}
	if empty, err := ParseTenantSettings(nil); err != nil || len(empty) != 0 {
		t.Fatalf("empty tenant settings: %+v err=%v", empty, err)
	}
	if _, err := ParseTenantSettings([]byte(`[]`)); err == nil {
		t.Fatal("array tenant settings must be rejected")
	}
	if _, err := ParseTenantSettings([]byte(`null`)); err == nil {
		t.Fatal("null tenant settings must be rejected")
	} else if domainErr, ok := platformdomain.As(err); !ok || domainErr.Kind != platformdomain.KindValidation {
		t.Fatalf("null tenant settings error = %v", err)
	}
}
