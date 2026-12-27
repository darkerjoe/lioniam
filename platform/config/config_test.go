// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM platform/config/config_test
// +----------------------------------------------------------------------
package config

import (
	"testing"
	"time"
)

func TestLoadReadsEnvironment(t *testing.T) {
	t.Setenv("LIONIAM_ENV", "development")
	t.Setenv("LIONIAM_HTTP_ADDR", ":9090")
	t.Setenv("LIONIAM_PUBLIC_URL", "http://localhost:9090/")
	t.Setenv("LIONIAM_API_AUDIENCE", "lioniam-api-test")
	t.Setenv("LIONIAM_DB_DSN", "")
	t.Setenv("LIONIAM_SIGNING_KEY_FILE", "")
	t.Setenv("LIONIAM_MAIL_BACKEND", "smtp")
	t.Setenv("LIONIAM_SMTP_HOST", "smtp.163.com")
	t.Setenv("LIONIAM_SMTP_PORT", "465")
	t.Setenv("LIONIAM_SMTP_IMPLICIT_TLS", "true")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.HTTPAddr != ":9090" {
		t.Fatalf("HTTPAddr = %q", cfg.HTTPAddr)
	}
	if cfg.PublicURL != "http://localhost:9090" {
		t.Fatalf("PublicURL = %q", cfg.PublicURL)
	}
	if cfg.AuthUIBaseURL != "http://localhost:9090/auth" {
		t.Fatalf("AuthUIBaseURL = %q", cfg.AuthUIBaseURL)
	}
	if cfg.MailBackend != "smtp" || cfg.SMTPHost != "smtp.163.com" || cfg.SMTPPort != 465 || !cfg.SMTPImplicitTLS {
		t.Fatalf("SMTP config = backend=%q host=%q port=%d implicitTLS=%v", cfg.MailBackend, cfg.SMTPHost, cfg.SMTPPort, cfg.SMTPImplicitTLS)
	}
	if cfg.HistoryMode != HistoryModeLiongo {
		t.Fatalf("default HistoryMode = %q, want %q", cfg.HistoryMode, HistoryModeLiongo)
	}
}

func TestLoadReadsOpsAdminSettings(t *testing.T) {
	t.Setenv("LIONIAM_ENV", "development")
	t.Setenv("LIONIAM_HTTP_ADDR", ":8080")
	t.Setenv("LIONIAM_PUBLIC_URL", "http://localhost:8080")
	t.Setenv("LIONIAM_DB_DSN", "")
	t.Setenv("LIONIAM_OPS_ADMIN_ADDR", "127.0.0.1:9090")
	t.Setenv("LIONIAM_OPS_ADMIN_ALLOWED_CIDRS", "127.0.0.1/32,10.20.0.0/16")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.OpsAdminAddr != "127.0.0.1:9090" || len(cfg.OpsAdminAllowedCIDRs) != 2 {
		t.Fatalf("ops config=%+v", cfg.OpsAdminAllowedCIDRs)
	}
	t.Setenv("LIONIAM_OPS_ADMIN_ALLOWED_CIDRS", "invalid")
	if _, err := Load(); err == nil {
		t.Fatal("invalid ops CIDR must fail validation")
	}
}

func TestHistoryModeValidation(t *testing.T) {
	t.Setenv("LIONIAM_ENV", "development")
	t.Setenv("LIONIAM_HTTP_ADDR", ":8080")
	t.Setenv("LIONIAM_PUBLIC_URL", "http://localhost:8080")
	t.Setenv("LIONIAM_DB_DSN", "")
	t.Setenv("LIONIAM_HISTORY_MODE", "invalid")
	if _, err := Load(); err == nil {
		t.Fatal("invalid history mode must fail validation")
	}
	t.Setenv("LIONIAM_HISTORY_MODE", "shadow")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.HistoryReadsShadow() {
		t.Fatal("shadow mode must read the shadow history table")
	}
	t.Setenv("LIONIAM_HISTORY_MODE", "legacy")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load legacy: %v", err)
	}
	if cfg.HistoryReadsShadow() {
		t.Fatal("legacy mode must keep the legacy history read path")
	}
}

func TestValidateProductionRequiresTLSAndDatabase(t *testing.T) {
	cfg := Config{
		Env:                   "production",
		HTTPAddr:              ":8080",
		PublicURL:             "http://iam.example.com",
		CookieSecure:          true,
		DBDSN:                 "postgres://example",
		DBMaxConns:            10,
		DBMinConns:            0,
		EmailPayloadKey:       "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
		AuthCodeTTL:           time.Minute,
		AccessTokenTTL:        time.Minute,
		RefreshTokenTTL:       time.Minute,
		SessionIdleTTL:        time.Minute,
		SessionAbsoluteTTL:    time.Minute,
		LoginMaxFailures:      5,
		LoginWindow:           time.Minute,
		RegisterMaxAttempts:   5,
		RegisterWindow:        time.Minute,
		ResetMaxAttempts:      5,
		ResetWindow:           time.Minute,
		InvitationMaxAttempts: 5,
		InvitationWindow:      time.Minute,
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected production public URL https validation to fail")
	}
	cfg.PublicURL = "https://iam.example.com"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestLoadRejectsInvalidDBConnectionLimits(t *testing.T) {
	t.Setenv("LIONIAM_ENV", "development")
	t.Setenv("LIONIAM_HTTP_ADDR", ":8080")
	t.Setenv("LIONIAM_PUBLIC_URL", "http://localhost:8080")
	t.Setenv("LIONIAM_DB_MAX_OPEN_CONNS", "0")
	if _, err := Load(); err == nil {
		t.Fatal("expected zero DB max connections to fail validation")
	}

	t.Setenv("LIONIAM_DB_MAX_OPEN_CONNS", "10")
	t.Setenv("LIONIAM_DB_MIN_IDLE_CONNS", "11")
	if _, err := Load(); err == nil {
		t.Fatal("expected min idle connections above max to fail validation")
	}
}

func TestLoadRejectsEmptyHTTPAddr(t *testing.T) {
	t.Setenv("LIONIAM_ENV", "development")
	t.Setenv("LIONIAM_HTTP_ADDR", "")
	t.Setenv("LIONIAM_PUBLIC_URL", "")
	if _, err := Load(); err == nil {
		t.Fatal("expected empty HTTP addr to fail validation")
	}
}
