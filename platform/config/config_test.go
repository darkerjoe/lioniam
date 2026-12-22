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
}

func TestValidateProductionRequiresTLSAndDatabase(t *testing.T) {
	cfg := Config{
		Env:                   "production",
		HTTPAddr:              ":8080",
		PublicURL:             "http://iam.example.com",
		CookieSecure:          true,
		DBDSN:                 "postgres://example",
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

func TestLoadRejectsEmptyHTTPAddr(t *testing.T) {
	t.Setenv("LIONIAM_ENV", "development")
	t.Setenv("LIONIAM_HTTP_ADDR", "")
	t.Setenv("LIONIAM_PUBLIC_URL", "")
	if _, err := Load(); err == nil {
		t.Fatal("expected empty HTTP addr to fail validation")
	}
}
