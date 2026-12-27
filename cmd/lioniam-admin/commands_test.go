// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM admin CLI command validation tests
// +----------------------------------------------------------------------
package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/bootstrap"
	"github.com/darkerjoe/lioniam/platform/config"
)

func TestAdminCLIRunDispatch(t *testing.T) {
	saved := os.Args
	t.Cleanup(func() { os.Args = saved })

	os.Args = []string{"lioniam-admin"}
	if err := run(); err != nil {
		t.Fatalf("run without arguments: %v", err)
	}
	os.Args = []string{"lioniam-admin", "version"}
	if err := run(); err != nil {
		t.Fatalf("run version: %v", err)
	}
	os.Args = []string{"lioniam-admin", "unknown-command"}
	if err := run(); err == nil {
		t.Fatal("run with unknown command must fail")
	}
	output := filepath.Join(t.TempDir(), "dispatch-key.pem")
	os.Args = []string{"lioniam-admin", "gen-key", "-out", output, "-alg", "ES256"}
	if err := run(); err != nil {
		t.Fatalf("run gen-key: %v", err)
	}
	if _, err := os.Stat(output); err != nil {
		t.Fatalf("gen-key did not write output: %v", err)
	}
}

func TestAdminCLIGenKeyValidation(t *testing.T) {
	if err := genKey(nil); err == nil {
		t.Fatal("gen-key without -out must fail")
	}
	if err := genKey([]string{"-out", filepath.Join(t.TempDir(), "bad.pem"), "-alg", "RS512"}); err == nil {
		t.Fatal("gen-key with unsupported algorithm must fail")
	}
	if err := genKey([]string{"-unknown"}); err == nil {
		t.Fatal("gen-key with unknown flag must fail")
	}
	output := filepath.Join(t.TempDir(), "key.pem")
	if err := genKey([]string{"-out", output, "-alg", "ES256"}); err != nil {
		t.Fatalf("gen-key ES256: %v", err)
	}
	raw, err := os.ReadFile(output)
	if err != nil {
		t.Fatalf("read generated key: %v", err)
	}
	if !strings.HasPrefix(string(raw), "-----BEGIN PRIVATE KEY-----") {
		t.Fatalf("generated key is not PKCS8 PEM: %q", string(raw[:min(len(raw), 32)]))
	}
}

func TestAdminCLIRequiredFlagValidation(t *testing.T) {
	t.Setenv("LIONIAM_DB_DSN", "")
	t.Setenv("LIONIAM_ENV", "development")
	tests := []struct {
		name string
		args []string
		run  func([]string) error
	}{
		{"bootstrap-admin", nil, bootstrapAdmin},
		{"create-tenant", nil, createTenant},
		{"approve-registration", nil, approveRegistration},
		{"reject-registration", nil, rejectRegistration},
		{"invite", nil, inviteUser},
		{"create-app", nil, createApplication},
		{"set-user-profile missing fields", []string{"-email", "user@example.com"}, setUserProfile},
		{"set-user-profile conflicting sources", []string{"-email", "user@example.com", "-profile-claims", "{}", "-profile-file", "profile.json"}, setUserProfile},
		{"set-claim-policy", nil, setClaimPolicy},
		{"create-app-request", nil, createApplicationRequest},
		{"approve-app-request", nil, approveApplicationRequest},
		{"reject-app-request", nil, rejectApplicationRequest},
		{"register-resource-type", nil, registerResourceType},
		{"register-permission", nil, registerPermission},
		{"register-signing-key", nil, registerSigningKey},
		{"activate-signing-key", nil, activateSigningKey},
		{"retire-signing-key", nil, retireSigningKey},
		{"create-app-secret", nil, createAppSecret},
		{"list-app-secrets", nil, listAppSecrets},
		{"retire-app-secret", nil, retireAppSecret},
		{"revoke-app-secret", nil, revokeAppSecret},
		{"shadow-history requires persist", []string{"-reset-shadow"}, shadowHistory},
		{"history-backfill same source and target", []string{"-from", "legacy", "-to", "legacy"}, historyBackfill},
		{"history-align-checkpoint invalid target", []string{"-target", "invalid"}, historyAlignCheckpoint},
		{"list-app-requests requires database", nil, listApplicationRequests},
		{"list-signing-keys requires database", nil, listSigningKeys},
		{"ensure-admin-client requires database", nil, ensureAdminClient},
		{"bootstrap-admin unknown flag", []string{"-unknown"}, bootstrapAdmin},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := test.run(test.args); err == nil {
				t.Fatal("command should fail")
			}
		})
	}
}

func TestAdminCLIHelpers(t *testing.T) {
	if got := splitCSV(" openid, profile ,, email "); len(got) != 3 || got[0] != "openid" || got[2] != "email" {
		t.Fatalf("splitCSV = %+v", got)
	}
	if got := splitCSV(" , "); len(got) != 0 {
		t.Fatalf("splitCSV blank = %+v", got)
	}
	if got := normalizeCLIEmail("  User@Example.COM "); got != "user@example.com" {
		t.Fatalf("normalizeCLIEmail = %q", got)
	}
	if got := formatOptionalTime(nil); got != "-" {
		t.Fatalf("formatOptionalTime(nil) = %q", got)
	}
	at := time.Date(2026, 2, 3, 4, 5, 6, 0, time.FixedZone("UTC+8", 8*3600))
	if got := formatOptionalTime(&at); got != "2026-02-02T20:05:06Z" {
		t.Fatalf("formatOptionalTime = %q", got)
	}
	if got := joinFields([]string{"a", "b", "c"}); got != "a,b,c" {
		t.Fatalf("joinFields = %q", got)
	}
	if got := joinFields(nil); got != "" {
		t.Fatalf("joinFields(nil) = %q", got)
	}
	if _, err := historyStoreForName("invalid", nil); err == nil {
		t.Fatal("invalid history store must fail")
	}
	printDevLink(config.Config{Env: "production", AuthUIBaseURL: "https://auth.example.com"}, "/activate", "token")
	printDevLink(config.Config{Env: "test", AuthUIBaseURL: "https://auth.example.com/"}, "/activate", "token")
}

func TestAdminCLIWithAppRequiresDSN(t *testing.T) {
	t.Setenv("LIONIAM_DB_DSN", "")
	t.Setenv("LIONIAM_ENV", "development")
	called := false
	err := withCLIApp(func(_ context.Context, _ *bootstrap.Application, _ config.Config) error {
		called = true
		return nil
	})
	if err == nil {
		t.Fatal("withCLIApp without DSN must fail")
	}
	if called {
		t.Fatal("withCLIApp must not call callback without DSN")
	}
}
