// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Admin CLI command dispatch coverage tests
// +----------------------------------------------------------------------
package main

import (
	"os"
	"testing"
)

func TestAdminCLIRunDispatchCoverage(t *testing.T) {
	original := os.Args
	t.Cleanup(func() { os.Args = original })
	os.Args = []string{"lioniam-admin"}
	if err := run(); err != nil {
		t.Fatalf("run without args: %v", err)
	}
	os.Args = []string{"lioniam-admin", "version"}
	if err := run(); err != nil {
		t.Fatalf("version: %v", err)
	}
	os.Args = []string{"lioniam-admin", "not-a-command"}
	if err := run(); err == nil {
		t.Fatal("unknown command must fail")
	}
	commands := []string{
		"gen-key", "bootstrap-admin", "create-tenant", "approve-registration", "reject-registration",
		"invite", "create-app", "ensure-admin-client", "set-claim-policy", "set-user-profile",
		"create-app-secret", "list-app-secrets", "retire-app-secret", "revoke-app-secret",
		"create-app-request", "list-app-requests", "approve-app-request", "reject-app-request",
		"register-resource-type", "register-permission", "register-signing-key",
		"activate-signing-key", "retire-signing-key", "list-signing-keys",
		"shadow-history", "history-backfill", "history-align-checkpoint",
	}
	for _, command := range commands {
		t.Run(command, func(t *testing.T) {
			os.Args = []string{"lioniam-admin", command, "-invalid-flag"}
			if err := run(); err == nil {
				t.Fatalf("%s with invalid flag must fail", command)
			}
		})
	}
}
