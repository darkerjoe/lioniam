// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 运维 CLI（version / gen-key / M2 引导与审核命令）
// +----------------------------------------------------------------------
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
)

const version = "0.3.0-m3"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "lioniam-admin:", err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: lioniam-admin <version|gen-key|bootstrap-admin|create-tenant|approve-registration|reject-registration|invite|create-app|ensure-admin-client|set-claim-policy|set-user-profile|create-app-secret|list-app-secrets|retire-app-secret|revoke-app-secret|create-app-request|list-app-requests|approve-app-request|reject-app-request|register-resource-type|register-permission|register-signing-key|activate-signing-key|retire-signing-key|list-signing-keys|shadow-history|history-backfill|history-align-checkpoint> [flags]")
		return nil
	}
	switch os.Args[1] {
	case "version":
		fmt.Println(version)
		return nil
	case "gen-key":
		return genKey(os.Args[2:])
	case "bootstrap-admin":
		return bootstrapAdmin(os.Args[2:])
	case "create-tenant":
		return createTenant(os.Args[2:])
	case "approve-registration":
		return approveRegistration(os.Args[2:])
	case "reject-registration":
		return rejectRegistration(os.Args[2:])
	case "invite":
		return inviteUser(os.Args[2:])
	case "create-app":
		return createApplication(os.Args[2:])
	case "ensure-admin-client":
		return ensureAdminClient(os.Args[2:])
	case "set-claim-policy":
		return setClaimPolicy(os.Args[2:])
	case "set-user-profile":
		return setUserProfile(os.Args[2:])
	case "create-app-secret":
		return createAppSecret(os.Args[2:])
	case "list-app-secrets":
		return listAppSecrets(os.Args[2:])
	case "retire-app-secret":
		return retireAppSecret(os.Args[2:])
	case "revoke-app-secret":
		return revokeAppSecret(os.Args[2:])
	case "create-app-request":
		return createApplicationRequest(os.Args[2:])
	case "list-app-requests":
		return listApplicationRequests(os.Args[2:])
	case "approve-app-request":
		return approveApplicationRequest(os.Args[2:])
	case "reject-app-request":
		return rejectApplicationRequest(os.Args[2:])
	case "register-resource-type":
		return registerResourceType(os.Args[2:])
	case "register-permission":
		return registerPermission(os.Args[2:])
	case "register-signing-key":
		return registerSigningKey(os.Args[2:])
	case "activate-signing-key":
		return activateSigningKey(os.Args[2:])
	case "retire-signing-key":
		return retireSigningKey(os.Args[2:])
	case "list-signing-keys":
		return listSigningKeys(os.Args[2:])
	case "shadow-history":
		return shadowHistory(os.Args[2:])
	case "history-backfill":
		return historyBackfill(os.Args[2:])
	case "history-align-checkpoint":
		return historyAlignCheckpoint(os.Args[2:])
	default:
		return fmt.Errorf("unknown command %q", os.Args[1])
	}
}

func genKey(args []string) error {
	fs := flag.NewFlagSet("gen-key", flag.ContinueOnError)
	out := fs.String("out", "", "output PEM file (required)")
	alg := fs.String("alg", "RS256", "RS256 or ES256")
	bits := fs.Int("bits", 3072, "RSA key size")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return fmt.Errorf("-out is required")
	}
	var block *pem.Block
	switch *alg {
	case "RS256":
		key, err := rsa.GenerateKey(rand.Reader, *bits)
		if err != nil {
			return err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return err
		}
		block = &pem.Block{Type: "PRIVATE KEY", Bytes: der}
	case "ES256":
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return err
		}
		block = &pem.Block{Type: "PRIVATE KEY", Bytes: der}
	default:
		return fmt.Errorf("unsupported algorithm %q", *alg)
	}
	if err := os.WriteFile(*out, pem.EncodeToMemory(block), 0o600); err != nil {
		return err
	}
	fmt.Printf("wrote %s (%s)\n", *out, *alg)
	return nil
}
