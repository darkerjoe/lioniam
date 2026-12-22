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

const version = "0.2.0-m2"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "lioniam-admin:", err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: lioniam-admin <version|gen-key|bootstrap-admin|create-tenant|approve-registration|reject-registration|invite|create-app|ensure-admin-client> [flags]")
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
