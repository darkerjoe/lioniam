// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/infra generic authentication repository integration tests
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/darkerjoe/lioniam/platform/ids"
)

func TestGenericAuthenticationRepositories(t *testing.T) {
	ctx := context.Background()
	pool := openIdentityCoveragePool(t, ctx)
	now := time.Now().UTC().Truncate(time.Second)
	user, userID, _ := identityCoverageUser(t, now, domain.UserActive)
	if err := NewUserStore(pool).Create(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}

	providers := NewAuthProviderStore(pool)
	provider := domain.AuthProvider{
		ID: ids.MustNew(), Key: "wechat-" + ids.MustNew(), Method: "wechat", Driver: "wechat",
		Channel: "web_qr", Config: []byte(`{"app_id":"wx"}`), SecretRefs: []byte(`{"app_secret":"LIONIAM_TEST_WECHAT_SECRET"}`),
		Enabled: true, CreatedAt: now, UpdatedAt: now,
	}
	if err := providers.Create(ctx, provider); err != nil {
		t.Fatalf("create provider: %v", err)
	}
	if got, err := providers.FindByID(ctx, provider.ID); err != nil || got.Key != provider.Key || !got.Enabled {
		t.Fatalf("find provider = %+v err=%v", got, err)
	}
	if got, err := providers.FindByKey(ctx, provider.Key); err != nil || got.ID != provider.ID {
		t.Fatalf("find provider key = %+v err=%v", got, err)
	}
	if got, err := providers.List(ctx, "", "wechat"); err != nil || len(got) == 0 {
		t.Fatalf("list providers = %+v err=%v", got, err)
	}
	if got, err := providers.ListEnabled(ctx, "", "wechat"); err != nil || len(got) == 0 {
		t.Fatalf("list enabled providers = %+v err=%v", got, err)
	}
	provider.Enabled = false
	provider.UpdatedAt = now.Add(time.Second)
	if err := providers.Update(ctx, provider); err != nil {
		t.Fatalf("update provider: %v", err)
	}

	authenticators := NewAuthenticatorStore(pool)
	authenticator := domain.Authenticator{
		ID: ids.MustNew(), UserID: userID, Method: "wechat", Driver: "wechat", ProviderID: provider.ID,
		Subject: "openid-" + ids.MustNew(), Identifier: "openid", Status: domain.AuthenticatorActive,
		Metadata: []byte(`{"channel":"web_qr"}`), CreatedAt: now, UpdatedAt: now,
	}
	if err := authenticators.Create(ctx, authenticator); err != nil {
		t.Fatalf("create authenticator: %v", err)
	}
	if got, err := authenticators.FindByID(ctx, authenticator.ID); err != nil || got.UserID != userID || got.Method != "wechat" {
		t.Fatalf("find authenticator = %+v err=%v", got, err)
	}
	if got, err := authenticators.FindByUserID(ctx, userID); err != nil || len(got) == 0 {
		t.Fatalf("list authenticators = %+v err=%v", got, err)
	}
	authenticator.Status = domain.AuthenticatorActive
	authenticator.UpdatedAt = now.Add(time.Second)
	if err := authenticators.Update(ctx, authenticator); err != nil {
		t.Fatalf("update authenticator: %v", err)
	}
	if err := authenticators.Revoke(ctx, authenticator.ID, "test", now.Add(2*time.Second)); err != nil {
		t.Fatalf("revoke authenticator: %v", err)
	}

	aliases := NewIdentityAliasStore(pool)
	alias := domain.IdentityAlias{
		ID: ids.MustNew(), UserID: userID, AuthenticatorID: authenticator.ID, Namespace: "wechat-op",
		AliasType: "openid", AliasValue: "openid-" + ids.MustNew(), VerifiedAt: now, CreatedAt: now, UpdatedAt: now,
	}
	if err := aliases.Create(ctx, alias); err != nil {
		t.Fatalf("create alias: %v", err)
	}
	if got, err := aliases.FindByKey(ctx, alias.Namespace, alias.AliasType, alias.AliasValue); err != nil || got.UserID != userID {
		t.Fatalf("find alias = %+v err=%v", got, err)
	}
	if got, err := aliases.FindByUserID(ctx, userID); err != nil || len(got) == 0 {
		t.Fatalf("list aliases = %+v err=%v", got, err)
	}
	if err := aliases.Delete(ctx, alias.ID); err != nil {
		t.Fatalf("delete alias: %v", err)
	}

	challenges := NewAuthChallengeStore(pool)
	challenge := domain.AuthChallenge{
		ID: ids.MustNew(), Purpose: "test", Method: "sms", Driver: "sms", ApplicationID: "",
		Identifier: "+8613800138000", ChallengeHash: "hash-" + ids.MustNew(), MaxAttempts: 5,
		ExpiresAt: now.Add(time.Minute), Metadata: []byte(`{}`), CreatedAt: now, UpdatedAt: now,
	}
	if err := challenges.Create(ctx, challenge); err != nil {
		t.Fatalf("create challenge: %v", err)
	}
	if got, err := challenges.FindByID(ctx, challenge.ID); err != nil || got.Identifier != challenge.Identifier {
		t.Fatalf("find challenge = %+v err=%v", got, err)
	}
	challenge.Attempts = 1
	challenge.UpdatedAt = now.Add(time.Second)
	if err := challenges.Update(ctx, challenge); err != nil {
		t.Fatalf("update challenge: %v", err)
	}
	if err := challenges.Consume(ctx, challenge.ID, now.Add(2*time.Second)); err != nil {
		t.Fatalf("consume challenge: %v", err)
	}
}
