// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM oauth/infra/integration_test
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/oauth/service"
	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/darkerjoe/lioniam/platform/ids"
)

func TestFlowStoreRoundTrip(t *testing.T) {
	dsn := os.Getenv("LIONIAM_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("LIONIAM_TEST_DB_DSN is not set")
	}
	ctx := context.Background()
	pool, err := database.Open(ctx, dsn, database.Options{ConnectTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer pool.Close()
	now := time.Now().UTC().Truncate(time.Second)
	appID := ids.MustNew()
	requestID := ids.MustNew()
	conn := database.Conn(ctx, pool)
	if _, err := conn.Exec(ctx, `INSERT INTO applications (
		app_id, slug, name, status, is_system, client_type, token_endpoint_auth_method,
		allowed_grant_types, redirect_uris, allowed_scopes, branding
	) VALUES ($1::uuid, $2, 'Flow Demo', 'active', FALSE, 'confidential', 'client_secret_basic',
		ARRAY['authorization_code'], ARRAY['https://app.example.com/callback'], ARRAY['openid', 'profile'],
		'{"display_name":"Flow Demo"}'::jsonb)`,
		appID, "flow-demo-"+appID); err != nil {
		t.Fatalf("create application: %v", err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO oauth_authorize_requests (
		id, app_id, redirect_uri, scope, code_challenge, code_challenge_method, status, expires_at
	) VALUES ($1::uuid, $2::uuid, 'https://app.example.com/callback', 'openid profile', 'challenge', 'S256', 'pending_login', $3)`,
		requestID, appID, now.Add(time.Hour)); err != nil {
		t.Fatalf("create authorize request: %v", err)
	}
	store := NewFlowStore(pool)
	record, err := store.FindFlow(ctx, requestID, now)
	if err != nil {
		t.Fatalf("FindFlow: %v", err)
	}
	if record.AppID != appID || record.AppSlug != "flow-demo-"+appID || len(record.Scopes) != 2 {
		t.Fatalf("unexpected flow record: %+v", record)
	}
	if _, err := store.FindFlow(ctx, requestID, now.Add(2*time.Hour)); !errors.Is(err, service.ErrFlowNotFound) {
		t.Fatalf("expired flow err = %v, want ErrFlowNotFound", err)
	}
}
