// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM platform/security/throttle_integration_test
// +----------------------------------------------------------------------
package security

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/platform/database"
	"github.com/darkerjoe/lioniam/platform/ids"
)

func TestPGThrottleRoundTrip(t *testing.T) {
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
	throttle := NewPGThrottle(pool)
	key := "test:throttle:" + ids.MustNew()
	now := time.Now().UTC().Truncate(time.Second)
	defer func() { _ = throttle.Reset(ctx, key) }()

	for i := 0; i < 4; i++ {
		blocked, err := throttle.RecordFailure(ctx, key, now, time.Minute, 5)
		if err != nil {
			t.Fatalf("record failure %d: %v", i+1, err)
		}
		if blocked {
			t.Fatalf("blocked too early at attempt %d", i+1)
		}
	}
	if blocked, err := throttle.Blocked(ctx, key, now); err != nil || blocked {
		t.Fatalf("Blocked = %v, %v; want false", blocked, err)
	}
	blocked, err := throttle.RecordFailure(ctx, key, now, time.Minute, 5)
	if err != nil || !blocked {
		t.Fatalf("fifth failure = %v, %v; want blocked", blocked, err)
	}
	if blocked, err := throttle.Blocked(ctx, key, now.Add(time.Second)); err != nil || !blocked {
		t.Fatalf("Blocked = %v, %v; want true", blocked, err)
	}
	if err := throttle.Reset(ctx, key); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if blocked, err := throttle.Blocked(ctx, key, now); err != nil || blocked {
		t.Fatalf("Blocked after reset = %v, %v; want false", blocked, err)
	}
}
