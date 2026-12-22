package bootstrap

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/darkerjoe/lioniam/platform/config"
	"github.com/darkerjoe/lioniam/platform/ids"
)

// TestLoginPerformanceBaseline 是 M5 的登录端到端冒烟基线：真实 PostgreSQL、
// 真实 HTTP handler、真实 PBKDF2 与 CSRF/Cookie 流程。它不是生产容量承诺；
// 由于每次登录都会写会话和限流记录，脚本使用一次性临时数据库。
func TestLoginPerformanceBaseline(t *testing.T) {
	dsn := os.Getenv("LIONIAM_PERF_DB_DSN")
	if dsn == "" {
		t.Skip("LIONIAM_PERF_DB_DSN is not set")
	}
	workers := envInt("LIONIAM_PERF_WORKERS", 4)
	iterations := envInt("LIONIAM_PERF_ITERATIONS", 5)
	if workers < 1 || iterations < 1 {
		t.Fatal("LIONIAM_PERF_WORKERS and LIONIAM_PERF_ITERATIONS must be positive")
	}

	keyPath := writeTestSigningKey(t)
	cfg := config.Config{
		Env: "development", HTTPAddr: "127.0.0.1:0", PublicURL: "http://issuer.test",
		APIAudience: "lioniam-api", AuthUIBaseURL: "http://127.0.0.1:5182/auth",
		DBDSN: dsn, DBMaxConns: 10, DBConnectTTL: 5 * time.Second,
		CookieSecure: false, SessionIdleTTL: 30 * time.Minute, SessionAbsoluteTTL: 12 * time.Hour,
		AuthCodeTTL: time.Minute, AccessTokenTTL: 10 * time.Minute, RefreshTokenTTL: 24 * time.Hour,
		SigningKeyProvider: "file", SigningKeyFile: keyPath, SigningKeyKID: "perf", SigningKeyAlg: "RS256",
		AppSecretPepper:  "perf-pepper",
		LoginMaxFailures: 5, LoginWindow: 15 * time.Minute,
		RegisterMaxAttempts: 5, RegisterWindow: 15 * time.Minute,
		ResetMaxAttempts: 5, ResetWindow: 15 * time.Minute,
		InvitationMaxAttempts: 20, InvitationWindow: 15 * time.Minute,
	}
	ctx := context.Background()
	app, err := New(ctx, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("bootstrap.New: %v", err)
	}
	defer app.Close()

	email := "perf-" + ids.MustNew() + "@example.com"
	password := "perf password 123"
	if _, err := app.Auth.BootstrapActiveUser(ctx, email, "Perf User", password); err != nil {
		t.Fatalf("BootstrapActiveUser: %v", err)
	}
	server := httptest.NewServer(app.Handler)
	defer server.Close()

	type result struct {
		duration time.Duration
		err      error
	}
	total := workers * iterations
	results := make(chan result, total)
	for worker := 0; worker < workers; worker++ {
		go func() {
			for iteration := 0; iteration < iterations; iteration++ {
				start := time.Now()
				err := loginOnce(server.URL, email, password)
				results <- result{duration: time.Since(start), err: err}
			}
		}()
	}
	durations := make([]time.Duration, 0, total)
	errors := 0
	for i := 0; i < total; i++ {
		result := <-results
		durations = append(durations, result.duration)
		if result.err != nil {
			errors++
			t.Logf("login failed: %v", result.err)
		}
	}
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	p := func(percentile float64) time.Duration {
		index := int(float64(len(durations)-1) * percentile)
		return durations[index]
	}
	t.Logf("login baseline: workers=%d iterations=%d samples=%d errors=%d", workers, iterations, len(durations), errors)
	t.Logf("login latency: p50=%s p95=%s max=%s", p(0.50), p(0.95), durations[len(durations)-1])
	if errors > 0 {
		t.Fatalf("login baseline had %d errors", errors)
	}
}

func loginOnce(serverURL, email, password string) error {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return err
	}
	client := &http.Client{Jar: jar, Timeout: 30 * time.Second}
	sessionResp, err := client.Get(serverURL + "/v1/auth/session")
	if err != nil {
		return fmt.Errorf("get session: %w", err)
	}
	var sessionBody struct {
		Data struct {
			CSRFToken string `json:"csrf_token"`
		} `json:"data"`
	}
	decodeErr := json.NewDecoder(sessionResp.Body).Decode(&sessionBody)
	sessionResp.Body.Close()
	if decodeErr != nil {
		return fmt.Errorf("decode session: %w", decodeErr)
	}
	if sessionResp.StatusCode != http.StatusOK || sessionBody.Data.CSRFToken == "" {
		return fmt.Errorf("session status=%d csrf=%q", sessionResp.StatusCode, sessionBody.Data.CSRFToken)
	}

	payload, _ := json.Marshal(map[string]string{"identifier": email, "password": password})
	request, err := http.NewRequest(http.MethodPost, serverURL+"/v1/auth/login", strings.NewReader(string(payload)))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", sessionBody.Data.CSRFToken)
	request.Header.Set("Origin", serverURL)
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("login request: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(response.Body)
		return fmt.Errorf("login status=%d body=%s", response.StatusCode, string(body))
	}
	found := false
	for _, cookie := range jar.Cookies(response.Request.URL) {
		if cookie.Name == "lioniam_session" {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("login response did not establish session cookie")
	}
	return nil
}

func envInt(name string, fallback int) int {
	value := os.Getenv(name)
	if value == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return parsed
}
