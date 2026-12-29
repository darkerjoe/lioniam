// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM bootstrap/performance_integration_test
// +----------------------------------------------------------------------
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
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	applicationdomain "github.com/darkerjoe/lioniam/application/domain"
	applicationservice "github.com/darkerjoe/lioniam/application/service"
	authzservice "github.com/darkerjoe/lioniam/authz/service"
	"github.com/darkerjoe/lioniam/platform/config"
	"github.com/darkerjoe/lioniam/platform/ids"
	tenancyservice "github.com/darkerjoe/lioniam/tenancy/service"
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
	if _, err := app.Authn.BootstrapPasswordUser(ctx, email, "Perf User", password); err != nil {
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

// TestTokenIntrospectionPerformanceBaseline 是 M5 的令牌端点与自省基线：
// 使用真实数据库、真实客户端 secret 校验与真实签名，测量并发 client_credentials
// 兑换及 introspect 的延迟。结果同样不是生产容量承诺。
func TestTokenIntrospectionPerformanceBaseline(t *testing.T) {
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
		SigningKeyProvider: "file", SigningKeyFile: keyPath, SigningKeyKID: "perf-token", SigningKeyAlg: "RS256",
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

	client, secret, err := app.Apps.Create(ctx, applicationservice.CreateInput{
		Name: "Perf Token", Slug: "perf-token-" + ids.MustNew(), ClientType: applicationdomain.ClientConfidential,
		TokenEndpointAuthMethod: applicationdomain.AuthMethodPost, AllowedGrantTypes: []string{"client_credentials"},
		AllowedScopes: []string{"iam.runtime"},
	})
	if err != nil {
		t.Fatalf("create confidential app: %v", err)
	}
	server := httptest.NewServer(app.Handler)
	defer server.Close()
	// 预热一次，避免把首次连接池建立/JWT 签名初始化的抖动计入 p95。
	warmupToken, err := clientCredentialsToken(server.URL, client.AppID(), secret)
	if err != nil {
		t.Fatalf("warmup token: %v", err)
	}
	if err := introspectToken(server.URL, warmupToken, client.AppID(), secret); err != nil {
		t.Fatalf("warmup introspection: %v", err)
	}

	type result struct {
		token      time.Duration
		introspect time.Duration
		err        error
	}
	total := workers * iterations
	results := make(chan result, total)
	for worker := 0; worker < workers; worker++ {
		go func() {
			for iteration := 0; iteration < iterations; iteration++ {
				start := time.Now()
				accessToken, err := clientCredentialsToken(server.URL, client.AppID(), secret)
				tokenDuration := time.Since(start)
				if err != nil {
					results <- result{token: tokenDuration, err: err}
					continue
				}
				start = time.Now()
				err = introspectToken(server.URL, accessToken, client.AppID(), secret)
				results <- result{token: tokenDuration, introspect: time.Since(start), err: err}
			}
		}()
	}
	tokenDurations := make([]time.Duration, 0, total)
	introspectDurations := make([]time.Duration, 0, total)
	errors := 0
	for i := 0; i < total; i++ {
		result := <-results
		tokenDurations = append(tokenDurations, result.token)
		if result.introspect > 0 {
			introspectDurations = append(introspectDurations, result.introspect)
		}
		if result.err != nil {
			errors++
			t.Logf("token/introspection failed: %v", result.err)
		}
	}
	sort.Slice(tokenDurations, func(i, j int) bool { return tokenDurations[i] < tokenDurations[j] })
	sort.Slice(introspectDurations, func(i, j int) bool { return introspectDurations[i] < introspectDurations[j] })
	percentile := func(values []time.Duration, p float64) time.Duration {
		if len(values) == 0 {
			return 0
		}
		return values[int(float64(len(values)-1)*p)]
	}
	t.Logf("token/introspection baseline: workers=%d iterations=%d samples=%d errors=%d", workers, iterations, total, errors)
	t.Logf("token: p50=%s p95=%s max=%s", percentile(tokenDurations, 0.50), percentile(tokenDurations, 0.95), tokenDurations[len(tokenDurations)-1])
	t.Logf("introspection: p50=%s p95=%s max=%s", percentile(introspectDurations, 0.50), percentile(introspectDurations, 0.95), introspectDurations[len(introspectDurations)-1])
	if errors > 0 {
		t.Fatalf("token/introspection baseline had %d errors", errors)
	}
}

func clientCredentialsToken(serverURL, clientID, clientSecret string) (string, error) {
	response, err := http.PostForm(serverURL+"/oauth2/token", url.Values{
		"grant_type": {"client_credentials"}, "client_id": {clientID}, "client_secret": {clientSecret},
		"scope": {"iam.runtime"},
	})
	if err != nil {
		return "", fmt.Errorf("token request: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(response.Body)
		return "", fmt.Errorf("token status=%d body=%s", response.StatusCode, string(body))
	}
	var result struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		return "", fmt.Errorf("decode token response: %w", err)
	}
	if result.AccessToken == "" {
		return "", fmt.Errorf("token response has no access_token")
	}
	return result.AccessToken, nil
}

func introspectToken(serverURL, token, clientID, clientSecret string) error {
	response, err := http.PostForm(serverURL+"/oauth2/introspect", url.Values{
		"token": {token}, "client_id": {clientID}, "client_secret": {clientSecret},
	})
	if err != nil {
		return fmt.Errorf("introspect request: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(response.Body)
		return fmt.Errorf("introspect status=%d body=%s", response.StatusCode, string(body))
	}
	var result struct {
		Active bool `json:"active"`
	}
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		return fmt.Errorf("decode introspection response: %w", err)
	}
	if !result.Active {
		return fmt.Errorf("introspection reported inactive")
	}
	return nil
}

// TestRuntimeAuthorizationPerformanceBaseline 覆盖 07 中的 Runtime 热路径目标：
// 单条 authorize、100 条 batch、principals/resolve。这里测的是服务层（包含
// 真实 PostgreSQL 和 authorize 审计写入），不含 HTTP 传输开销。
func TestRuntimeAuthorizationPerformanceBaseline(t *testing.T) {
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
		SigningKeyProvider: "file", SigningKeyFile: keyPath, SigningKeyKID: "perf-authz", SigningKeyAlg: "RS256",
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

	suffix := ids.MustNew()
	member, err := app.Authn.BootstrapPasswordUser(ctx, "perf-authz-member-"+suffix+"@example.com", "Perf Member", "valid password 123")
	if err != nil {
		t.Fatalf("create member: %v", err)
	}
	tenantAdmin, err := app.Authn.BootstrapPasswordUser(ctx, "perf-authz-admin-"+suffix+"@example.com", "Perf Tenant Admin", "valid password 123")
	if err != nil {
		t.Fatalf("create tenant admin: %v", err)
	}
	tenant, err := app.Tenancy.CreateTenant(ctx, tenancyservice.CreateTenantInput{Name: "Perf Authz", Slug: "perf-authz-" + suffix})
	if err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	now := time.Now().UTC()
	if err := app.Tenancy.JoinTenant(ctx, tenant.ID(), member.ID(), now); err != nil {
		t.Fatalf("join member: %v", err)
	}
	if err := app.Tenancy.JoinTenant(ctx, tenant.ID(), tenantAdmin.ID(), now); err != nil {
		t.Fatalf("join tenant admin: %v", err)
	}
	if err := app.Authz.AssignRoleByCode(ctx, tenant.ID(), tenantAdmin.ID(), "tenant_admin", ""); err != nil {
		t.Fatalf("assign tenant admin role: %v", err)
	}

	request := authzservice.AuthorizeRequest{
		TenantID: tenant.ID(), ResourceType: "iam.member", ResourceID: "member-1", Action: "iam.member.manage",
	}
	single := measureConcurrent(workers, iterations, func() error {
		decision, err := app.Authz.Authorize(ctx, tenantAdmin.ID(), request)
		if err != nil {
			return err
		}
		if !decision.Allow {
			return fmt.Errorf("authorize unexpectedly denied: %s", decision.Reason)
		}
		return nil
	})
	logLatency(t, "authorize", single, workers, iterations)
	batchRequests := make([]authzservice.AuthorizeRequest, 100)
	for i := range batchRequests {
		batchRequests[i] = request
	}
	batchWorkers := max(1, workers/2)
	batch := measureConcurrent(batchWorkers, iterations, func() error {
		decisions, err := app.Authz.AuthorizeBatch(ctx, tenantAdmin.ID(), batchRequests)
		if err != nil {
			return err
		}
		if len(decisions) != 100 {
			return fmt.Errorf("batch returned %d decisions", len(decisions))
		}
		for _, decision := range decisions {
			if !decision.Allow {
				return fmt.Errorf("batch unexpectedly denied: %s", decision.Reason)
			}
		}
		return nil
	})
	logLatency(t, "authorize:batch-100", batch, batchWorkers, iterations)

	heterogeneousRequests := make([]authzservice.AuthorizeRequest, 100)
	for i := range heterogeneousRequests {
		heterogeneousRequests[i] = authzservice.AuthorizeRequest{
			TenantID: tenant.ID(), ResourceType: "iam.member",
			ResourceID: fmt.Sprintf("member-%d", i+1), Action: "iam.member.manage",
		}
	}
	heterogeneous := measureConcurrent(batchWorkers, iterations, func() error {
		decisions, err := app.Authz.AuthorizeBatch(ctx, member.ID(), heterogeneousRequests)
		if err != nil {
			return err
		}
		if len(decisions) != 100 {
			return fmt.Errorf("heterogeneous batch returned %d decisions", len(decisions))
		}
		for _, decision := range decisions {
			if decision.Allow {
				return fmt.Errorf("heterogeneous batch unexpectedly allowed: %s", decision.Reason)
			}
		}
		return nil
	})
	logLatency(t, "authorize:batch-100-heterogeneous", heterogeneous, batchWorkers, iterations)
	resolve := measureConcurrent(workers, iterations, func() error {
		_, err := app.Authz.ResolvePrincipal(ctx, member.ID(), tenant.ID())
		return err
	})
	logLatency(t, "principals/resolve", resolve, workers, iterations)
}

type latencySample struct {
	duration time.Duration
	err      error
}

type latencyResult struct {
	durations []time.Duration
	errors    int
	firstErr  error
}

func measureConcurrent(workers, iterations int, fn func() error) latencyResult {
	total := workers * iterations
	samples := make(chan latencySample, total)
	for worker := 0; worker < workers; worker++ {
		go func() {
			for iteration := 0; iteration < iterations; iteration++ {
				start := time.Now()
				err := fn()
				samples <- latencySample{duration: time.Since(start), err: err}
			}
		}()
	}
	result := latencyResult{durations: make([]time.Duration, 0, total)}
	for i := 0; i < total; i++ {
		sample := <-samples
		result.durations = append(result.durations, sample.duration)
		if sample.err != nil {
			result.errors++
			if result.firstErr == nil {
				result.firstErr = sample.err
			}
		}
	}
	sort.Slice(result.durations, func(i, j int) bool { return result.durations[i] < result.durations[j] })
	return result
}

func logLatency(t *testing.T, label string, result latencyResult, workers, iterations int) {
	t.Helper()
	t.Logf("%s baseline: workers=%d iterations=%d samples=%d errors=%d", label, workers, iterations, len(result.durations), result.errors)
	if len(result.durations) == 0 {
		if result.firstErr != nil {
			t.Fatalf("%s had no samples: %v", label, result.firstErr)
		}
		t.Fatalf("%s had no samples", label)
	}
	t.Logf("%s latency: p50=%s p95=%s max=%s", label,
		result.durations[int(float64(len(result.durations)-1)*0.50)],
		result.durations[int(float64(len(result.durations)-1)*0.95)],
		result.durations[len(result.durations)-1])
	if result.errors > 0 {
		t.Fatalf("%s baseline had %d errors; first=%v", label, result.errors, result.firstErr)
	}
}

// TestTokenIntrospectionSoakBaseline 在固定时长内持续执行 token + introspect，
// 用于发现短时间冒烟看不到的错误率、连接泄漏或延迟漂移。默认 10 秒，可由
// LIONIAM_PERF_SOAK_SECONDS 调整；仍只在一次性临时数据库上运行。
func TestTokenIntrospectionSoakBaseline(t *testing.T) {
	dsn := os.Getenv("LIONIAM_PERF_DB_DSN")
	if dsn == "" {
		t.Skip("LIONIAM_PERF_DB_DSN is not set")
	}
	workers := envInt("LIONIAM_PERF_WORKERS", 4)
	soakSeconds := envInt("LIONIAM_PERF_SOAK_SECONDS", 10)
	if workers < 1 || soakSeconds < 1 {
		t.Fatal("LIONIAM_PERF_WORKERS and LIONIAM_PERF_SOAK_SECONDS must be positive")
	}
	keyPath := writeTestSigningKey(t)
	cfg := config.Config{
		Env: "development", HTTPAddr: "127.0.0.1:0", PublicURL: "http://issuer.test",
		APIAudience: "lioniam-api", AuthUIBaseURL: "http://127.0.0.1:5182/auth",
		DBDSN: dsn, DBMaxConns: 10, DBConnectTTL: 5 * time.Second,
		CookieSecure: false, SessionIdleTTL: 30 * time.Minute, SessionAbsoluteTTL: 12 * time.Hour,
		AuthCodeTTL: time.Minute, AccessTokenTTL: 10 * time.Minute, RefreshTokenTTL: 24 * time.Hour,
		SigningKeyProvider: "file", SigningKeyFile: keyPath, SigningKeyKID: "soak-token", SigningKeyAlg: "RS256",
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
	client, secret, err := app.Apps.Create(ctx, applicationservice.CreateInput{
		Name: "Soak Token", Slug: "soak-token-" + ids.MustNew(), ClientType: applicationdomain.ClientConfidential,
		TokenEndpointAuthMethod: applicationdomain.AuthMethodPost, AllowedGrantTypes: []string{"client_credentials"},
		AllowedScopes: []string{"iam.runtime"},
	})
	if err != nil {
		t.Fatalf("create confidential app: %v", err)
	}
	server := httptest.NewServer(app.Handler)
	defer server.Close()
	warmup, err := clientCredentialsToken(server.URL, client.AppID(), secret)
	if err != nil {
		t.Fatalf("warmup token: %v", err)
	}
	if err := introspectToken(server.URL, warmup, client.AppID(), secret); err != nil {
		t.Fatalf("warmup introspection: %v", err)
	}

	soakCtx, cancel := context.WithTimeout(ctx, time.Duration(soakSeconds)*time.Second)
	defer cancel()
	start := time.Now()
	var mu sync.Mutex
	durations := make([]time.Duration, 0, workers*1000)
	errorsCount := 0
	var firstErr error
	iterations := 0
	var wg sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for soakCtx.Err() == nil {
				iterationStart := time.Now()
				accessToken, err := clientCredentialsToken(server.URL, client.AppID(), secret)
				if err == nil {
					err = introspectToken(server.URL, accessToken, client.AppID(), secret)
				}
				duration := time.Since(iterationStart)
				mu.Lock()
				durations = append(durations, duration)
				iterations++
				if err != nil {
					errorsCount++
					if firstErr == nil {
						firstErr = err
					}
				}
				mu.Unlock()
				if err != nil {
					time.Sleep(50 * time.Millisecond)
				}
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	t.Logf("token soak: duration=%s workers=%d iterations=%d errors=%d throughput=%.1f/s", elapsed.Round(time.Millisecond), workers, iterations, errorsCount, float64(iterations)/elapsed.Seconds())
	if len(durations) == 0 {
		t.Fatalf("soak produced no samples: %v", firstErr)
	}
	t.Logf("token soak latency: p50=%s p95=%s max=%s", percentileDuration(durations, 0.50), percentileDuration(durations, 0.95), durations[len(durations)-1])
	if errorsCount > 0 {
		t.Fatalf("soak had %d errors; first=%v", errorsCount, firstErr)
	}
}

func percentileDuration(values []time.Duration, percentile float64) time.Duration {
	if len(values) == 0 {
		return 0
	}
	return values[int(float64(len(values)-1)*percentile)]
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
	request, err := http.NewRequest(http.MethodPost, serverURL+"/v1/auth/password/login", strings.NewReader(string(payload)))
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
