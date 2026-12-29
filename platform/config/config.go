// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 应用配置：从 LIONIAM_* 环境变量加载与校验
// +----------------------------------------------------------------------
package config

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	HistoryModeLegacy = "legacy"
	HistoryModeDual   = "dual"
	HistoryModeShadow = "shadow"
	HistoryModeLiongo = "liongo"
)

// Config 是 LionIAM 运行时配置。
type Config struct {
	Env      string
	HTTPAddr string

	// HistoryMode controls the staged history projection/read-model switch:
	// legacy, dual, shadow, or liongo. The default remains legacy.
	HistoryMode string

	OpsAdminAddr         string
	OpsAdminTLSCert      string
	OpsAdminTLSKey       string
	OpsAdminAllowedCIDRs []string

	PublicURL      string
	APIAudience    string
	AuthUIBaseURL  string
	AdminUIBaseURL string

	DBDSN        string
	DBMaxConns   int32
	DBMinConns   int32
	DBConnectTTL time.Duration

	LogLevel  string
	LogFormat string

	CookieSecure          bool
	SessionIdleTTL        time.Duration
	SessionAbsoluteTTL    time.Duration
	LoginMaxFailures      int
	LoginWindow           time.Duration
	RegisterMaxAttempts   int
	RegisterWindow        time.Duration
	ResetMaxAttempts      int
	ResetWindow           time.Duration
	InvitationMaxAttempts int
	InvitationWindow      time.Duration
	AuthCodeTTL           time.Duration
	AccessTokenTTL        time.Duration
	RefreshTokenTTL       time.Duration

	SigningKeyProvider string
	SigningKeyFile     string
	SigningKeyKID      string
	SigningKeyAlg      string
	AppSecretPepper    string
	EmailPayloadKey    string

	MailBackend     string
	SMTPHost        string
	SMTPPort        int
	SMTPUser        string
	SMTPPassword    string
	SMTPFrom        string
	SMTPImplicitTLS bool
}

// Load 从环境变量加载配置并校验基础安全约束。
func Load() (Config, error) {
	cfg := Config{
		Env:                   getEnv("LIONIAM_ENV", "development"),
		HTTPAddr:              getEnv("LIONIAM_HTTP_ADDR", ":8080"),
		HistoryMode:           getEnv("LIONIAM_HISTORY_MODE", HistoryModeLiongo),
		OpsAdminAddr:          getEnv("LIONIAM_OPS_ADMIN_ADDR", ""),
		OpsAdminTLSCert:       getEnv("LIONIAM_OPS_ADMIN_TLS_CERT", ""),
		OpsAdminTLSKey:        getEnv("LIONIAM_OPS_ADMIN_TLS_KEY", ""),
		OpsAdminAllowedCIDRs:  getCSV("LIONIAM_OPS_ADMIN_ALLOWED_CIDRS", "127.0.0.1/32,::1/128"),
		PublicURL:             strings.TrimRight(getEnv("LIONIAM_PUBLIC_URL", "http://localhost:8080"), "/"),
		APIAudience:           getEnv("LIONIAM_API_AUDIENCE", "lioniam-api"),
		LogLevel:              getEnv("LIONIAM_LOG_LEVEL", "info"),
		LogFormat:             getEnv("LIONIAM_LOG_FORMAT", "json"),
		CookieSecure:          getBool("LIONIAM_COOKIE_SECURE", true),
		SessionIdleTTL:        getDuration("LIONIAM_SESSION_IDLE_TTL", 30*time.Minute),
		SessionAbsoluteTTL:    getDuration("LIONIAM_SESSION_ABSOLUTE_TTL", 12*time.Hour),
		LoginMaxFailures:      getInt("LIONIAM_LOGIN_MAX_FAILURES", 5),
		LoginWindow:           getDuration("LIONIAM_LOGIN_WINDOW", 15*time.Minute),
		RegisterMaxAttempts:   getInt("LIONIAM_REGISTER_MAX_ATTEMPTS", 5),
		RegisterWindow:        getDuration("LIONIAM_REGISTER_WINDOW", 15*time.Minute),
		ResetMaxAttempts:      getInt("LIONIAM_PASSWORD_RESET_MAX_ATTEMPTS", 5),
		ResetWindow:           getDuration("LIONIAM_PASSWORD_RESET_WINDOW", 15*time.Minute),
		InvitationMaxAttempts: getInt("LIONIAM_INVITATION_MAX_ATTEMPTS", 20),
		InvitationWindow:      getDuration("LIONIAM_INVITATION_WINDOW", 15*time.Minute),
		AuthCodeTTL:           getDuration("LIONIAM_AUTH_CODE_TTL", 60*time.Second),
		AccessTokenTTL:        getDuration("LIONIAM_ACCESS_TOKEN_TTL", 10*time.Minute),
		RefreshTokenTTL:       getDuration("LIONIAM_REFRESH_TOKEN_TTL", 14*24*time.Hour),
		SigningKeyProvider:    getEnv("LIONIAM_SIGNING_KEY_PROVIDER", "file"),
		SigningKeyFile:        getSecret("LIONIAM_SIGNING_KEY_FILE"),
		SigningKeyKID:         getEnv("LIONIAM_SIGNING_KEY_KID", "v1"),
		SigningKeyAlg:         getEnv("LIONIAM_SIGNING_KEY_ALG", "RS256"),
		AppSecretPepper:       getSecret("LIONIAM_APP_SECRET_PEPPER"),
		EmailPayloadKey:       getSecret("LIONIAM_EMAIL_PAYLOAD_KEY"),
		MailBackend:           getEnv("LIONIAM_MAIL_BACKEND", "log"),
		SMTPHost:              getEnv("LIONIAM_SMTP_HOST", ""),
		SMTPPort:              getInt("LIONIAM_SMTP_PORT", 587),
		SMTPUser:              getEnv("LIONIAM_SMTP_USER", ""),
		SMTPPassword:          getSecret("LIONIAM_SMTP_PASSWORD"),
		SMTPFrom:              getEnv("LIONIAM_SMTP_FROM", "no-reply@lioniam.local"),
		SMTPImplicitTLS:       getBool("LIONIAM_SMTP_IMPLICIT_TLS", false),
		DBMaxConns:            getInt32("LIONIAM_DB_MAX_OPEN_CONNS", 10),
		DBMinConns:            getInt32("LIONIAM_DB_MIN_IDLE_CONNS", 0),
		DBConnectTTL:          getDuration("LIONIAM_DB_CONNECT_TIMEOUT", 5*time.Second),
	}
	cfg.DBDSN = getSecret("LIONIAM_DB_DSN")

	cfg.AuthUIBaseURL = getEnv("LIONIAM_AUTH_UI_BASE_URL", cfg.PublicURL+"/auth")
	cfg.AdminUIBaseURL = getEnv("LIONIAM_ADMIN_UI_BASE_URL", cfg.PublicURL+"/admin")

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// HistoryReadsShadow reports whether the API should read the new shadow history.
func (c Config) HistoryReadsShadow() bool {
	return c.HistoryMode == HistoryModeShadow || c.HistoryMode == HistoryModeLiongo
}

// Validate 校验配置项与基础安全约束。
func (c Config) Validate() error {
	if strings.TrimSpace(c.HTTPAddr) == "" {
		return fmt.Errorf("config: LIONIAM_HTTP_ADDR is required")
	}
	switch c.HistoryMode {
	case "", HistoryModeLegacy:
	case HistoryModeDual, HistoryModeShadow, HistoryModeLiongo:
	default:
		return fmt.Errorf("config: LIONIAM_HISTORY_MODE must be legacy, dual, shadow, or liongo")
	}
	if (strings.TrimSpace(c.OpsAdminTLSCert) == "") != (strings.TrimSpace(c.OpsAdminTLSKey) == "") {
		return fmt.Errorf("config: LIONIAM_OPS_ADMIN_TLS_CERT and LIONIAM_OPS_ADMIN_TLS_KEY must be set together")
	}
	if strings.TrimSpace(c.OpsAdminAddr) != "" && c.Env == "production" && strings.TrimSpace(c.OpsAdminTLSCert) == "" {
		return fmt.Errorf("config: ops/admin TLS is required in production")
	}
	if strings.TrimSpace(c.OpsAdminAddr) != "" && len(c.OpsAdminAllowedCIDRs) == 0 {
		return fmt.Errorf("config: LIONIAM_OPS_ADMIN_ALLOWED_CIDRS is required when ops/admin is enabled")
	}
	for _, cidr := range c.OpsAdminAllowedCIDRs {
		if _, _, err := net.ParseCIDR(strings.TrimSpace(cidr)); err != nil {
			return fmt.Errorf("config: invalid LIONIAM_OPS_ADMIN_ALLOWED_CIDRS entry %q", cidr)
		}
	}
	if c.PublicURL == "" {
		return fmt.Errorf("config: LIONIAM_PUBLIC_URL is required")
	}
	u, err := url.ParseRequestURI(c.PublicURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("config: LIONIAM_PUBLIC_URL is invalid: %q", c.PublicURL)
	}
	if c.Env == "production" {
		if u.Scheme != "https" {
			return fmt.Errorf("config: LIONIAM_PUBLIC_URL must use https in production")
		}
		if !c.CookieSecure {
			return fmt.Errorf("config: LIONIAM_COOKIE_SECURE must be true in production")
		}
		if strings.TrimSpace(c.DBDSN) == "" {
			return fmt.Errorf("config: LIONIAM_DB_DSN is required in production")
		}
		if strings.TrimSpace(c.EmailPayloadKey) == "" {
			return fmt.Errorf("config: LIONIAM_EMAIL_PAYLOAD_KEY is required in production")
		}
	}
	switch c.SigningKeyProvider {
	case "", "file":
	default:
		return fmt.Errorf("config: signing key provider %q is not supported in M1 (only file)", c.SigningKeyProvider)
	}
	if c.SigningKeyFile != "" && c.SigningKeyAlg == "" {
		return fmt.Errorf("config: LIONIAM_SIGNING_KEY_ALG is required when signing key is configured")
	}
	if c.AuthCodeTTL <= 0 || c.AccessTokenTTL <= 0 || c.RefreshTokenTTL <= 0 {
		return fmt.Errorf("config: token TTLs must be positive")
	}
	if c.SessionIdleTTL <= 0 || c.SessionAbsoluteTTL <= 0 {
		return fmt.Errorf("config: session TTLs must be positive")
	}
	if c.LoginMaxFailures <= 0 || c.LoginWindow <= 0 {
		return fmt.Errorf("config: login throttling must be positive")
	}
	if c.DBMaxConns <= 0 {
		return fmt.Errorf("config: LIONIAM_DB_MAX_OPEN_CONNS must be positive")
	}
	if c.DBMinConns < 0 {
		return fmt.Errorf("config: LIONIAM_DB_MIN_IDLE_CONNS must not be negative")
	}
	if c.DBMinConns > c.DBMaxConns {
		return fmt.Errorf("config: LIONIAM_DB_MIN_IDLE_CONNS must not exceed LIONIAM_DB_MAX_OPEN_CONNS")
	}
	if c.RegisterMaxAttempts <= 0 || c.RegisterWindow <= 0 {
		return fmt.Errorf("config: registration throttling must be positive")
	}
	if c.ResetMaxAttempts <= 0 || c.ResetWindow <= 0 {
		return fmt.Errorf("config: password reset throttling must be positive")
	}
	if c.InvitationMaxAttempts <= 0 || c.InvitationWindow <= 0 {
		return fmt.Errorf("config: invitation throttling must be positive")
	}
	return nil
}

func getEnv(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}
	return fallback
}

func getCSV(key, fallback string) []string {
	value := getEnv(key, fallback)
	parts := strings.Split(value, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}

// ReadSecret reads a secret from an environment variable or its _FILE
// companion. It is exported for runtime provider adapters that resolve secret
// references from configuration tables.
func ReadSecret(key string) string { return getSecret(key) }

func getSecret(key string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}
	fileKey := key + "_FILE"
	if path, ok := os.LookupEnv(fileKey); ok && strings.TrimSpace(path) != "" {
		// #nosec G304 -- secret file path is operator-controlled environment, not request input.
		raw, err := os.ReadFile(path)
		if err == nil {
			return strings.TrimSpace(string(raw))
		}
	}
	return ""
}

func getBool(key string, fallback bool) bool {
	value, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(value) == "" {
		return fallback
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func getInt32(key string, fallback int32) int32 {
	value, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(value) == "" {
		return fallback
	}
	parsed, err := strconv.ParseInt(strings.TrimSpace(value), 10, 32)
	if err != nil {
		return fallback
	}
	// #nosec G115 -- ParseInt with bitSize 32 guarantees the value fits int32.
	return int32(parsed)
}

func getInt(key string, fallback int) int {
	value, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(value) == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func getDuration(key string, fallback time.Duration) time.Duration {
	value, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(value) == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return fallback
	}
	return parsed
}
