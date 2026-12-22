// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM Runtime API Go SDK 客户端（M4）
// +----------------------------------------------------------------------
package lioniam

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var ErrMissingToken = errors.New("lioniam: access token is required")

// TokenProvider 可按请求动态获取令牌；与 ClientConfig.Token 二选一。
type TokenProvider func(ctx context.Context) (string, error)

// ClientConfig 是 SDK 客户端配置。
type ClientConfig struct {
	BaseURL       string
	Token         string
	TokenProvider TokenProvider
	HTTPClient    *http.Client
}

// APIError 是 LionIAM JSON API 的错误信封。
type APIError struct {
	StatusCode int
	Code       int
	Message    string
}

func (e *APIError) Error() string {
	if e.Code != 0 {
		return fmt.Sprintf("lioniam: HTTP %d code=%d: %s", e.StatusCode, e.Code, e.Message)
	}
	return fmt.Sprintf("lioniam: HTTP %d: %s", e.StatusCode, e.Message)
}

// Client 提供 Runtime API 的 resolve/authorize/batch/revision/grants 调用。
type Client struct {
	baseURL       string
	token         string
	tokenProvider TokenProvider
	httpClient    *http.Client
}

// NewClient 创建 LionIAM 客户端。
func NewClient(cfg ClientConfig) (*Client, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		return nil, errors.New("lioniam: BaseURL is required")
	}
	parsed, err := url.Parse(baseURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, errors.New("lioniam: BaseURL must be an absolute http(s) URL")
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &Client{
		baseURL: baseURL, token: cfg.Token, tokenProvider: cfg.TokenProvider, httpClient: httpClient,
	}, nil
}

func (c *Client) Resolve(ctx context.Context, tenantID string) (Principal, error) {
	body := map[string]any{}
	if tenantID != "" {
		body["tenant_id"] = tenantID
	}
	var principal Principal
	if err := c.doJSON(ctx, http.MethodPost, "/v1/principals/resolve", nil, body, &principal); err != nil {
		return Principal{}, err
	}
	return principal, nil
}

func (c *Client) Authorize(ctx context.Context, request AuthorizeRequest) (AuthorizeDecision, error) {
	var decision AuthorizeDecision
	if err := c.doJSON(ctx, http.MethodPost, "/v1/authz/authorize", nil, request, &decision); err != nil {
		return AuthorizeDecision{}, err
	}
	return decision, nil
}

func (c *Client) BatchAuthorize(ctx context.Context, requests []AuthorizeRequest) ([]AuthorizeDecision, error) {
	var decisions []AuthorizeDecision
	if err := c.doJSON(ctx, http.MethodPost, "/v1/authz/authorize:batch", nil, map[string]any{"requests": requests}, &decisions); err != nil {
		return nil, err
	}
	return decisions, nil
}

func (c *Client) Revision(ctx context.Context, tenantID string) (string, error) {
	query := url.Values{}
	query.Set("tenant_id", tenantID)
	var result struct {
		TenantID      string `json:"tenant_id"`
		PolicyVersion string `json:"policy_version"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/v1/authz/revision", query, nil, &result); err != nil {
		return "", err
	}
	return result.PolicyVersion, nil
}

func (c *Client) CreateGrant(ctx context.Context, request CreateGrantRequest) (Grant, error) {
	var grant Grant
	if err := c.doJSON(ctx, http.MethodPost, "/v1/grants", nil, request, &grant); err != nil {
		return Grant{}, err
	}
	return grant, nil
}

func (c *Client) ListGrants(ctx context.Context, filter GrantFilter) ([]Grant, error) {
	query := url.Values{}
	if filter.TenantID != "" {
		query.Set("tenant_id", filter.TenantID)
	}
	if filter.ResourceType != "" {
		query.Set("resource_type", filter.ResourceType)
	}
	if filter.ResourceID != "" {
		query.Set("resource_id", filter.ResourceID)
	}
	var grants []Grant
	if err := c.doJSON(ctx, http.MethodGet, "/v1/grants", query, nil, &grants); err != nil {
		return nil, err
	}
	return grants, nil
}

func (c *Client) DeleteGrant(ctx context.Context, grantID string) error {
	if strings.TrimSpace(grantID) == "" {
		return errors.New("lioniam: grantID is required")
	}
	return c.doJSON(ctx, http.MethodDelete, "/v1/grants/"+url.PathEscape(grantID), nil, nil, nil)
}

func (c *Client) doJSON(ctx context.Context, method, path string, query url.Values, body any, out any) error {
	token, err := c.accessToken(ctx)
	if err != nil {
		return err
	}
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("lioniam: encode request: %w", err)
		}
		reader = bytes.NewReader(encoded)
	}
	target := c.baseURL + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	request, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return fmt.Errorf("lioniam: create request: %w", err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "lioniam-go-sdk")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("lioniam: request failed: %w", err)
	}
	defer response.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(response.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("lioniam: read response: %w", err)
	}
	var envelope struct {
		Code    int             `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	}
	parseErr := json.Unmarshal(payload, &envelope)
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		message := strings.TrimSpace(envelope.Message)
		if message == "" {
			message = strings.TrimSpace(string(payload))
			if message == "" {
				message = http.StatusText(response.StatusCode)
			}
		}
		return &APIError{StatusCode: response.StatusCode, Code: envelope.Code, Message: message}
	}
	if parseErr != nil {
		return fmt.Errorf("lioniam: decode response: %w", parseErr)
	}
	if envelope.Code != 0 {
		return &APIError{StatusCode: response.StatusCode, Code: envelope.Code, Message: envelope.Message}
	}
	if out == nil || len(envelope.Data) == 0 || string(envelope.Data) == "null" {
		return nil
	}
	if err := json.Unmarshal(envelope.Data, out); err != nil {
		return fmt.Errorf("lioniam: decode data: %w", err)
	}
	return nil
}

func (c *Client) accessToken(ctx context.Context) (string, error) {
	if c.tokenProvider != nil {
		token, err := c.tokenProvider(ctx)
		if err != nil {
			return "", fmt.Errorf("lioniam: obtain token: %w", err)
		}
		if strings.TrimSpace(token) == "" {
			return "", ErrMissingToken
		}
		return token, nil
	}
	if strings.TrimSpace(c.token) == "" {
		return "", ErrMissingToken
	}
	return c.token, nil
}
