// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/infra/authn/sms 可配置 HTTP SMS 网关发送器
// +----------------------------------------------------------------------
package sms

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/darkerjoe/lioniam/identity/authn"
)

type HTTPConfig struct {
	Endpoint   string `json:"endpoint"`
	AuthHeader string `json:"auth_header,omitempty"`
	AuthScheme string `json:"auth_scheme,omitempty"`
}

type HTTPSender struct {
	client *http.Client
}

func NewHTTPSender(client *http.Client) *HTTPSender {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &HTTPSender{client: client}
}

func (s *HTTPSender) Send(ctx context.Context, provider authn.Provider, phone, code string) error {
	var cfg HTTPConfig
	if err := json.Unmarshal(provider.Config, &cfg); err != nil {
		return fmt.Errorf("%w: invalid sms gateway config", authn.ErrInvalidInput)
	}
	endpoint := strings.TrimSpace(cfg.Endpoint)
	if endpoint == "" {
		return fmt.Errorf("%w: sms gateway endpoint is not configured", authn.ErrUnavailable)
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return fmt.Errorf("%w: invalid sms gateway endpoint", authn.ErrInvalidInput)
	}
	payload, err := json.Marshal(map[string]string{
		"provider": provider.Key, "phone": phone, "code": code,
	})
	if err != nil {
		return fmt.Errorf("%w: encode sms payload", authn.ErrUnavailable)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("%w: build sms request", authn.ErrUnavailable)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	if key := strings.TrimSpace(provider.Secrets["api_key"]); key != "" {
		header := strings.TrimSpace(cfg.AuthHeader)
		if header == "" {
			header = "Authorization"
		}
		scheme := strings.TrimSpace(cfg.AuthScheme)
		if scheme == "" {
			scheme = "Bearer"
		}
		request.Header.Set(header, scheme+" "+key)
	}
	response, err := s.client.Do(request)
	if err != nil {
		return fmt.Errorf("%w: sms gateway request failed", authn.ErrUnavailable)
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("%w: sms gateway status %d", authn.ErrUnavailable, response.StatusCode)
	}
	return nil
}
