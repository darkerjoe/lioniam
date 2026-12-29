// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: identity/infra/authn/wechat 多 channel 微信认证驱动
// +----------------------------------------------------------------------
package wechat

import (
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

const (
	ChannelWebQR             = "web_qr"
	ChannelOfficialAccountH5 = "official_account_h5"
	ChannelMiniProgram       = "mini_program"
	ChannelMobileApp         = "mobile_app"

	defaultQRConnectURL        = "https://open.weixin.qq.com/connect/qrconnect"
	defaultOAuthAuthorizeURL   = "https://open.weixin.qq.com/connect/oauth2/authorize"
	defaultOAuthTokenURL       = "https://api.weixin.qq.com/sns/oauth2/access_token" // #nosec G101 -- public endpoint URL, not a credential
	defaultMiniProgramLoginURL = "https://api.weixin.qq.com/sns/jscode2session"
)

// Config is the non-secret provider configuration for a WeChat channel.
type Config struct {
	AppID               string `json:"app_id"`
	Channel             string `json:"channel,omitempty"`
	RedirectURI         string `json:"redirect_uri,omitempty"`
	Scope               string `json:"scope,omitempty"`
	AuthorizeURL        string `json:"authorize_url,omitempty"`
	OAuthTokenURL       string `json:"oauth_token_url,omitempty"`
	MiniProgramLoginURL string `json:"jscode2session_url,omitempty"`
	IdentitySpace       string `json:"identity_space,omitempty"`
}

// Driver implements WeChat OAuth for website QR, official-account H5,
// mini-program code exchange, and mobile-app code exchange.
type Driver struct {
	client *http.Client
}

func New(client *http.Client) *Driver {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &Driver{client: client}
}

func (d *Driver) Key() string { return authn.MethodWeChat }

func (d *Driver) ValidateConfig(provider authn.Provider) error {
	cfg, err := parseConfig(provider.Config)
	if err != nil {
		return err
	}
	if strings.TrimSpace(cfg.AppID) == "" {
		return fmt.Errorf("%w: wechat app_id is required", authn.ErrInvalidInput)
	}
	if strings.TrimSpace(provider.Secrets["app_secret"]) == "" {
		return fmt.Errorf("%w: wechat app_secret is required", authn.ErrInvalidInput)
	}
	switch channel(provider) {
	case ChannelWebQR, ChannelOfficialAccountH5, ChannelMiniProgram, ChannelMobileApp:
		return nil
	default:
		return fmt.Errorf("%w: unsupported wechat channel %q", authn.ErrInvalidInput, provider.Channel)
	}
}

func (d *Driver) AuthorizationURL(_ context.Context, req authn.RedirectRequest) (string, error) {
	cfg, err := parseConfig(req.Provider.Config)
	if err != nil {
		return "", err
	}
	base := strings.TrimSpace(cfg.AuthorizeURL)
	scope := strings.TrimSpace(req.Scope)
	if scope == "" {
		scope = strings.TrimSpace(cfg.Scope)
	}
	switch channel(req.Provider) {
	case ChannelWebQR:
		if base == "" {
			base = defaultQRConnectURL
		}
		if scope == "" {
			scope = "snsapi_login"
		}
	case ChannelOfficialAccountH5:
		if base == "" {
			base = defaultOAuthAuthorizeURL
		}
		if scope == "" {
			scope = "snsapi_base"
		}
	case ChannelMiniProgram, ChannelMobileApp:
		return "", fmt.Errorf("%w: channel %q does not use a redirect", authn.ErrUnsupported, req.Provider.Channel)
	default:
		return "", fmt.Errorf("%w: unsupported wechat channel %q", authn.ErrUnsupported, req.Provider.Channel)
	}
	parsed, err := url.Parse(base)
	if err != nil {
		return "", fmt.Errorf("%w: invalid wechat authorize url", authn.ErrInvalidInput)
	}
	redirectURI := strings.TrimSpace(req.RedirectURI)
	if redirectURI == "" {
		redirectURI = strings.TrimSpace(cfg.RedirectURI)
	}
	if redirectURI == "" {
		return "", fmt.Errorf("%w: wechat redirect_uri is required", authn.ErrInvalidInput)
	}
	if strings.TrimSpace(req.State) == "" {
		return "", fmt.Errorf("%w: wechat state is required", authn.ErrInvalidInput)
	}
	query := parsed.Query()
	query.Set("appid", cfg.AppID)
	query.Set("redirect_uri", redirectURI)
	query.Set("response_type", "code")
	query.Set("scope", scope)
	query.Set("state", req.State)
	parsed.RawQuery = query.Encode()
	parsed.Fragment = "wechat_redirect"
	return parsed.String(), nil
}

func (d *Driver) ExchangeCode(ctx context.Context, req authn.CodeExchangeRequest) (authn.VerifiedIdentity, error) {
	cfg, err := parseConfig(req.Provider.Config)
	if err != nil {
		return authn.VerifiedIdentity{}, err
	}
	code := strings.TrimSpace(req.Code)
	if code == "" {
		return authn.VerifiedIdentity{}, fmt.Errorf("%w: wechat code is required", authn.ErrInvalidInput)
	}
	ch := channel(req.Provider)
	secret := req.Provider.Secrets["app_secret"]
	var endpoint string
	query := url.Values{}
	query.Set("appid", cfg.AppID)
	query.Set("secret", secret)
	switch ch {
	case ChannelMiniProgram:
		endpoint = cfg.MiniProgramLoginURL
		if strings.TrimSpace(endpoint) == "" {
			endpoint = defaultMiniProgramLoginURL
		}
		query.Set("js_code", code)
	case ChannelWebQR, ChannelOfficialAccountH5, ChannelMobileApp:
		endpoint = cfg.OAuthTokenURL
		if strings.TrimSpace(endpoint) == "" {
			endpoint = defaultOAuthTokenURL
		}
		query.Set("code", code)
	default:
		return authn.VerifiedIdentity{}, fmt.Errorf("%w: unsupported wechat channel %q", authn.ErrUnsupported, req.Provider.Channel)
	}
	query.Set("grant_type", "authorization_code")
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return authn.VerifiedIdentity{}, fmt.Errorf("%w: invalid wechat endpoint", authn.ErrInvalidInput)
	}
	parsed.RawQuery = query.Encode()
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return authn.VerifiedIdentity{}, fmt.Errorf("%w: %v", authn.ErrUnavailable, err)
	}
	httpResp, err := d.client.Do(httpReq)
	if err != nil {
		return authn.VerifiedIdentity{}, fmt.Errorf("%w: %v", authn.ErrUnavailable, err)
	}
	defer httpResp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(httpResp.Body, 1<<20))
	if err != nil {
		return authn.VerifiedIdentity{}, fmt.Errorf("%w: %v", authn.ErrUnavailable, err)
	}
	if httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
		return authn.VerifiedIdentity{}, fmt.Errorf("%w: wechat status %d", authn.ErrUnavailable, httpResp.StatusCode)
	}
	var payload struct {
		OpenID     string `json:"openid"`
		UnionID    string `json:"unionid"`
		Scope      string `json:"scope"`
		ErrCode    int    `json:"errcode"`
		ErrMessage string `json:"errmsg"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return authn.VerifiedIdentity{}, fmt.Errorf("%w: invalid wechat response", authn.ErrUnavailable)
	}
	if payload.ErrCode != 0 || strings.TrimSpace(payload.OpenID) == "" {
		message := strings.TrimSpace(payload.ErrMessage)
		if message == "" {
			message = "wechat identity is missing"
		}
		return authn.VerifiedIdentity{}, fmt.Errorf("%w: %s", authn.ErrInvalidCredentials, message)
	}
	namespace := strings.TrimSpace(cfg.IdentitySpace)
	if namespace == "" {
		namespace = strings.TrimSpace(req.Provider.IdentitySpace)
	}
	if namespace == "" {
		namespace = "wechat:" + cfg.AppID
	}
	aliases := []authn.IdentityAlias{{
		Namespace: namespace,
		Type:      "openid",
		Value:     payload.OpenID,
	}}
	if strings.TrimSpace(payload.UnionID) != "" {
		aliases = append(aliases, authn.IdentityAlias{
			Namespace: namespace,
			Type:      "unionid",
			Value:     strings.TrimSpace(payload.UnionID),
		})
	}
	claims := map[string]any{
		"channel": ch,
		"openid":  payload.OpenID,
	}
	if strings.TrimSpace(payload.UnionID) != "" {
		claims["unionid"] = payload.UnionID
	}
	if strings.TrimSpace(payload.Scope) != "" {
		claims["scope"] = payload.Scope
	}
	return authn.VerifiedIdentity{
		Method:      authn.MethodWeChat,
		Driver:      d.Key(),
		ProviderID:  req.Provider.ID,
		ProviderKey: req.Provider.Key,
		Channel:     ch,
		Subject:     payload.OpenID,
		Identifier:  payload.OpenID,
		Aliases:     aliases,
		Claims:      claims,
		VerifiedAt:  time.Now().UTC(),
	}, nil
}

func parseConfig(raw json.RawMessage) (Config, error) {
	var cfg Config
	if len(strings.TrimSpace(string(raw))) == 0 {
		return cfg, nil
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Config{}, fmt.Errorf("%w: invalid wechat config", authn.ErrInvalidInput)
	}
	return cfg, nil
}

func channel(provider authn.Provider) string {
	if strings.TrimSpace(provider.Channel) != "" {
		return strings.TrimSpace(provider.Channel)
	}
	cfg, _ := parseConfig(provider.Config)
	return strings.TrimSpace(cfg.Channel)
}

var _ authn.Driver = (*Driver)(nil)
var _ authn.RedirectDriver = (*Driver)(nil)
var _ authn.CodeExchangeDriver = (*Driver)(nil)
