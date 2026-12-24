package domain

import (
	"time"

	"github.com/darkerjoe/liongo/ddd/event"
	platformdomain "github.com/darkerjoe/lioniam/platform/domain"
)

// ApplicationEventData 是领域事件携带的应用快照，不包含任何 secret 或 claim 具体值。
type ApplicationEventData struct {
	AppID                   string     `json:"app_id"`
	Slug                    string     `json:"slug"`
	Name                    string     `json:"name"`
	Status                  Status     `json:"status"`
	ClientType              ClientType `json:"client_type,omitempty"`
	TokenEndpointAuthMethod AuthMethod `json:"token_endpoint_auth_method,omitempty"`
	RequirePKCE             bool       `json:"require_pkce"`
	AllowedGrantTypes       []string   `json:"allowed_grant_types"`
	RedirectURIs            []string   `json:"redirect_uris"`
	PostLogoutRedirectURIs  []string   `json:"post_logout_redirect_uris"`
	AllowedScopes           []string   `json:"allowed_scopes"`
	OccurredAt              time.Time  `json:"occurred_at"`
}

func (d ApplicationEventData) Copy() ApplicationEventData {
	d.AllowedGrantTypes = platformdomain.CloneSlice(d.AllowedGrantTypes)
	d.RedirectURIs = platformdomain.CloneSlice(d.RedirectURIs)
	d.PostLogoutRedirectURIs = platformdomain.CloneSlice(d.PostLogoutRedirectURIs)
	d.AllowedScopes = platformdomain.CloneSlice(d.AllowedScopes)
	return d
}

type applicationEventBase struct {
	data       ApplicationEventData
	occurredOn time.Time
}

func (e applicationEventBase) GetDesc() string          { return "application lifecycle event" }
func (e applicationEventBase) GetAttr() any             { return e.data.Copy() }
func (e applicationEventBase) GetOccurredOn() time.Time { return e.occurredOn }

// ApplicationCreated 是应用创建领域事件。
type ApplicationCreated struct{ applicationEventBase }

func (ApplicationCreated) GetName() string         { return "ApplicationCreated" }
func (ApplicationCreated) OutboxEventType() string { return "application.created" }

// ApplicationUpdated 是应用配置更新领域事件。
type ApplicationUpdated struct{ applicationEventBase }

func (ApplicationUpdated) GetName() string         { return "ApplicationUpdated" }
func (ApplicationUpdated) OutboxEventType() string { return "application.updated" }

// ApplicationDisabled 是应用禁用领域事件。
type ApplicationDisabled struct{ applicationEventBase }

func (ApplicationDisabled) GetName() string         { return "ApplicationDisabled" }
func (ApplicationDisabled) OutboxEventType() string { return "application.disabled" }

// ApplicationEnabled 是应用启用领域事件。
type ApplicationEnabled struct{ applicationEventBase }

func (ApplicationEnabled) GetName() string         { return "ApplicationEnabled" }
func (ApplicationEnabled) OutboxEventType() string { return "application.enabled" }

func newApplicationEventData(app Application, occurredOn time.Time) ApplicationEventData {
	return ApplicationEventData{
		AppID: app.AppID(), Slug: app.Slug(), Name: app.Name(), Status: app.Status(),
		ClientType: app.ClientType(), TokenEndpointAuthMethod: app.TokenEndpointAuthMethod(),
		RequirePKCE: app.RequirePKCE(), AllowedGrantTypes: app.AllowedGrantTypes(),
		RedirectURIs: app.RedirectURIs(), PostLogoutRedirectURIs: app.PostLogoutRedirectURIs(),
		AllowedScopes: app.AllowedScopes(), OccurredAt: occurredOn,
	}
}

// ApplicationEvent 是带 Outbox 类型映射的应用领域事件。
type ApplicationEvent interface {
	event.Event
	OutboxEventType() string
}
