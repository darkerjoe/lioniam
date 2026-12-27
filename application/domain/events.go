// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: LionIAM application/domain/events
// +----------------------------------------------------------------------
package domain

import (
	"time"

	"github.com/darkerjoe/liongo/ddd/domain/event"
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

// ApplicationSecretEventData 是应用凭据生命周期事件快照，不包含明文或哈希。
type ApplicationSecretEventData struct {
	AppID        string       `json:"app_id"`
	SecretID     string       `json:"secret_id"`
	SecretPrefix string       `json:"secret_prefix"`
	Status       SecretStatus `json:"status"`
	OccurredAt   time.Time    `json:"occurred_at"`
}

type applicationSecretEventBase struct {
	data       ApplicationSecretEventData
	occurredOn time.Time
}

func (e applicationSecretEventBase) GetDesc() string          { return "application secret lifecycle event" }
func (e applicationSecretEventBase) GetAttr() any             { return e.data }
func (e applicationSecretEventBase) GetOccurredOn() time.Time { return e.occurredOn }

// ApplicationSecretCreated 是应用凭据创建事件。
type ApplicationSecretCreated struct{ applicationSecretEventBase }

func (ApplicationSecretCreated) GetName() string         { return "ApplicationSecretCreated" }
func (ApplicationSecretCreated) OutboxEventType() string { return "application.secret.created" }

// ApplicationSecretRetired 是应用凭据退役事件。
type ApplicationSecretRetired struct{ applicationSecretEventBase }

func (ApplicationSecretRetired) GetName() string         { return "ApplicationSecretRetired" }
func (ApplicationSecretRetired) OutboxEventType() string { return "application.secret.retired" }

// ApplicationSecretRevoked 是应用凭据撤销事件。
type ApplicationSecretRevoked struct{ applicationSecretEventBase }

func (ApplicationSecretRevoked) GetName() string         { return "ApplicationSecretRevoked" }
func (ApplicationSecretRevoked) OutboxEventType() string { return "application.secret.revoked" }

func newApplicationSecretEventData(appID, secretID, prefix string, status SecretStatus, occurredOn time.Time) ApplicationSecretEventData {
	return ApplicationSecretEventData{
		AppID: appID, SecretID: secretID, SecretPrefix: prefix, Status: status, OccurredAt: occurredOn,
	}
}

// NewApplicationSecretCreatedEvent 创建应用凭据创建事件。
func NewApplicationSecretCreatedEvent(appID, secretID, prefix string, status SecretStatus, occurredOn time.Time) ApplicationSecretCreated {
	return ApplicationSecretCreated{applicationSecretEventBase{
		data: newApplicationSecretEventData(appID, secretID, prefix, status, occurredOn), occurredOn: occurredOn,
	}}
}

// NewApplicationSecretRetiredEvent 创建应用凭据退役事件。
func NewApplicationSecretRetiredEvent(appID, secretID, prefix string, status SecretStatus, occurredOn time.Time) ApplicationSecretRetired {
	return ApplicationSecretRetired{applicationSecretEventBase{
		data: newApplicationSecretEventData(appID, secretID, prefix, status, occurredOn), occurredOn: occurredOn,
	}}
}

// NewApplicationSecretRevokedEvent 创建应用凭据撤销事件。
func NewApplicationSecretRevokedEvent(appID, secretID, prefix string, status SecretStatus, occurredOn time.Time) ApplicationSecretRevoked {
	return ApplicationSecretRevoked{applicationSecretEventBase{
		data: newApplicationSecretEventData(appID, secretID, prefix, status, occurredOn), occurredOn: occurredOn,
	}}
}

// ApplicationRequestEventData 是应用接入申请事件的快照。
type ApplicationRequestEventData struct {
	RequestID       string        `json:"request_id"`
	ApplicantUserID string        `json:"applicant_user_id"`
	Name            string        `json:"name"`
	Slug            string        `json:"slug"`
	Status          RequestStatus `json:"status"`
	ReviewerUserID  string        `json:"reviewer_user_id,omitempty"`
	CreatedAppID    string        `json:"created_app_id,omitempty"`
	RejectReason    string        `json:"reject_reason,omitempty"`
	OccurredAt      time.Time     `json:"occurred_at"`
}

type applicationRequestEventBase struct {
	data       ApplicationRequestEventData
	occurredOn time.Time
}

func (e applicationRequestEventBase) GetDesc() string          { return "application request lifecycle event" }
func (e applicationRequestEventBase) GetAttr() any             { return e.data }
func (e applicationRequestEventBase) GetOccurredOn() time.Time { return e.occurredOn }

// ApplicationRequestCreated 是应用接入申请提交事件。
type ApplicationRequestCreated struct{ applicationRequestEventBase }

func (ApplicationRequestCreated) GetName() string         { return "ApplicationRequestCreated" }
func (ApplicationRequestCreated) OutboxEventType() string { return "application_request.created" }

// ApplicationRequestApproved 是应用接入申请通过事件。
type ApplicationRequestApproved struct{ applicationRequestEventBase }

func (ApplicationRequestApproved) GetName() string         { return "ApplicationRequestApproved" }
func (ApplicationRequestApproved) OutboxEventType() string { return "application_request.approved" }

// ApplicationRequestRejected 是应用接入申请拒绝事件。
type ApplicationRequestRejected struct{ applicationRequestEventBase }

func (ApplicationRequestRejected) GetName() string         { return "ApplicationRequestRejected" }
func (ApplicationRequestRejected) OutboxEventType() string { return "application_request.rejected" }

func newApplicationRequestEventData(request ApplicationRequest, occurredOn time.Time) ApplicationRequestEventData {
	return ApplicationRequestEventData{
		RequestID: request.ID(), ApplicantUserID: request.ApplicantUserID(), Name: request.Name(),
		Slug: request.Slug(), Status: request.Status(), ReviewerUserID: request.ReviewerUserID(),
		CreatedAppID: request.CreatedAppID(), RejectReason: request.RejectReason(), OccurredAt: occurredOn,
	}
}

// ApplicationEvent 是带 Outbox 类型映射的应用领域事件。
type ApplicationEvent interface {
	event.Event
	OutboxEventType() string
}
