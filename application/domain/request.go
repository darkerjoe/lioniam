// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: 应用接入申请领域模型（M3）
// +----------------------------------------------------------------------
package domain

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/darkerjoe/liongo/ddd/domain/event"
	platformdomain "github.com/darkerjoe/lioniam/platform/domain"
	"github.com/google/uuid"
)

type RequestStatus string

const (
	RequestPendingReview RequestStatus = "pending_review"
	RequestApproved      RequestStatus = "approved"
	RequestRejected      RequestStatus = "rejected"
	RequestCancelled     RequestStatus = "cancelled"
)

// ApplicationRequest 是应用接入申请聚合根。目录草案和申请内容在提交后不可修改，
// 只允许通过 Approve/Reject 完成一次状态转换。
type ApplicationRequest struct {
	id                     string
	applicantUserID        string
	name                   string
	slug                   string
	redirectURIs           []string
	postLogoutRedirectURIs []string
	allowedGrantTypes      []string
	allowedScopes          []string
	permissionCatalog      CatalogDraft
	status                 RequestStatus
	reviewerUserID         string
	reviewedAt             *time.Time
	rejectReason           string
	createdAppID           string
	createdAt              time.Time
	updatedAt              time.Time
	events                 []event.Event
}

type NewApplicationRequestParams struct {
	ID                     string
	ApplicantUserID        string
	Name                   string
	Slug                   string
	RedirectURIs           []string
	PostLogoutRedirectURIs []string
	AllowedGrantTypes      []string
	AllowedScopes          []string
	PermissionCatalog      CatalogDraft
	Status                 RequestStatus
	ReviewerUserID         string
	ReviewedAt             *time.Time
	RejectReason           string
	CreatedAppID           string
	CreatedAt              time.Time
	UpdatedAt              time.Time
}

func NewApplicationRequest(params NewApplicationRequestParams) (ApplicationRequest, error) {
	request := ApplicationRequest{
		id:                     strings.TrimSpace(params.ID),
		applicantUserID:        strings.TrimSpace(params.ApplicantUserID),
		name:                   strings.TrimSpace(params.Name),
		redirectURIs:           normalizeStrings(params.RedirectURIs),
		postLogoutRedirectURIs: normalizeStrings(params.PostLogoutRedirectURIs),
		allowedGrantTypes:      normalizeStrings(params.AllowedGrantTypes),
		allowedScopes:          normalizeStrings(params.AllowedScopes),
		permissionCatalog:      params.PermissionCatalog.Copy(),
		status:                 params.Status,
		reviewerUserID:         strings.TrimSpace(params.ReviewerUserID),
		rejectReason:           strings.TrimSpace(params.RejectReason),
		createdAppID:           strings.TrimSpace(params.CreatedAppID),
		createdAt:              params.CreatedAt,
		updatedAt:              params.UpdatedAt,
	}
	slug, err := ParseSlug(params.Slug, false)
	if err != nil {
		return ApplicationRequest{}, err
	}
	request.slug = slug
	if params.ReviewedAt != nil {
		reviewedAt := *params.ReviewedAt
		request.reviewedAt = &reviewedAt
	}
	if err := request.validate(); err != nil {
		return ApplicationRequest{}, err
	}
	return request, nil
}

func (r ApplicationRequest) validate() error {
	if _, err := uuid.Parse(r.id); err != nil {
		return platformdomain.Validation("id", "application_request.id.invalid", "application request id must be a UUID")
	}
	if _, err := uuid.Parse(r.applicantUserID); err != nil {
		return platformdomain.Validation("applicant_user_id", "application_request.applicant.invalid", "applicant user id must be a UUID")
	}
	if count := utf8.RuneCountInString(r.name); count < 1 || count > 100 {
		return platformdomain.Validation("name", "application_request.name.invalid", "application request name must be 1-100 characters")
	}
	if r.slug == "" {
		return platformdomain.Validation("slug", "application_request.slug.invalid", "application request slug is required")
	}
	if err := ValidateRedirectURIs("redirect_uris", r.redirectURIs); err != nil {
		return err
	}
	if err := ValidateRedirectURIs("post_logout_redirect_uris", r.postLogoutRedirectURIs); err != nil {
		return err
	}
	if err := ValidateGrantTypes(r.allowedGrantTypes); err != nil {
		return err
	}
	if err := ValidateScopes(r.allowedScopes); err != nil {
		return err
	}
	if err := r.permissionCatalog.Validate(); err != nil {
		return err
	}
	switch r.status {
	case RequestPendingReview, RequestApproved, RequestRejected, RequestCancelled:
	default:
		return platformdomain.Validation("status", "application_request.status.invalid", "invalid application request status")
	}
	if r.reviewerUserID != "" {
		if _, err := uuid.Parse(r.reviewerUserID); err != nil {
			return platformdomain.Validation("reviewer_user_id", "application_request.reviewer.invalid", "reviewer user id must be a UUID")
		}
	}
	if r.createdAppID != "" {
		if _, err := uuid.Parse(r.createdAppID); err != nil {
			return platformdomain.Validation("created_app_id", "application_request.created_app.invalid", "created app id must be a UUID")
		}
	}
	if r.createdAt.IsZero() || r.updatedAt.IsZero() {
		return platformdomain.Validation("created_at", "application_request.timestamp.required", "application request timestamps are required")
	}
	if r.updatedAt.Before(r.createdAt) {
		return platformdomain.Validation("updated_at", "application_request.timestamp.invalid", "updated_at must not be before created_at")
	}
	return nil
}

func (r ApplicationRequest) Approve(reviewerUserID, createdAppID string, now time.Time) (ApplicationRequest, error) {
	if r.status != RequestPendingReview {
		return ApplicationRequest{}, platformdomain.InvalidState("application_request", "application_request.invalid_state", fmt.Sprintf("application request is %s", r.status), ErrInvalidState)
	}
	updated := r
	updated.status = RequestApproved
	updated.reviewerUserID = strings.TrimSpace(reviewerUserID)
	updated.reviewedAt = &now
	updated.createdAppID = strings.TrimSpace(createdAppID)
	updated.updatedAt = now
	if err := updated.validate(); err != nil {
		return ApplicationRequest{}, err
	}
	return updated.withEvent(ApplicationRequestApproved{applicationRequestEventBase{
		data: newApplicationRequestEventData(updated, now), occurredOn: now,
	}}), nil
}

func (r ApplicationRequest) Reject(reviewerUserID, reason string, now time.Time) (ApplicationRequest, error) {
	if r.status != RequestPendingReview {
		return ApplicationRequest{}, platformdomain.InvalidState("application_request", "application_request.invalid_state", fmt.Sprintf("application request is %s", r.status), ErrInvalidState)
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return ApplicationRequest{}, platformdomain.Validation("reject_reason", "application_request.reject_reason.required", "reject reason is required")
	}
	updated := r
	updated.status = RequestRejected
	updated.reviewerUserID = strings.TrimSpace(reviewerUserID)
	updated.reviewedAt = &now
	updated.rejectReason = reason
	updated.updatedAt = now
	if err := updated.validate(); err != nil {
		return ApplicationRequest{}, err
	}
	return updated.withEvent(ApplicationRequestRejected{applicationRequestEventBase{
		data: newApplicationRequestEventData(updated, now), occurredOn: now,
	}}), nil
}

// RecordCreated 记录申请提交事件。构造函数同时用于仓储重建，因此创建事件由创建用例显式记录。
func (r ApplicationRequest) RecordCreated(occurredOn time.Time) ApplicationRequest {
	if occurredOn.IsZero() {
		occurredOn = r.updatedAt
	}
	return r.withEvent(ApplicationRequestCreated{applicationRequestEventBase{
		data: newApplicationRequestEventData(r, occurredOn), occurredOn: occurredOn,
	}})
}

// Events 返回聚合已记录的领域事件副本。
func (r ApplicationRequest) Events() []event.Event {
	return platformdomain.CloneSlice(r.events)
}

// ClearEvents 返回清空事件后的聚合副本。
func (r ApplicationRequest) ClearEvents() ApplicationRequest {
	r.events = nil
	return r
}

func (r ApplicationRequest) withEvent(domainEvent event.Event) ApplicationRequest {
	events := make([]event.Event, len(r.events), len(r.events)+1)
	copy(events, r.events)
	r.events = append(events, domainEvent)
	return r
}

func (r ApplicationRequest) ID() string              { return r.id }
func (r ApplicationRequest) ApplicantUserID() string { return r.applicantUserID }
func (r ApplicationRequest) Name() string            { return r.name }
func (r ApplicationRequest) Slug() string            { return r.slug }
func (r ApplicationRequest) RedirectURIs() []string  { return platformdomain.CloneSlice(r.redirectURIs) }
func (r ApplicationRequest) PostLogoutRedirectURIs() []string {
	return platformdomain.CloneSlice(r.postLogoutRedirectURIs)
}
func (r ApplicationRequest) AllowedGrantTypes() []string {
	return platformdomain.CloneSlice(r.allowedGrantTypes)
}
func (r ApplicationRequest) AllowedScopes() []string {
	return platformdomain.CloneSlice(r.allowedScopes)
}
func (r ApplicationRequest) PermissionCatalog() CatalogDraft { return r.permissionCatalog.Copy() }
func (r ApplicationRequest) Status() RequestStatus           { return r.status }
func (r ApplicationRequest) ReviewerUserID() string          { return r.reviewerUserID }
func (r ApplicationRequest) ReviewedAt() *time.Time {
	if r.reviewedAt == nil {
		return nil
	}
	value := *r.reviewedAt
	return &value
}
func (r ApplicationRequest) RejectReason() string { return r.rejectReason }
func (r ApplicationRequest) CreatedAppID() string { return r.createdAppID }
func (r ApplicationRequest) CreatedAt() time.Time { return r.createdAt }
func (r ApplicationRequest) UpdatedAt() time.Time { return r.updatedAt }

type RequestRepository interface {
	Create(ctx context.Context, request ApplicationRequest) error
	FindByID(ctx context.Context, requestID string) (ApplicationRequest, error)
	FindByIDForUpdate(ctx context.Context, requestID string) (ApplicationRequest, error)
	Update(ctx context.Context, request ApplicationRequest) error
	List(ctx context.Context, status RequestStatus, limit, offset int) ([]ApplicationRequest, error)
	Count(ctx context.Context, status RequestStatus) (int64, error)
}
