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
	"errors"
	"time"
)

var ErrRequestNotFound = errors.New("application request: not found")

type RequestStatus string

const (
	RequestPendingReview RequestStatus = "pending_review"
	RequestApproved      RequestStatus = "approved"
	RequestRejected      RequestStatus = "rejected"
	RequestCancelled     RequestStatus = "cancelled"
)

type ApplicationRequest struct {
	ID                     string
	ApplicantUserID        string
	Name                   string
	Slug                   string
	RedirectURIs           []string
	PostLogoutRedirectURIs []string
	AllowedGrantTypes      []string
	AllowedScopes          []string
	PermissionCatalog      []byte
	Status                 RequestStatus
	ReviewerUserID         string
	ReviewedAt             *time.Time
	RejectReason           string
	CreatedAppID           string
	CreatedAt              time.Time
	UpdatedAt              time.Time
}

type RequestRepository interface {
	Create(ctx context.Context, request ApplicationRequest) error
	FindByID(ctx context.Context, requestID string) (ApplicationRequest, error)
	FindByIDForUpdate(ctx context.Context, requestID string) (ApplicationRequest, error)
	Update(ctx context.Context, request ApplicationRequest) error
	List(ctx context.Context, status RequestStatus, limit, offset int) ([]ApplicationRequest, error)
	Count(ctx context.Context, status RequestStatus) (int64, error)
}
