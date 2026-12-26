// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Registration request query contracts for Liongo CQRS/ReadDAO
// +----------------------------------------------------------------------
package service

import (
	"context"
	"fmt"
	"strings"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/application/query"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
	"github.com/darkerjoe/lioniam/identity/domain"
	"github.com/google/uuid"
)

// ListRegistrationRequestsQuery reads registration requests through the DAO.
type ListRegistrationRequestsQuery struct {
	Status   string
	TenantID string
	Limit    int
	Offset   int
}

func (ListRegistrationRequestsQuery) QueryName() string { return "identity.registrations.list" }

// ListRegistrationRequestsResult is the registration list result DTO.
type ListRegistrationRequestsResult = dto.PageResult[RegistrationRequestDTO]

var _ query.Query = ListRegistrationRequestsQuery{}

// RegistrationQuery is the read-side registration use case.
type RegistrationQuery struct {
	reader dao.ReadDAO[RegistrationRequestDTO]
}

func NewRegistrationQuery(reader dao.ReadDAO[RegistrationRequestDTO]) (*RegistrationQuery, error) {
	if reader == nil {
		return nil, fmt.Errorf("registration query service: read DAO is required")
	}
	return &RegistrationQuery{reader: reader}, nil
}

func (q *RegistrationQuery) List(ctx context.Context, filter ListRegistrationRequestsQuery) (ListRegistrationRequestsResult, error) {
	status := strings.TrimSpace(filter.Status)
	tenantID := strings.TrimSpace(filter.TenantID)
	switch status {
	case "", string(domain.RegistrationPendingEmailVerification), string(domain.RegistrationPendingReview),
		string(domain.RegistrationApprovedPendingActivation), string(domain.RegistrationCompleted),
		string(domain.RegistrationRejected), string(domain.RegistrationCancelled), string(domain.RegistrationExpired):
	default:
		return ListRegistrationRequestsResult{}, domain.ErrBadRequest("invalid registration status")
	}
	if tenantID != "" {
		if _, err := uuid.Parse(tenantID); err != nil {
			return ListRegistrationRequestsResult{}, domain.ErrBadRequest("invalid tenant_id")
		}
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}
	page := offset/limit + 1
	return q.reader.List(ctx, dao.Query{
		Filters: map[string]any{"status": status, "tenant_id": tenantID},
		Page:    dto.PageRequest{Page: page, PageSize: limit},
	})
}
