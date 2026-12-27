// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Tenant invitation query contracts for Liongo CQRS/ReadDAO
// +----------------------------------------------------------------------
package service

import (
	"context"
	"fmt"
	"strings"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/application/query"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
	"github.com/darkerjoe/lioniam/tenancy/domain"
)

// ListInvitationsQuery reads tenant invitations through the DAO.
type ListInvitationsQuery struct {
	TenantID string
	Status   string
	Limit    int
	Offset   int
}

func (ListInvitationsQuery) QueryName() string { return "tenancy.invitations.list" }

// ListInvitationsResult is the invitation list result DTO.
type ListInvitationsResult = dto.PageResult[InvitationDTO]

var _ query.Query = ListInvitationsQuery{}

// InvitationQuery is the read-side invitation use case.
type InvitationQuery struct {
	reader dao.ReadDAO[InvitationDTO]
}

func NewInvitationQuery(reader dao.ReadDAO[InvitationDTO]) (*InvitationQuery, error) {
	if reader == nil {
		return nil, fmt.Errorf("invitation query service: read DAO is required")
	}
	return &InvitationQuery{reader: reader}, nil
}

func (q *InvitationQuery) List(ctx context.Context, filter ListInvitationsQuery) (ListInvitationsResult, error) {
	status := strings.TrimSpace(filter.Status)
	switch domain.InvitationStatus(status) {
	case "", domain.InvitationPending, domain.InvitationAccepted, domain.InvitationRevoked, domain.InvitationExpired:
	default:
		return ListInvitationsResult{}, fmt.Errorf("invalid invitation status")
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
		Filters: map[string]any{"tenant_id": filter.TenantID, "status": status},
		Page:    dto.PageRequest{Page: page, PageSize: limit},
	})
}
