// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: User query contracts for Liongo CQRS/ReadDAO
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
)

// ListUsersQuery reads users through the read-side DAO.
type ListUsersQuery struct {
	Search string
	Status string
	Limit  int
	Offset int
}

func (ListUsersQuery) QueryName() string { return "identity.users.list" }

// ListUsersResult is the user list result DTO.
type ListUsersResult = dto.PageResult[UserDTO]

var _ query.Query = ListUsersQuery{}

// UserQuery is the read-side user use case.
type UserQuery struct {
	reader dao.ReadDAO[UserDTO]
}

func NewUserQuery(reader dao.ReadDAO[UserDTO]) (*UserQuery, error) {
	if reader == nil {
		return nil, fmt.Errorf("user query service: read DAO is required")
	}
	return &UserQuery{reader: reader}, nil
}

func (q *UserQuery) List(ctx context.Context, filter ListUsersQuery) (ListUsersResult, error) {
	search := strings.TrimSpace(filter.Search)
	status := strings.TrimSpace(filter.Status)
	switch status {
	case "", string(domain.UserPending), string(domain.UserActive), string(domain.UserDisabled),
		string(domain.UserPendingDeletion), string(domain.UserDeleted):
	default:
		return ListUsersResult{}, domain.ErrBadRequest("invalid user status")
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
		Filters: map[string]any{"search": search, "status": status},
		Page:    dto.PageRequest{Page: page, PageSize: limit},
	})
}
