// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Audit query contracts for Liongo CQRS pilot
// +----------------------------------------------------------------------
package service

import (
	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/application/query"
	"github.com/darkerjoe/lioniam/audit/domain"
)

// ListAuditEventsQuery reads audit events through the read-side DAO.
type ListAuditEventsQuery struct {
	Filter domain.AuditFilter
}

func (ListAuditEventsQuery) QueryName() string { return "audit.list" }

// ListAuditEventsResult is the query result DTO.
type ListAuditEventsResult = dto.PageResult[AuditEventDTO]

var _ query.Query = ListAuditEventsQuery{}
