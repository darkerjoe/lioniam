// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Audit read-side DAO adapter for Liongo DDD contracts
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"
	"time"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
	auditdomain "github.com/darkerjoe/lioniam/audit/domain"
	auditservice "github.com/darkerjoe/lioniam/audit/service"
	"github.com/jackc/pgx/v5"
)

// AuditDAO exposes audit events through Liongo's ReadDAO contract.
type AuditDAO struct {
	store *AuditStore
}

func NewAuditDAO(store *AuditStore) *AuditDAO {
	return &AuditDAO{store: store}
}

var _ dao.ReadDAO[auditservice.AuditEventDTO] = (*AuditDAO)(nil)

func (d *AuditDAO) Find(ctx context.Context, id string) (auditservice.AuditEventDTO, error) {
	if d == nil || d.store == nil {
		return auditservice.AuditEventDTO{}, errors.New("audit dao: store is missing")
	}
	event, err := d.store.Get(ctx, id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auditservice.AuditEventDTO{}, dao.ErrNotFound
		}
		return auditservice.AuditEventDTO{}, err
	}
	return auditservice.NewAuditEventDTO(event), nil
}

func (d *AuditDAO) List(ctx context.Context, query dao.Query) (dto.PageResult[auditservice.AuditEventDTO], error) {
	if d == nil || d.store == nil {
		return dto.PageResult[auditservice.AuditEventDTO]{}, errors.New("audit dao: store is missing")
	}
	page := query.Page.Normalize(20, 100)
	filter := auditdomain.AuditFilter{Limit: page.Limit(), Offset: page.Offset()}
	if value, ok := query.Filters["tenant_id"].(string); ok {
		filter.TenantID = value
	}
	if value, ok := query.Filters["actor_type"].(string); ok {
		filter.ActorType = value
	}
	if value, ok := query.Filters["actor_id"].(string); ok {
		filter.ActorID = value
	}
	if value, ok := query.Filters["action"].(string); ok {
		filter.Action = value
	}
	if value, ok := timeValue(query.Filters["from"]); ok {
		filter.From = &value
	}
	if value, ok := timeValue(query.Filters["to"]); ok {
		filter.To = &value
	}
	events, total, err := d.store.List(ctx, filter)
	if err != nil {
		return dto.PageResult[auditservice.AuditEventDTO]{}, err
	}
	items := make([]auditservice.AuditEventDTO, 0, len(events))
	for _, event := range events {
		items = append(items, auditservice.NewAuditEventDTO(event))
	}
	return dto.PageResult[auditservice.AuditEventDTO]{
		Items: items, Total: total, Page: page.Page, PageSize: page.PageSize,
	}, nil
}

func timeValue(value any) (time.Time, bool) {
	switch typed := value.(type) {
	case time.Time:
		return typed, true
	case *time.Time:
		if typed == nil {
			return time.Time{}, false
		}
		return *typed, true
	}
	return time.Time{}, false
}
