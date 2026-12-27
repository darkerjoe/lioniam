// +----------------------------------------------------------------------
// | darkerjoe [ TheNightGaveMeBlackEyes,ButIUseThemToSearchForLight ]
// +----------------------------------------------------------------------
// | Copyright (c) 2026 darkerjoe
// +----------------------------------------------------------------------
// | Licensed ( MIT )
// +----------------------------------------------------------------------
// | Author: darkerjoe <xujoehall@gmail.com> | <gzxuchao@163.com>
// +----------------------------------------------------------------------
// | Description: Tenant member join read-side DAO for Liongo DDD
// +----------------------------------------------------------------------
package infra

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/darkerjoe/liongo/ddd/application/dto"
	"github.com/darkerjoe/liongo/ddd/infrastructure/dao"
	"github.com/darkerjoe/lioniam/platform/database"
	tenancydomain "github.com/darkerjoe/lioniam/tenancy/domain"
	tenancyservice "github.com/darkerjoe/lioniam/tenancy/service"
	"github.com/jackc/pgx/v5"
)

// MemberDAO reads the membership + user summary join model.
type MemberDAO struct {
	store *MembershipStore
}

func NewMemberDAO(store *MembershipStore) *MemberDAO {
	return &MemberDAO{store: store}
}

var _ dao.ReadDAO[tenancyservice.MemberDTO] = (*MemberDAO)(nil)

const memberColumns = `m.id::text, m.tenant_id::text, m.user_id::text, m.status, m.is_home,
	m.joined_at, m.created_at, m.updated_at,
	u.id::text, u.email, u.display_name, u.status`

func (d *MemberDAO) Find(ctx context.Context, id string) (tenancyservice.MemberDTO, error) {
	if d == nil || d.store == nil || d.store.pool == nil {
		return tenancyservice.MemberDTO{}, errors.New("member dao: store is missing")
	}
	view, err := scanMemberRow(database.Conn(ctx, d.store.pool).QueryRow(ctx, `SELECT `+memberColumns+`
		FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.id = $1::uuid`, id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return tenancyservice.MemberDTO{}, dao.ErrNotFound
		}
		return tenancyservice.MemberDTO{}, err
	}
	return tenancyservice.MemberDTOFrom(view), nil
}

func (d *MemberDAO) List(ctx context.Context, query dao.Query) (dto.PageResult[tenancyservice.MemberDTO], error) {
	if d == nil || d.store == nil || d.store.pool == nil {
		return dto.PageResult[tenancyservice.MemberDTO]{}, errors.New("member dao: store is missing")
	}
	page := query.Page.Normalize(20, 100)
	tenantID, _ := query.Filters["tenant_id"].(string)
	var total int64
	if err := database.Conn(ctx, d.store.pool).QueryRow(ctx, `SELECT COUNT(*) FROM memberships WHERE tenant_id = $1::uuid`, tenantID).Scan(&total); err != nil {
		return dto.PageResult[tenancyservice.MemberDTO]{}, fmt.Errorf("tenancy member: count: %w", err)
	}
	rows, err := database.Conn(ctx, d.store.pool).Query(ctx, `SELECT `+memberColumns+`
		FROM memberships m JOIN users u ON u.id = m.user_id
		WHERE m.tenant_id = $1::uuid
		ORDER BY m.created_at DESC, m.id DESC LIMIT $2 OFFSET $3`, tenantID, page.Limit(), page.Offset())
	if err != nil {
		return dto.PageResult[tenancyservice.MemberDTO]{}, fmt.Errorf("tenancy member: list: %w", err)
	}
	defer rows.Close()
	items := make([]tenancyservice.MemberDTO, 0)
	for rows.Next() {
		view, err := scanMemberRow(rows)
		if err != nil {
			return dto.PageResult[tenancyservice.MemberDTO]{}, err
		}
		items = append(items, tenancyservice.MemberDTOFrom(view))
	}
	if err := rows.Err(); err != nil {
		return dto.PageResult[tenancyservice.MemberDTO]{}, fmt.Errorf("tenancy member: rows: %w", err)
	}
	return dto.PageResult[tenancyservice.MemberDTO]{
		Items: items, Total: total, Page: page.Page, PageSize: page.PageSize,
	}, nil
}

func scanMemberRow(row interface{ Scan(...any) error }) (tenancydomain.MemberView, error) {
	var (
		view             tenancydomain.MemberView
		membershipStatus string
		userStatus       string
		joinedAt         *time.Time
	)
	if err := row.Scan(
		&view.Membership.ID, &view.Membership.TenantID, &view.Membership.UserID, &membershipStatus,
		&view.Membership.IsHome, &joinedAt, &view.Membership.CreatedAt, &view.Membership.UpdatedAt,
		&view.User.ID, &view.User.Email, &view.User.DisplayName, &userStatus,
	); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return tenancydomain.MemberView{}, pgx.ErrNoRows
		}
		return tenancydomain.MemberView{}, fmt.Errorf("tenancy member: scan: %w", err)
	}
	view.Membership.Status = tenancydomain.MembershipStatus(membershipStatus)
	view.Membership.JoinedAt = joinedAt
	view.User.Status = userStatus
	return view, nil
}
